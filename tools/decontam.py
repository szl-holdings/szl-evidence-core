#!/usr/bin/env python3
"""13-gram + local-embedding decontamination against pinned train sets and frozen heldouts.

Reuse of the Lean regen gate policy (n=13, never loosened):
  /workspace/szl-db-audit/lean-regen-gate-2026-11-26/scripts/run_gate.py
  GATE.md: strip SFT wrappers and import headers, then re-run at the same n.

Embeddings, if used, must be a local sentence-transformers model already on
disk or a local Ollama embedding tag. No remote APIs. No bulk weight
downloads. If no local embedder is present, the embedding method is
UNAVAILABLE and the n-gram verdict still stands.

Usage (train vs frozen heldouts):
  python tools/decontam.py --train train.jsonl --heldout holdout.jsonl --out verdict.json

Usage (Rikuy rotation batch vs pinned trains):
  python tools/decontam.py --train pins/train_a.jsonl --train pins/train_b.jsonl \\
      --heldout new_cycle_probes.jsonl --manifest pins.json --out verdict.json \\
      --rotation-summary rotation_decontam.json

A pins manifest is an array, {"sets": [...]}, or grouped train_sets and
heldouts (alias heldout_sets). Each entry needs a path and a role
(train|heldout|eval_only, inferred for grouped entries). Optional fields
are id, repo, revision, sha256 and canary_guid.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


SCHEMA_VERSION = "1.0.0"
NGRAM = 13
SHORT_CONTAINMENT_MIN = 4
BOILERPLATE_DF_FRAC = 0.05
BOILERPLATE_DF_MIN = 5
DEFAULT_EMBED_THRESHOLD = 0.85
# A train row that shares at least this fraction of a heldout row's heldout-rare 13-grams is a
# duplicate of that heldout item, even if the shared grams are frequent in train (a heldout
# item copied many times into train must not be excused as "boilerplate"). Additive check: n=13
# and the DF boilerplate rule are unchanged.
ROW_DUP_FRAC = 0.5

# Shared SFT wrapper used by the CPU-regen proof-pair format. Must not
# count as contamination between train and holdout. (From run_gate.py.)
WRAPPER_RE = re.compile(
    r"Complete this Lean 4 declaration with a sorry-free proof\. "
    r"Do not add axioms\. Do not claim a conjecture is proven\. "
    r"Use only the given imports and the estate kernel\.?\s*",
    re.I,
)
FENCE_RE = re.compile(r"```(?:lean4?|python|code)?\s*\n(.*?)```", re.S | re.I)
FILE_DECL_RE = re.compile(
    r"File:\s*\S+\s*Declaration:\s*(?:theorem|lemma|def)\s+\S+",
    re.I,
)
# Match complete, conventional Lean directives only. A keyword followed
# by free-form prose is probe content, even at the beginning of a line.
_LEAN_OPEN_MULTI = r"[A-Z][\w']*(?:\.[\w']+)*"
_LEAN_NAME = r"[A-Za-z_][\w']*(?:\.[\w']+)*"
IMPORT_LINE_RE = re.compile(
    rf"(?m)^[ \t]*(?:prelude|(?:section|end)(?:[ \t]+{_LEAN_NAME})?"
    rf"|(?:import|namespace)[ \t]+{_LEAN_NAME}"
    # Lowercase names are valid, but arbitrary words after "open" can be prose.
    rf"|open(?:[ \t]+scoped)?(?:[ \t]+{_LEAN_NAME}|(?:[ \t]+{_LEAN_OPEN_MULTI})+))[ \t]*\r?$"
)
IMPORTISH = {
    "import",
    "open",
    "namespace",
    "section",
    "end",
    "prelude",
    "mathlib",
    "std",
    "init",
    "lean",
}
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_'.]*$")
_HEADER_NAME_RE = re.compile(
    r"(?m)^\s*(?:theorem|lemma|def|instance|abbrev|example)\s+([A-Za-z_][A-Za-z0-9_'.]*)"
)

KNOWN_OLLAMA_EMBED_TAGS = (
    "nomic-embed-text",
    "all-minilm",
    "mxbai-embed-large",
    "snowflake-arctic-embed",
    "bge-m3",
    "bge-large",
    "qwen3-embedding",
    "nomic-embed-text:latest",
    "all-minilm:latest",
)


# ---------------------------------------------------------------------------
# Text and n-grams (ported from run_gate.py, plus import-header strip)
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_dataset(path: Path) -> tuple[list[dict], str]:
    # Hash the exact bytes parsed, including blank lines and original line endings.
    digest = hashlib.sha256()
    rows: list[dict] = []
    with path.open("rb") as f:
        for i, raw in enumerate(f):
            digest.update(raw)
            line = raw.decode("utf-8")
            if not line.strip():
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict):
                obj = {"_value": obj}
            obj["_src_line"] = i
            obj["_src_file"] = str(path)
            rows.append(obj)
    return rows, digest.hexdigest()


def load_jsonl(path: Path) -> list[dict]:
    return _read_dataset(path)[0]


def ws_norm(s: str) -> str:
    s = unicodedata.normalize("NFC", s)
    return " ".join(s.split())


def tokens(s: str) -> list[str]:
    t = ws_norm(s)
    return t.split() if t else []


def ngrams(toks: list[str], n: int = NGRAM) -> set[tuple[str, ...]]:
    if n != NGRAM:
        raise ValueError(f"n is locked at {NGRAM}; refused n={n}")
    if len(toks) < n:
        return set()
    return {tuple(toks[i : i + n]) for i in range(len(toks) - n + 1)}


def df_threshold(n_rows: int) -> int:
    return max(BOILERPLATE_DF_MIN, int(BOILERPLATE_DF_FRAC * n_rows))


def _collect_strings(obj: Any, into: list[str], depth: int = 0, *, raw: bool = False) -> None:
    if depth > 8 or obj is None:
        return
    if isinstance(obj, str):
        s = obj.strip()
        if s and (raw or (not s.startswith("sha256:") and len(s) >= 8)):
            into.append(s)
        return
    if isinstance(obj, (int, float, bool)):
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).startswith("_") and not (raw and k == "_value"):
                continue
            _collect_strings(v, into, depth + 1, raw=raw)
        return
    if isinstance(obj, (list, tuple)):
        for v in obj:
            _collect_strings(v, into, depth + 1, raw=raw)


def extract_text(row: dict) -> str:
    parts: list[str] = []
    msgs = row.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            if isinstance(m, dict) and m.get("content"):
                parts.append(str(m["content"]))
            elif isinstance(m, str):
                parts.append(m)
    _collect_strings({k: v for k, v in row.items() if k != "messages" and not str(k).startswith("_")}, parts)
    seen: set[str] = set()
    uniq: list[str] = []
    for p in parts:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return "\n".join(uniq)


def strip_boilerplate(text: str) -> str:
    """Strip SFT wrappers and import/header lines. Does not loosen n."""
    text = WRAPPER_RE.sub(" ", text)
    text = FILE_DECL_RE.sub(" ", text)
    text = IMPORT_LINE_RE.sub("", text)
    return text


def extract_ngram_text(row: dict, *, strip: bool = True) -> str:
    """Text used for 13-gram overlap.

    Uses chat user/assistant content (not the system prompt) plus Lean
    headers, fenced bodies, surrounding prose and question/answer fields.
    Only named content fields are read from metadata.
    """
    parts: list[str] = []
    msgs = row.get("messages")
    if isinstance(msgs, list) and msgs:
        for m in msgs:
            if not isinstance(m, dict):
                if isinstance(m, str) and m.strip():
                    parts.append(m)
                continue
            role = str(m.get("role") or "").lower()
            if role in {"system", "developer"}:
                continue
            if m.get("content"):
                parts.append(str(m["content"]))
    md = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    response_keys = ("answer", "output", "target", "solution")
    responses = []
    for k in (
        "header", "block_text", "text", "question", "problem", "prompt",
        "statement", "input", "instruction", "query", "goal", "code",
        "canonical_solution", "prompt_text", "task", "body", "stem",
        "probe", "completion", "response", *response_keys,
    ):
        for src in (row, md):
            v = src.get(k) if isinstance(src, dict) else None
            if isinstance(v, str) and v.strip():
                (responses if k in response_keys else parts).append(v.strip())
    before_choices = len(parts)
    for k in ("choices", "options", "endings"):
        v = row.get(k)
        if isinstance(v, list):
            parts.extend(str(x) for x in v if x)
        elif isinstance(v, dict):
            for vv in v.values():
                if isinstance(vv, list):
                    parts.extend(str(x) for x in vv if x)
                elif isinstance(vv, str):
                    parts.append(vv)
    if not parts:
        # Preserve unstructured rows without reintroducing excluded chat
        # roles, generic identifiers or canaries as overlap evidence.
        excluded = {"messages", "metadata", "guid", "canary", "canary_guid",
                    "id", "name", "decl", "row_key", "uid", "example_id", "task_id", "probe_id"}
        if isinstance(row.get("_value"), str):
            parts.append(row["_value"])
        # Only a collected string can be omitted from fallback. Nested
        # values, such as lists of answers, still need recursive extraction.
        excluded.update(k for k in response_keys if isinstance(row.get(k), str))
        fallback = extract_text({k: v for k, v in row.items() if k not in excluded})
        if fallback:
            parts.append(fallback)
        parts.extend(responses)
    else:
        parts[before_choices:before_choices] = responses
    text = "\n".join(parts)
    if strip:
        # Unwrap in place so prose and multiple blocks stay in source order.
        text = FENCE_RE.sub(r"\n\1\n", text)
        text = strip_boilerplate(text)
    return text


def row_id(row: dict, fallback_prefix: str, idx: int) -> str:
    for k in ("id", "name", "decl", "row_key", "uid", "example_id", "task_id", "probe_id"):
        v = row.get(k)
        if v:
            return str(v)
        md = row.get("metadata") or {}
        if isinstance(md, dict) and md.get(k):
            return str(md[k])
    return f"{fallback_prefix}:{idx}"


def row_canary(row: dict) -> str | None:
    md = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    for key in ("canary_guid", "canary"):
        for source in (row, md):
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def decl_name(row: dict) -> str | None:
    md = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    for k in ("decl", "name"):
        v = row.get(k) or md.get(k)
        if isinstance(v, str) and _IDENT_RE.match(v.strip()):
            return v.strip()
    for src in (
        row.get("header"),
        md.get("header"),
        row.get("block_text"),
        md.get("block_text"),
    ):
        if not src:
            continue
        m = _HEADER_NAME_RE.search(str(src))
        if m:
            return m.group(1)
    full = extract_text(row)
    for fence in FENCE_RE.findall(full):
        m = _HEADER_NAME_RE.search(fence)
        if m:
            return m.group(1)
    return None


def statements_from(row: dict) -> set[str]:
    out: set[str] = set()
    md = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    sources = [
        row.get("header"),
        md.get("header"),
        row.get("block_text"),
        md.get("block_text"),
    ]
    sources.extend(FENCE_RE.findall(extract_text(row)))
    for raw in sources:
        if not raw:
            continue
        s = str(raw)
        for m in re.finditer(
            r"((?:theorem|lemma)\s+[A-Za-z_][A-Za-z0-9_'.][^\n]*?)\s*(?::=|:=|sorry|by\b)",
            s,
            flags=re.S,
        ):
            norm = ws_norm(m.group(1))
            if len(norm.split()) >= 6:
                out.add(norm)
        for line in s.splitlines():
            line = line.strip()
            if re.match(r"^(theorem|lemma)\s+[A-Za-z_]", line):
                line = re.sub(r"\s*(:=|sorry|by\b).*$", "", line)
                norm = ws_norm(line)
                if len(norm.split()) >= 6:
                    out.add(norm)
    return out


def gram_is_importish(gram: tuple[str, ...]) -> bool:
    hits = sum(1 for t in gram if t.lower().strip(".,;:()") in IMPORTISH)
    return hits >= max(6, int(0.5 * len(gram)))


# ---------------------------------------------------------------------------
# Local embedder (pluggable; never downloads; never calls a remote API)
# ---------------------------------------------------------------------------

class Embedder(Protocol):
    backend: str
    model: str

    def embed(self, texts: list[str]) -> list[list[float]]:
        raise NotImplementedError


class UnavailableEmbedder:
    def __init__(self, reason: str) -> None:
        self.backend = None
        self.model = None
        self.reason = reason
        self.status = "UNAVAILABLE"

    def embed(self, texts: list[str]) -> list[list[float]]:
        raise RuntimeError(f"embedder UNAVAILABLE: {self.reason}")


class CallableEmbedder:
    """Test hook / plugin: any callable texts -> list of vectors."""

    def __init__(self, fn, backend: str = "plugin", model: str = "plugin") -> None:
        self._fn = fn
        self.backend = backend
        self.model = model
        self.status = "RUN"
        self.reason = None

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._fn(texts)


LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})


def _require_local_host(host: str) -> None:
    """Exact-hostname check (a prefix match would accept http://localhost.evil.example)."""
    try:
        parts = urlsplit(host)
        hostname = parts.hostname
        parts.port  # noqa: B018  (raises ValueError on a malformed port)
    except ValueError:
        raise ValueError(f"refusing non-local Ollama host: {host}") from None
    if parts.scheme != "http" or hostname not in LOCAL_HOSTNAMES or parts.username or parts.password:
        raise ValueError(f"refusing non-local Ollama host: {host}")


def _ollama_tags(host: str = "http://127.0.0.1:11434") -> list[str]:
    # Local daemon only. No pull, no remote host by default.
    _require_local_host(host)
    try:
        req = Request(host.rstrip("/") + "/api/tags", method="GET")
        with urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        names = []
        for m in data.get("models") or []:
            name = m.get("name") or m.get("model")
            if name:
                names.append(str(name))
        return names
    except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
        # Fall back to `ollama list` if the HTTP API is down.
        try:
            proc = subprocess.run(
                ["ollama", "list"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []
        tags = []
        for i, line in enumerate(proc.stdout.splitlines()):
            if i == 0 and line.lower().startswith("name"):
                continue
            parts = line.split()
            if parts:
                tags.append(parts[0])
        return tags


def _pick_ollama_tag(tags: list[str], requested: str | None) -> str | None:
    if requested:
        if requested in tags or f"{requested}:latest" in tags:
            return requested if requested in tags else f"{requested}:latest"
        return None
    lower = {t.lower(): t for t in tags}
    for cand in KNOWN_OLLAMA_EMBED_TAGS:
        if cand.lower() in lower:
            return lower[cand.lower()]
        # prefix match, e.g. nomic-embed-text:v1
        for t, orig in lower.items():
            if t.startswith(cand.lower().split(":")[0]):
                return orig
    return None


class OllamaEmbedder:
    def __init__(self, tag: str, host: str = "http://127.0.0.1:11434") -> None:
        _require_local_host(host)
        self.backend = "ollama"
        self.model = tag
        self.host = host
        self.status = "RUN"
        self.reason = None

    def embed(self, texts: list[str]) -> list[list[float]]:
        vecs: list[list[float]] = []
        url = self.host.rstrip("/") + "/api/embeddings"
        for t in texts:
            payload = json.dumps({"model": self.model, "prompt": t}).encode("utf-8")
            req = Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            vec = data.get("embedding")
            if not isinstance(vec, list):
                raise RuntimeError(f"ollama returned no embedding for tag {self.model}")
            vecs.append([float(x) for x in vec])
        return vecs


class SentenceTransformersEmbedder:
    def __init__(self, model_path: str) -> None:
        path = Path(model_path)
        if not path.exists():
            raise FileNotFoundError(f"local sentence-transformers path does not exist: {model_path}")
        # Import only after the path check. Force offline so nothing is fetched.
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore
        except ImportError as e:
            raise RuntimeError("sentence-transformers is not installed") from e
        self.backend = "sentence-transformers"
        self.model = str(path)
        self.status = "RUN"
        self.reason = None
        # local_files_only / local path: no download
        self._model = SentenceTransformer(str(path), local_files_only=True)

    def embed(self, texts: list[str]) -> list[list[float]]:
        arr = self._model.encode(texts, convert_to_numpy=True, show_progress_bar=False)
        return [row.tolist() for row in arr]


def discover_embedder(
    *,
    mode: str = "auto",
    ollama_tag: str | None = None,
    ollama_host: str = "http://127.0.0.1:11434",
    st_model_path: str | None = None,
    plugin: Embedder | None = None,
) -> Embedder:
    """Return a local embedder or an UnavailableEmbedder. Never downloads."""
    if plugin is not None:
        return plugin
    if mode in {"off", "none", "skip"}:
        return UnavailableEmbedder("embedder disabled by --embedder off")
    if mode in {"auto", "sentence-transformers"} and st_model_path:
        try:
            return SentenceTransformersEmbedder(st_model_path)
        except Exception as exc:
            if mode == "sentence-transformers":
                return UnavailableEmbedder(
                    f"sentence-transformers path unusable ({type(exc).__name__}: {exc})"
                )
            # auto: fall through to ollama
    elif mode == "sentence-transformers":
        return UnavailableEmbedder(
            "no local sentence-transformers path given; refused to download weights"
        )
    if mode in {"auto", "ollama"}:
        try:
            tags = _ollama_tags(ollama_host)
        except ValueError as exc:
            return UnavailableEmbedder(str(exc))
        tag = _pick_ollama_tag(tags, ollama_tag)
        if tag:
            return OllamaEmbedder(tag, host=ollama_host)
        if mode == "ollama":
            if ollama_tag:
                return UnavailableEmbedder(
                    f"requested Ollama tag {ollama_tag!r} is not present locally; refused to pull"
                )
            return UnavailableEmbedder(
                "ollama is reachable but no known embedding tag is present locally; refused to pull"
            )
        return UnavailableEmbedder(
            "no local embedder: sentence-transformers not configured and no local Ollama embedding tag"
        )
    return UnavailableEmbedder(f"unknown embedder mode {mode!r}")


def cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    try:
        import numpy as np

        va = np.asarray(a, dtype="float64")
        vb = np.asarray(b, dtype="float64")
        na = float(np.linalg.norm(va))
        nb = float(np.linalg.norm(vb))
        if na == 0.0 or nb == 0.0:
            return 0.0
        return float(va.dot(vb) / (na * nb))
    except ImportError:
        dot = sum(x * y for x, y in zip(a, b))
        na = sum(x * x for x in a) ** 0.5
        nb = sum(y * y for y in b) ** 0.5
        if na == 0.0 or nb == 0.0:
            return 0.0
        return dot / (na * nb)


# ---------------------------------------------------------------------------
# Sets and overlap
# ---------------------------------------------------------------------------

class DataSet:
    def __init__(
        self,
        *,
        id: str,
        role: str,
        path: Path | None,
        repo: str | None = None,
        revision: str | None = None,
        sha256: str | None = None,
        canary_guid: str | None = None,
        rows: list[dict] | None = None,
    ) -> None:
        if not isinstance(id, str) or not id.strip():
            raise ValueError("dataset id must be a nonblank string")
        for field, value in (("repo", repo), ("revision", revision), ("canary_guid", canary_guid)):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"set {id}: {field} must be a nonblank string")
        if role not in ("train", "heldout", "eval_only"):
            raise ValueError(f"invalid role {role!r}")
        self.id = id
        self.role = role
        self.path = path
        self.repo = repo
        self.revision = revision
        self.canary_guid = canary_guid
        claimed = None
        if sha256 is not None:
            if not isinstance(sha256, str) or not re.fullmatch(
                r"(?:sha256:)?[0-9a-f]{64}", sha256, re.I | re.ASCII
            ):
                raise ValueError(f"set {id}: invalid sha256")
            claimed = sha256.lower().removeprefix("sha256:")
        self.sha256 = claimed
        self.sha256_verified = False
        if rows is not None:
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ValueError(f"set {id}: rows must be a list of objects")
            self.rows = rows
        elif path is None:
            raise ValueError(f"set {id} has no path and no rows")
        else:
            self.rows, actual = _read_dataset(path)
            if claimed is not None and claimed != actual:
                raise ValueError(
                    f"set {id}: sha256 mismatch for {path}: manifest claims {claimed}, file is {actual}"
                )
            self.sha256 = actual
            self.sha256_verified = True
        if not self.rows:
            raise ValueError(f"set {id}: empty dataset")

    def to_ref(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": str(self.path) if self.path else None,
            "repo": self.repo,
            "revision": self.revision,
            "sha256": self.sha256,
            "sha256_verified": self.sha256_verified,
            "role": self.role,
            "n_rows": len(self.rows),
            "canary_guid": self.canary_guid,
        }


def _index_set(ds: DataSet, *, strip: bool) -> dict[str, Any]:
    ng_index: dict[tuple[str, ...], list[str]] = defaultdict(list)
    df: dict[tuple[str, ...], int] = defaultdict(int)
    names: dict[str, list[str]] = defaultdict(list)
    stmts: dict[str, list[str]] = defaultdict(list)
    texts: list[str] = []
    ids: list[str] = []
    canaries: list[str] = []
    row_grams: list[set[tuple[str, ...]]] = []
    short_spans: dict[tuple[str, ...], list[int]] = defaultdict(list)
    n_short = 0
    for i, r in enumerate(ds.rows):
        rid = row_id(r, ds.id, i)
        ids.append(rid)
        text = extract_ngram_text(r, strip=strip)
        texts.append(text)
        toks = tokens(text)
        grams = ngrams(toks)
        row_grams.append(grams)
        if not grams:
            n_short += 1
            if strip and toks:
                short_spans[tuple(t.casefold() for t in toks)].append(i)
        for g in grams:
            ng_index[g].append(rid)
            df[g] += 1
        dn = decl_name(r)
        if dn:
            names[dn].append(rid)
        for st in statements_from(r):
            stmts[st].append(rid)
        c = row_canary(r) or ds.canary_guid
        if c:
            canaries.append(c)
    return {
        "ids": ids,
        "texts": texts,
        "ng_index": ng_index,
        "df": df,
        "names": names,
        "stmts": stmts,
        "canaries": canaries,
        "row_grams": row_grams,
        "short_spans": short_spans,
        "n_short": n_short,
        "df_threshold": df_threshold(len(ds.rows)),
    }


def _short_containment(
    spans: dict[tuple[str, ...], list[int]], texts: list[str]
) -> tuple[set[int], set[int]]:
    """Return row positions on both sides of strict short-row containment.

    Probe only lengths present in the short index (at most 4..12). Never
    compare every pair of rows or materialize a corpus of smaller n-grams.
    """
    widths = sorted({len(span) for span in spans if len(span) >= SHORT_CONTAINMENT_MIN})
    matched: set[tuple[str, ...]] = set()
    containers: set[int] = set()
    if widths:
        for i, text in enumerate(texts):
            seq = tuple(t.casefold() for t in tokens(text))
            for width in widths:
                if width >= len(seq):
                    break
                for start in range(len(seq) - width + 1):
                    window = seq[start : start + width]
                    if window in spans:
                        matched.add(window)
                        containers.add(i)
    return {i for span in matched for i in spans[span]}, containers


def _compare_pair(
    train: DataSet,
    heldout: DataSet,
    *,
    embedder: Embedder,
    embed_threshold: float,
) -> dict[str, Any]:
    tr = _index_set(train, strip=True)
    ev = _index_set(heldout, strip=True)
    # Unstripped indexes, used only for the boilerplate-only split.
    tr_raw = _index_set(train, strip=False)
    ev_raw = _index_set(heldout, strip=False)
    train_thr = tr["df_threshold"]
    eval_thr = ev["df_threshold"]

    content_rows: set[str] = set()
    boiler_rows: set[str] = set()
    name_rows: set[str] = set()
    stmt_rows: set[str] = set()
    dup_rows: set[str] = set()
    # A short hit always requires one complete nonempty row. Keep the
    # train positions so repeated occurrences and opposing rows count once.
    short_rows, _ = _short_containment(tr["short_spans"], ev["texts"])
    _, containing_rows = _short_containment(ev["short_spans"], tr["texts"])
    short_rows.update(containing_rows)
    for span, positions in tr["short_spans"].items():
        if span in ev["short_spans"]:
            short_rows.update(positions)

    # Heldout-rare, non-import 13-grams per heldout row, and which heldout rows own each gram.
    # Frequent heldout grams (>= eval_thr rows) are template text and are left out of the
    # duplicate test so shared wrappers cannot trip it.
    ev_rare_rows: list[set[tuple[str, ...]]] = []
    gram_to_ev_rows: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for j, grams in enumerate(ev["row_grams"]):
        rare = {g for g in grams if ev["df"].get(g, 0) < eval_thr and not gram_is_importish(g)}
        ev_rare_rows.append(rare)
        for g in rare:
            gram_to_ev_rows[g].append(j)

    train_grams_by_row = tr["row_grams"]
    ev_grams_for = ev["ng_index"]
    ev_df = ev["df"]
    ev_raw_index = ev_raw["ng_index"]
    ev_raw_df = ev_raw["df"]
    tr_raw_df = tr_raw["df"]
    raw_thr_t = tr_raw["df_threshold"]
    raw_thr_e = ev_raw["df_threshold"]

    for i, r in enumerate(train.rows):
        rid = tr["ids"][i]
        official_hit = False
        boiler_hit = False
        for g in train_grams_by_row[i]:
            if tr["df"][g] >= train_thr:
                boiler_hit = boiler_hit or bool(ev_grams_for.get(g) or ev_raw_index.get(g))
                continue
            if gram_is_importish(g):
                boiler_hit = boiler_hit or bool(ev_grams_for.get(g) or ev_raw_index.get(g))
                continue
            if ev_grams_for.get(g):
                # filter eval-side DF boilerplate
                if ev_df.get(g, 0) >= eval_thr:
                    boiler_hit = True
                    continue
                official_hit = True
                break
        if not official_hit:
            # raw-side overlap that vanished after strip = boilerplate-only
            raw_grams = tr_raw["row_grams"][i]
            for g in raw_grams:
                if ev_raw_index.get(g):
                    if tr_raw_df[g] >= raw_thr_t or ev_raw_df.get(g, 0) >= raw_thr_e or gram_is_importish(g):
                        boiler_hit = True
                    elif g in train_grams_by_row[i]:
                        # Raw content overlap that is NOT frequent, NOT import-like and still
                        # present after stripping on the train side: this is content, not
                        # boilerplate, so it must not be excused.
                        official_hit = True
                        break
                    else:
                        # Overlap that exists only before stripping: wrapper/header text.
                        boiler_hit = True
        # Heldout duplicate: the train row reproduces >= ROW_DUP_FRAC of a heldout row's rare
        # 13-grams. Train-side DF does not excuse this (an item copied 5+ times into train has
        # train DF >= the boilerplate threshold but is still the heldout item).
        dup_hit = False
        if not official_hit:
            shared: Counter = Counter()
            for g in train_grams_by_row[i]:
                for j in gram_to_ev_rows.get(g, ()):
                    shared[j] += 1
            for j, k in shared.items():
                if ev_rare_rows[j] and k / len(ev_rare_rows[j]) >= ROW_DUP_FRAC:
                    dup_hit = True
                    break
        if dup_hit:
            dup_rows.add(rid)
        if official_hit or dup_hit or i in short_rows:
            content_rows.add(rid)
        elif boiler_hit:
            boiler_rows.add(rid)

        dn = decl_name(r)
        if dn and ev["names"].get(dn):
            name_rows.add(rid)
            content_rows.add(rid)
        for st in statements_from(r):
            if ev["stmts"].get(st):
                stmt_rows.add(rid)
                content_rows.add(rid)

    # Canaries: a heldout canary GUID must not appear in any train text
    # (raw, so a canary hidden in a system prompt still counts).
    canary_hits = 0
    canaries = list(dict.fromkeys(ev["canaries"] + ([heldout.canary_guid] if heldout.canary_guid else [])))
    if canaries:
        haystacks: list[str] = []
        for row in train.rows:
            # Explicit markers may be shorter than extract_text's cutoff.
            _collect_strings(row, haystacks, raw=True)
        for c in canaries:
            marker = re.compile(rf"(?<![\w-]){re.escape(c)}(?![\w-])")
            if any(marker.search(field) for field in haystacks):
                canary_hits += 1

    # Embeddings on stripped text
    emb_hits: int | None
    if getattr(embedder, "status", "UNAVAILABLE") == "RUN":
        t_vecs = embedder.embed(tr["texts"]) if tr["texts"] else []
        e_vecs = embedder.embed(ev["texts"]) if ev["texts"] else []
        emb_rows = 0
        for i, tv in enumerate(t_vecs):
            for evv in e_vecs:
                if cosine(tv, evv) >= embed_threshold:
                    emb_rows += 1
                    content_rows.add(tr["ids"][i])
                    break
        emb_hits = emb_rows
    else:
        emb_hits = None

    # boilerplate_only must not also be content
    boiler_only = boiler_rows - content_rows
    return {
        "heldout_id": heldout.id,
        "train_id": train.id,
        "n_train_rows": len(train.rows),
        "n_heldout_rows": len(heldout.rows),
        "n_short_train_rows": tr["n_short"],
        "n_short_heldout_rows": ev["n_short"],
        # recomputed by _fix_content_count (13-gram only); this is the placeholder before that call
        "hits_13gram_content": 0,
        "hits_heldout_duplicate": len(dup_rows),
        "hits_short_exact": len(short_rows),
        "hits_13gram_boilerplate_only": len(boiler_only),
        "hits_exact_name": len(name_rows),
        "hits_exact_statement": len(stmt_rows),
        "hits_embedding": emb_hits,
        "hits_canary": canary_hits,
        "content_vs_boilerplate": {
            "content_rows": len(content_rows),
            "boilerplate_only_rows": len(boiler_only),
        },
        "_content_row_ids": sorted(content_rows),
    }


def _fix_content_count(pair: dict[str, Any], train: DataSet, heldout: DataSet) -> dict[str, Any]:
    """Recompute hits_13gram_content as rows with a stripped, non-boilerplate 13-gram hit.

    The compare function folds name/statement/embedding into content_rows for
    fail decisions. The published 13-gram content count should be the n-gram
    hits only. Recompute here so the schema field means what it says.
    """
    # For hits_13gram_content we recount n-gram only.
    tr_thr = df_threshold(len(train.rows))
    ev_idx = _index_set(heldout, strip=True)
    ev_thr = ev_idx["df_threshold"]
    train_df: dict[tuple[str, ...], int] = defaultdict(int)
    row_grams: list[set[tuple[str, ...]]] = []
    for r in train.rows:
        g = ngrams(tokens(extract_ngram_text(r, strip=True)))
        row_grams.append(g)
        for gram in g:
            train_df[gram] += 1
    ngram_rows = 0
    for gset in row_grams:
        hit = False
        for g in gset:
            if train_df[g] >= tr_thr or gram_is_importish(g):
                continue
            if ev_idx["ng_index"].get(g) and ev_idx["df"].get(g, 0) < ev_thr:
                hit = True
                break
        if hit:
            ngram_rows += 1
    pair["hits_13gram_content"] = ngram_rows
    return pair


def run_decontam(
    trains: list[DataSet],
    heldouts: list[DataSet],
    *,
    embedder: Embedder,
    embed_threshold: float = DEFAULT_EMBED_THRESHOLD,
    status: str = "DRAFT",
) -> dict[str, Any]:
    if not trains:
        raise ValueError("at least one train set is required")
    if not heldouts:
        raise ValueError("at least one heldout/eval set is required")
    emb_status = getattr(embedder, "status", "UNAVAILABLE")
    emb_reason = getattr(embedder, "reason", None)
    per: list[dict[str, Any]] = []
    n_short_train = n_short_heldout = 0
    for ho_index, ho in enumerate(heldouts):
        for tr_index, tr in enumerate(trains):
            pair = _compare_pair(tr, ho, embedder=embedder, embed_threshold=embed_threshold)
            # Each input set contributes its size once, independent of
            # the number of opposing sets or the uniqueness of set IDs.
            if ho_index == 0:
                n_short_train += pair["n_short_train_rows"]
            if tr_index == 0:
                n_short_heldout += pair["n_short_heldout_rows"]
            pair = _fix_content_count(pair, tr, ho)
            # drop internal keys from published pair
            pair.pop("_content_row_ids", None)
            per.append(pair)

    def _sum(field: str) -> int | None:
        vals = [p[field] for p in per]
        if all(v is None for v in vals):
            return None
        return int(sum(v or 0 for v in vals))

    totals = {
        "hits_13gram_content": _sum("hits_13gram_content") or 0,
        "hits_heldout_duplicate": _sum("hits_heldout_duplicate") or 0,
        "hits_short_exact": _sum("hits_short_exact") or 0,
        "hits_13gram_boilerplate_only": _sum("hits_13gram_boilerplate_only") or 0,
        "hits_exact_name": _sum("hits_exact_name") or 0,
        "hits_exact_statement": _sum("hits_exact_statement") or 0,
        "hits_embedding": _sum("hits_embedding"),
        "hits_canary": _sum("hits_canary") or 0,
        "n_short_train_rows": n_short_train,
        "n_short_heldout_rows": n_short_heldout,
    }
    fail_reasons: list[str] = []
    if totals["hits_13gram_content"]:
        fail_reasons.append(f"{totals['hits_13gram_content']} train row(s) share a content 13-gram with a heldout/eval row")
    if totals["hits_heldout_duplicate"]:
        fail_reasons.append(f"{totals['hits_heldout_duplicate']} train row(s) duplicate a heldout/eval row (>= {ROW_DUP_FRAC:g} of its rare 13-grams), even though the grams are frequent in train")
    if totals["hits_short_exact"]:
        fail_reasons.append(
            f"{totals['hits_short_exact']} train row(s) share an exact short row with a heldout/eval row "
            f"(whole-row equality or contiguous containment of {SHORT_CONTAINMENT_MIN}–{NGRAM - 1} tokens)"
        )
    if totals["hits_exact_name"]:
        fail_reasons.append(f"{totals['hits_exact_name']} train row(s) share an exact declaration name with a heldout/eval row")
    if totals["hits_exact_statement"]:
        fail_reasons.append(f"{totals['hits_exact_statement']} train row(s) share an exact declaration head with a heldout/eval row")
    if totals["hits_embedding"]:
        fail_reasons.append(f"{totals['hits_embedding']} train row(s) exceed the embedding cosine threshold against a heldout/eval row")
    if totals["hits_canary"]:
        fail_reasons.append(f"{totals['hits_canary']} heldout canary GUID(s) appear in train text")

    ngram_run = "RUN"
    verdict = "FAIL" if fail_reasons else "PASS"
    if verdict == "PASS":
        rotation_verdict = "CLEAN"
    else:
        rotation_verdict = "CONTAMINATED"

    canary_n = 0
    canary_found = totals["hits_canary"]
    for ho in heldouts:
        if ho.canary_guid:
            canary_n += 1
        for r in ho.rows:
            if row_canary(r):
                canary_n += 1
    # unique count is fine as a lower bound; expose what we checked
    canary_status = "RUN" if canary_n else "SKIPPED"

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status,
        "verdict": verdict,
        "rotation_verdict": rotation_verdict,
        "n": NGRAM,
        "methods": {
            "ngram": {
                "n": NGRAM,
                "status": ngram_run,
                "normalization": 'NFC, " ".join(text.split()), n=13 locked; system/developer prompts excluded, metadata allowlisted',
                "boilerplate_rule": (
                    f"an n-gram appearing in at least max({BOILERPLATE_DF_MIN}, "
                    f"{BOILERPLATE_DF_FRAC}*n_rows) rows of a set is ignored; "
                    "SFT wrappers and import/open/namespace/section/prelude headers are stripped before matching; "
                    "n is never loosened"
                ),
                "wrapper_and_import_strip": True,
                "short_row_policy": (
                    f"rows under {NGRAM} tokens are counted once per set. hits_short_exact counts "
                    "train rows per pair with a nonempty, casefolded whole-row match or a complete "
                    f"short row of at least {SHORT_CONTAINMENT_MIN} tokens as a contiguous subsequence "
                    "of a longer row in either direction. Other short-row overlap is UNKNOWN."
                ),
                "heldout_duplicate_rule": (
                    f"a train row sharing >= {ROW_DUP_FRAC:g} of a heldout row's heldout-rare 13-grams "
                    "fails even when those grams are train-frequent"
                ),
            },
            "embedding": {
                "status": emb_status,
                "backend": getattr(embedder, "backend", None),
                "model": getattr(embedder, "model", None),
                "threshold": embed_threshold,
                "unavailable_reason": emb_reason if emb_status == "UNAVAILABLE" else None,
                "remote_api": False,
            },
            "canary": {
                "status": canary_status,
                "reason": None if canary_n else "no canary GUID was supplied for any heldout set",
                "n_canaries_checked": canary_n,
                "n_canaries_found_in_train": canary_found,
            },
        },
        "thresholds": {
            "ngram_n": NGRAM,
            "boilerplate_df_frac": BOILERPLATE_DF_FRAC,
            "boilerplate_df_min": BOILERPLATE_DF_MIN,
            "embedding_cosine": embed_threshold,
        },
        "train_sets": [t.to_ref() for t in trains],
        "heldout_sets": [h.to_ref() for h in heldouts],
        "per_heldout": per,
        "totals": totals,
        "fail_reasons": fail_reasons,
        "notes": (
            "n=13 was not loosened. SFT wrappers and import headers were stripped before matching. "
            "Boilerplate-only 13-gram hits do not fail the gate, but a train row that duplicates a heldout row does. "
            "Short rows match by equality or contiguous whole-row containment (4–12 tokens). "
            "Other short-row overlap is UNKNOWN. "
            "Embedding similarity, when UNAVAILABLE, is skipped and does not by itself fail or pass the gate. "
            "rotation_verdict maps PASS->CLEAN and FAIL->CONTAMINATED for "
            "SZLHOLDINGS/szl-heldout-rotation-private rotation-schema.json."
        ),
    }


def canonical_dumps(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True).encode("utf-8") + b"\n"


def write_verdict(path: Path, verdict: dict[str, Any]) -> str:
    data = canonical_dumps(verdict)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha256_bytes(data)


def load_manifest(path: Path) -> list[DataSet]:
    obj = json.loads(path.read_text())
    if isinstance(obj, list):
        obj = {"sets": obj}
    if not isinstance(obj, dict):
        raise ValueError("manifest must be an array or object")
    groups = {"sets": None, "train_sets": "train", "heldouts": "heldout", "heldout_sets": "heldout"}
    keys = obj.keys() & groups.keys()
    if not keys or ("sets" in keys and len(keys) > 1) or {"heldouts", "heldout_sets"} <= keys:
        raise ValueError("expected sets or unambiguous train_sets/heldouts arrays")

    out: list[DataSet] = []
    for key, default_role in groups.items():
        entries = obj.get(key, [])
        if not isinstance(entries, list):
            raise ValueError(f"{key} must be an array")
        for s in entries:
            if not isinstance(s, dict) or not isinstance(s.get("path"), str) or not s["path"].strip():
                raise ValueError(f"{key} entries must be objects with a nonblank path")
            role = s.get("role", default_role)
            if default_role == "train" and role != "train":
                raise ValueError(f"role conflicts with {key}")
            if default_role == "heldout" and role not in ("heldout", "eval_only"):
                raise ValueError(f"role conflicts with {key}")
            if "sha256" in s and s["sha256"] is None:
                raise ValueError("manifest sha256 cannot be null")
            p = Path(s["path"])
            if not p.is_absolute():
                p = (path.parent / p).resolve()
            out.append(DataSet(
                id=s.get("id", p.stem),
                role=role,
                path=p,
                repo=s.get("repo"),
                revision=s.get("revision"),
                sha256=s.get("sha256"),
                canary_guid=s.get("canary_guid"),
            ))
    if not out:
        raise ValueError("manifest has no datasets")
    return out


def _set_from_path(raw: str, role: str) -> DataSet:
    # Accept "id=path" or just a path.
    if "=" in raw and not raw.startswith("/") and not raw.startswith("./") and not raw.startswith("../"):
        sid, pth = raw.split("=", 1)
    else:
        pth = raw
        sid = Path(pth).stem
    p = Path(pth)
    return DataSet(id=sid, role=role, path=p)


def build_rotation_summary(verdict: dict[str, Any], receipt_sha256: str, verdict_path: Path | None,
                           rotation_revision_inspected: str | None = None) -> dict[str, Any]:
    """Fields Rikuy can copy into a rotation-schema.json set entry."""
    sets = []
    for ho in verdict["heldout_sets"]:
        # per-heldout: FAIL if any pair with this heldout failed content/canary/embed/name
        pairs = [p for p in verdict["per_heldout"] if p["heldout_id"] == ho["id"]]
        dirty = any(
            p["hits_13gram_content"]
            or p["hits_heldout_duplicate"]
            or p["hits_short_exact"]
            or p["hits_exact_name"]
            or p["hits_exact_statement"]
            or (p["hits_embedding"] or 0)
            or p["hits_canary"]
            for p in pairs
        )
        sets.append(
            {
                "name": ho["id"],
                "sha256": ho.get("sha256"),
                "n_probes": ho["n_rows"],
                "canary_guid": ho.get("canary_guid"),
                "decontam_verdict": "CONTAMINATED" if dirty else "CLEAN",
                "decontam_receipt": receipt_sha256,
            }
        )
    return {
        "schema_note": "Populate sets[] on a szl.heldout.rotation/v1 document. Do not publish. Repo stays private.",
        "rotation_repo": "SZLHOLDINGS/szl-heldout-rotation-private",
        # Only what the caller says was inspected; never a baked-in revision.
        "rotation_revision_inspected": rotation_revision_inspected or "UNKNOWN",
        "decontam_verdict": verdict["rotation_verdict"],
        "decontam_receipt": receipt_sha256,
        "contamination_verdict_path": str(verdict_path) if verdict_path else None,
        "sets": sets,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="13-gram + local-embedding decontamination (n locked at 13).")
    p.add_argument("--train", action="append", default=[], help="Train jsonl path, or id=path. Repeatable.")
    p.add_argument("--heldout", action="append", default=[], help="Heldout/eval/rotation-batch jsonl path, or id=path. Repeatable.")
    p.add_argument("--manifest", type=Path, help="pins manifest JSON with sets[].")
    p.add_argument("--out", type=Path, required=True, help="Write contamination_verdict.json here.")
    p.add_argument("--rotation-summary", type=Path, help="Write CLEAN/CONTAMINATED fields for a rotation cycle.")
    p.add_argument("--embedder", default="auto", choices=["auto", "off", "ollama", "sentence-transformers"])
    p.add_argument("--ollama-tag", default=None, help="Use this local Ollama tag only if already present. Never pull.")
    p.add_argument("--ollama-host", default="http://127.0.0.1:11434")
    p.add_argument("--st-model-path", default=None, help="Local sentence-transformers directory already on disk.")
    p.add_argument("--embedding-threshold", type=float, default=DEFAULT_EMBED_THRESHOLD)
    p.add_argument("--n", type=int, default=NGRAM, help="Must be 13. Any other value is refused.")
    p.add_argument("--status", default="DRAFT", choices=["DRAFT", "FINAL", "EXAMPLE"])
    p.add_argument("--rotation-revision-inspected", default=None,
                   help="Revision of the rotation repo that was actually inspected; recorded as UNKNOWN if omitted.")
    args = p.parse_args(argv)

    if args.n != NGRAM:
        p.error(f"n is locked at {NGRAM}; refusing --n {args.n}. Do not loosen n.")

    sets: list[DataSet] = []
    try:
        if args.manifest:
            sets.extend(load_manifest(args.manifest))
        for raw in args.train:
            sets.append(_set_from_path(raw, "train"))
        for raw in args.heldout:
            sets.append(_set_from_path(raw, "heldout"))
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"decontam: refusing to run: {exc}\n")
        return 2

    trains = [s for s in sets if s.role == "train"]
    heldouts = [s for s in sets if s.role in {"heldout", "eval_only"}]
    if not trains or not heldouts:
        p.error("need at least one train set and one heldout/eval_only set (--train/--heldout or --manifest)")

    embedder = discover_embedder(
        mode=args.embedder,
        ollama_tag=args.ollama_tag,
        ollama_host=args.ollama_host,
        st_model_path=args.st_model_path,
    )
    verdict = run_decontam(
        trains,
        heldouts,
        embedder=embedder,
        embed_threshold=args.embedding_threshold,
        status=args.status,
    )
    digest = write_verdict(args.out, verdict)
    sys.stderr.write(f"wrote {args.out} sha256={digest} verdict={verdict['verdict']} rotation_verdict={verdict['rotation_verdict']}\n")
    if args.rotation_summary:
        summary = build_rotation_summary(verdict, digest, args.out, args.rotation_revision_inspected)
        args.rotation_summary.write_bytes(canonical_dumps(summary))
        sys.stderr.write(f"wrote {args.rotation_summary}\n")
    return 0 if verdict["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
