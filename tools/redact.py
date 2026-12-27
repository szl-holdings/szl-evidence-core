#!/usr/bin/env python3
"""Fail-closed PII redaction for Saywa's #4 live-eval sampler.

Local tool only. Does not send text to any model or remote API.
If a high-risk pattern cannot be safely redacted, the sample is dropped
rather than stored. Name detection is heuristic and incomplete; it is
not a guarantee.

Usage:
  python tools/redact.py --text "..."
  python tools/redact.py --jsonl samples.jsonl --out samples.redacted.jsonl
  See docs/RETENTION.md for --deletion-receipt and its required inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# Sensitive JSON keys are wiped entirely (fail-closed).
SENSITIVE_KEYS = {
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "authorization",
    "cookie",
    "set-cookie",
    "session",
    "ssn",
    "social_security",
    "credit_card",
    "card_number",
    "cvv",
    "private_key",
    "email",
    "e-mail",
    "phone",
    "phone_number",
    "mobile",
    "ip",
    "ip_address",
    "client_ip",
    "user_email",
    "token",
    "pwd",
    "passphrase",
    "client_secret",
    "secret_key",
    "user_name",
    "username",
    "full_name",
    "display_name",
}

PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----",
    re.S,
)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")
GITHUB_PAT_RE = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")
HF_TOKEN_RE = re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")
# sk-..., sk-proj-..., sk-svcacct-...: the body may contain '-' and '_'.
OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_\-]{19,}")
STRIPE_KEY_RE = re.compile(r"\b[spr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")
BEARER_RE = re.compile(r"(?i)\b(?:bearer)\s+[A-Za-z0-9\-._~+/]+=*")
# Compact JWT-like strings, including unsigned tokens. Match the encoded
# JSON header shape without decoding or authenticating the contents.
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:eyJ|eyA|ewo|ew0|ewk)[A-Za-z0-9_-]*={0,2}\."
    r"[A-Za-z0-9_-]+={0,2}\.[A-Za-z0-9_-]*={0,2}"
)
# Quoted values are explicit assignments. Wipe even short values and
# preserve the delimiters. Keep the prose thresholds for unquoted text.
_SECRET_KEYS = (r"api[_-]?key|apikey|auth(?:orization)?|access[_-]?token|refresh[_-]?token|"
                r"client[_-]?secret|secret[_-]?key|secret|token")
_PASSWORD_KEYS = r"passwd|password|pwd|passphrase"
ASSIGNED_SECRET_RE = re.compile(
    r"""(?ix)
    (?P<pre>["']?\b(?:(?P<pw>""" + _PASSWORD_KEYS + r""")|(?:""" + _SECRET_KEYS + r"""))\b["']?\s*[:=]\s*)
    (?:
        (?P<quote>["'])
        (?!\[REDACTED_ASSIGNED_SECRET\](?P=quote))
        (?:\\[\s\S]|(?!(?P=quote))[^\\])*
        (?:(?P=quote)|(?P<unterminated>\\?\Z))
      | (?!["']|\[REDACTED_)(?(pw)[^\s'"\\]{4,}|[^\s'"\\]{8,})
    )
    """
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
# US and simple international. Requires a separator so Lean identifiers are not eaten.
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-])\d{3}[\s.\-]\d{4}(?!\w)"
)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
# Take a whole candidate before validating it. Matching a partial address
# can expose its prefix or suffix. A single final colon is punctuation,
# while a trailing double colon is part of the address.
IPV6_RE = re.compile(
    r"(?<!\w)(?=[0-9a-fA-F]{1,4}:|::)[0-9a-fA-F:]{2,39}"
    r"(?:(?:\.[0-9]{1,3}){3})?(?<![^:]:)(?!\w)(?:%[a-zA-Z0-9_-]+)?"
)
# Conservative name cues only. Not a NER model.
_TITLE = r"(?:mr|mrs|ms|mx|dr|prof)\.?\s+"
NAME_RE = re.compile(
    rf"\b(?i:(?:my name is|i am|i'm|this is)\s+(?:{_TITLE}|(?!{_TITLE}))|{_TITLE})"
    r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b"
)

# Order matters: keys and PEMs first, then contact identifiers, then names.
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("PEM_KEY", PEM_RE),
    ("BEARER", BEARER_RE),
    ("JWT", JWT_RE),
    ("AWS_ACCESS_KEY", AWS_KEY_RE),
    ("GITHUB_PAT", GITHUB_PAT_RE),
    ("GITHUB_TOKEN", GITHUB_TOKEN_RE),
    ("HF_TOKEN", HF_TOKEN_RE),
    ("SLACK_TOKEN", SLACK_TOKEN_RE),
    ("ANTHROPIC_KEY", ANTHROPIC_KEY_RE),
    ("OPENAI_KEY", OPENAI_KEY_RE),
    ("STRIPE_KEY", STRIPE_KEY_RE),
    ("ASSIGNED_SECRET", ASSIGNED_SECRET_RE),
    ("EMAIL", EMAIL_RE),
    ("PHONE", PHONE_RE),
    ("IPV6", IPV6_RE),
    ("IPV4", IPV4_RE),
    ("NAME", NAME_RE),
]

HIGH_RISK = {
    "PEM_KEY",
    "AWS_ACCESS_KEY",
    "GITHUB_PAT",
    "GITHUB_TOKEN",
    "HF_TOKEN",
    "SLACK_TOKEN",
    "ANTHROPIC_KEY",
    "OPENAI_KEY",
    "STRIPE_KEY",
    "BEARER",
    "JWT",
    "ASSIGNED_SECRET",
}
_HIGH_RISK_PATTERNS = [(k, p) for k, p in RULES if k in HIGH_RISK]


@dataclass
class RedactionResult:
    text: str
    kinds: list[str] = field(default_factory=list)
    dropped: bool = False
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "text": None if self.dropped else self.text,
            "kinds": list(self.kinds),
            "dropped": self.dropped,
            "reason": self.reason,
        }


def _replace(match: re.Match[str], kind: str) -> str:
    if kind == "ASSIGNED_SECRET":
        if match.group("unterminated") is not None:
            raise ValueError("unterminated quoted assignment")
        quote = match.group("quote") or ""
        return match.group("pre") + quote + "[REDACTED_ASSIGNED_SECRET]" + quote
    if kind == "NAME":
        return match.group(0)[:match.start(1) - match.start()] + "[REDACTED_NAME]"
    return f"[REDACTED_{kind}]"


def redact_text(text: str, *, fail_closed: bool = True) -> RedactionResult:
    if text is None:
        return RedactionResult(text="", dropped=True, reason="null_text")
    if not isinstance(text, str):
        text = str(text)
    kinds: list[str] = []
    out = text
    try:
        for kind, pat in RULES:
            def _sub(m: re.Match[str], kind=kind) -> str:
                if kind == "IPV6":
                    try:
                        ipaddress.IPv6Address(m.group())
                    except ipaddress.AddressValueError:
                        return m.group()
                kinds.append(kind)
                return _replace(m, kind)

            out = pat.sub(_sub, out)
        # Fail-closed residual check: every HIGH_RISK pattern is re-run over the output. A
        # match that survived redaction (a rule bug, or a replacement that re-formed a
        # secret) drops the whole sample instead of storing it.
        if fail_closed:
            leftover = [k for k, pat in _HIGH_RISK_PATTERNS if pat.search(out)]
            if "-----BEGIN" in out and "PRIVATE KEY" in out and "PEM_KEY" not in leftover:
                leftover.append("PEM_KEY")
            if leftover:
                return RedactionResult(
                    text="",
                    kinds=kinds,
                    dropped=True,
                    reason="residual_high_risk:" + ",".join(leftover),
                )
        # de-dup kinds, preserve order
        seen = set()
        uniq = []
        for k in kinds:
            if k not in seen:
                seen.add(k)
                uniq.append(k)
        return RedactionResult(text=out, kinds=uniq)
    except Exception as exc:  # fail-closed
        if fail_closed:
            return RedactionResult(text="", dropped=True, reason=f"redact_error:{type(exc).__name__}")
        raise


def _wipe_sensitive_key(key: str) -> bool:
    k = key.lower().replace("-", "_")
    if k in SENSITIVE_KEYS:
        return True
    if k.endswith("_token") or k.endswith("_secret") or k.endswith("_password"):
        return True
    return False


def redact_obj(obj: Any, *, fail_closed: bool = True) -> tuple[Any, list[str], bool, str | None]:
    """Walk JSON-like structures. Returns (value, kinds, dropped, reason)."""
    kinds: list[str] = []

    def walk(v: Any) -> Any:
        if isinstance(v, str):
            r = redact_text(v, fail_closed=fail_closed)
            kinds.extend(r.kinds)
            if r.dropped:
                raise _Drop(r.reason or "dropped")
            return r.text
        if isinstance(v, dict):
            out: dict[str, Any] = {}
            for k, val in v.items():
                # A credential can itself be a JSON key. Renaming such keys
                # can collapse distinct fields, so drop the entire sample.
                if isinstance(k, str):
                    key = redact_text(k, fail_closed=fail_closed)
                    if key.dropped or key.text != k:
                        kinds.extend(key.kinds)
                        raise _Drop(key.reason or "sensitive_key_name")
                if isinstance(k, str) and _wipe_sensitive_key(k):
                    kinds.append("SENSITIVE_FIELD")
                    out[k] = "[REDACTED_FIELD]"
                    continue
                out[k] = walk(val)
            return out
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    try:
        redacted = walk(obj)
    except _Drop as d:
        return None, list(dict.fromkeys(kinds)), True, d.reason
    return redacted, list(dict.fromkeys(kinds)), False, None


class _Drop(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


RETENTION_CLASSES = {
    "private_raw", "redacted_live_sample", "live_eval_score", "aggregate_metrics",
    "deletion_receipt", "contamination_verdict", "lineage_manifest", "training_pin",
    "frozen_heldout", "encrypted_backup",
}
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")


def deletion_receipt(
    *,
    data_class: str,
    count: int,
    object_digests: list[str],
    method: str,
    verification: str,
    deleted_at: str,
    operator: str,
    inventory_sha256: str | None = None,
) -> dict[str, Any]:
    """Format a caller's completed absence check. Never delete or probe objects."""
    if not isinstance(data_class, str) or data_class not in RETENTION_CLASSES:
        raise ValueError("invalid retention class")
    if method not in ("unlink", "shred", "object_store_lifecycle"):
        raise ValueError("invalid deletion method")
    if verification not in ("stat_absent", "list_absent"):
        raise ValueError("a completed absence check is required for all objects")
    if not isinstance(operator, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", operator):
        raise ValueError("operator must be an opaque identifier")
    checked = redact_text(operator)
    if checked.dropped or checked.kinds:
        raise ValueError("unsafe operator identifier")
    timestamp = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
    if not isinstance(deleted_at, str) or not re.fullmatch(timestamp, deleted_at):
        raise ValueError("deleted_at must be a UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format")
    try:
        when = datetime.fromisoformat(deleted_at[:-1] + "+00:00")
    except ValueError:
        raise ValueError("invalid deletion timestamp") from None
    if when > datetime.now(timezone.utc):
        raise ValueError("deletion timestamp is in the future")
    if (type(count) is not int or count <= 0
            or not isinstance(object_digests, list) or len(object_digests) != count):
        raise ValueError("supply one object digest per item and a positive count")
    if any(not isinstance(d, str) or not SHA256_RE.fullmatch(d) for d in object_digests):
        raise ValueError("invalid object SHA-256")
    if inventory_sha256 is not None and (
        not isinstance(inventory_sha256, str) or not SHA256_RE.fullmatch(inventory_sha256)
    ):
        raise ValueError("invalid inventory SHA-256")

    receipt = {
        "schema": "szl.deletion_receipt/v1",
        "receipt_type": "deletion",
        "schema_version": "1.0.0",
        "data_class": data_class,
        "items_count": count,
        "object_digests": [d.lower() for d in object_digests],
        "deleted_at": deleted_at,
        "method": method,
        "operator": operator,
        "verification": verification,
        "verification_source": "caller_reported",
        "inventory_sha256": inventory_sha256.lower() if inventory_sha256 else None,
    }
    # Both names refer to the same body, excluding both self-hash fields.
    blob = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    receipt["digest"] = receipt["receipt_sha256"] = hashlib.sha256(blob).hexdigest()
    return receipt


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Fail-closed PII redaction for the #4 sampler.")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--text", help="Redact a single string and print JSON.")
    mode.add_argument("--jsonl", type=Path, help="Redact each JSONL row.")
    mode.add_argument("--deletion-receipt", action="store_true",
                      help="Format caller-reported results only. See docs/RETENTION.md.")
    p.add_argument("--out", type=Path, help="Output path.")
    receipt_args = p.add_argument_group("required for --deletion-receipt")
    receipt_args.add_argument("--class", dest="data_class")
    receipt_args.add_argument("--count")
    receipt_args.add_argument("--object-digest", action="append", dest="object_digests",
                              help="Repeat once per object, in inventory order.")
    receipt_args.add_argument("--method")
    receipt_args.add_argument("--verification", help="Completed absence check for every object.")
    receipt_args.add_argument("--deleted-at")
    receipt_args.add_argument("--operator")
    args = p.parse_args(argv)

    if args.deletion_receipt:
        if not args.count or not re.fullmatch(r"[0-9]{1,18}", args.count):
            p.error("a positive decimal count is required")
        try:
            rec = deletion_receipt(
                data_class=args.data_class, count=int(args.count), object_digests=args.object_digests,
                method=args.method, verification=args.verification, deleted_at=args.deleted_at,
                operator=args.operator,
            )
        except ValueError as exc:
            p.error(str(exc))
        text = json.dumps(rec, indent=2, sort_keys=True) + "\n"
        if args.out:
            with args.out.open("x", encoding="utf-8") as stream:
                stream.write(text)
        else:
            sys.stdout.write(text)
        return 0

    if args.text is not None:
        r = redact_text(args.text)
        sys.stdout.write(json.dumps(r.as_dict(), indent=2) + "\n")
        return 2 if r.dropped else 0

    if args.jsonl:
        out_rows = []
        dropped = 0
        with args.jsonl.open() as f:
            for line in f:
                if not line.strip():
                    continue
                obj = json.loads(line)
                red, kinds, was_dropped, reason = redact_obj(obj)
                if was_dropped:
                    dropped += 1
                    out_rows.append({"dropped": True, "reason": reason, "kinds": kinds})
                else:
                    if isinstance(red, dict):
                        red = dict(red)
                        red["_redaction_kinds"] = kinds
                    out_rows.append(red)
        if args.out:
            with args.out.open("w") as f:
                for row in out_rows:
                    f.write(json.dumps(row, ensure_ascii=True) + "\n")
        else:
            for row in out_rows:
                sys.stdout.write(json.dumps(row, ensure_ascii=True) + "\n")
        return 2 if dropped else 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
