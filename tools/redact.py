#!/usr/bin/env python3
"""Fail-closed PII redaction for Saywa's #4 live-eval sampler.

Local tool only. Does not send text to any model or remote API.
If a high-risk pattern cannot be safely redacted, the sample is dropped
rather than stored. Name detection is heuristic and incomplete; it is
not a guarantee.

Usage:
  python tools/redact.py --text "..."
  python tools/redact.py --jsonl samples.jsonl --out samples.redacted.jsonl
  python tools/redact.py --deletion-receipt --class redacted_production_samples --count 12 --out receipt.json
"""
from __future__ import annotations

import argparse
import hashlib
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
OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
BEARER_RE = re.compile(r"(?i)\b(?:bearer)\s+[A-Za-z0-9\-._~+/]+=*")
# Generic assigned-token shapes: api_key=..., token=..., including quoted values.
ASSIGNED_SECRET_RE = re.compile(
    r"(?i)\b((?:api[_-]?key|auth(?:orization)?|access[_-]?token|secret|token|password|passwd)\s*[:=]\s*)(['\"]?)([^\s'\"]{8,})\2"
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
# US and simple international. Requires a separator so Lean identifiers are not eaten.
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-])\d{3}[\s.\-]\d{4}(?!\w)"
)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
# Compressed IPv6, including the documentation prefix 2001:db8::/32.
IPV6_RE = re.compile(
    r"\b(?:(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4})\b"
)
# Conservative name cues only. Not a NER model.
NAME_RE = re.compile(
    r"\b(?:(?:my name is|i am|i'm|this is)\s+|"
    r"(?:mr|mrs|ms|mx|dr|prof)\.?\s+)"
    r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b"
)

# Order matters: keys and PEMs first, then contact identifiers, then names.
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("PEM_KEY", PEM_RE),
    ("AWS_ACCESS_KEY", AWS_KEY_RE),
    ("GITHUB_PAT", GITHUB_PAT_RE),
    ("GITHUB_TOKEN", GITHUB_TOKEN_RE),
    ("HF_TOKEN", HF_TOKEN_RE),
    ("SLACK_TOKEN", SLACK_TOKEN_RE),
    ("ANTHROPIC_KEY", ANTHROPIC_KEY_RE),
    ("OPENAI_KEY", OPENAI_KEY_RE),
    ("BEARER", BEARER_RE),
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
    "BEARER",
    "ASSIGNED_SECRET",
}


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


# Placeholders must not themselves be treated as leftover secrets.
_REDACTED_PLACEHOLDER_RE = re.compile(r"\[REDACTED_[A-Z_]+\]")


def residual_high_risk(text: str) -> list[str]:
    """Return HIGH_RISK kinds still present in text (after stripping placeholders)."""
    probe = _REDACTED_PLACEHOLDER_RE.sub("", text)
    leftover: list[str] = []
    if "-----BEGIN" in probe and "PRIVATE KEY" in probe:
        leftover.append("PEM_KEY")
    by_kind = {kind: pat for kind, pat in RULES}
    for kind in HIGH_RISK:
        pat = by_kind.get(kind)
        if pat is not None and pat.search(probe) and kind not in leftover:
            leftover.append(kind)
    return leftover


def _replace(match: re.Match[str], kind: str) -> str:
    if kind == "ASSIGNED_SECRET":
        # Keep the key name, operator, and any quotes; wipe the value.
        prefix, quote = match.group(1), match.group(2) or ""
        return f"{prefix}{quote}[REDACTED_{kind}]{quote}"
    if kind == "NAME":
        return match.group(0).replace(match.group(1), f"[REDACTED_{kind}]")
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
                kinds.append(kind)
                return _replace(m, kind)

            out, n = pat.subn(_sub, out)
            # subn already applied; kinds appended per match
            _ = n
        # Fail-closed leftover: any HIGH_RISK pattern still present after substitution.
        if fail_closed:
            leftover = residual_high_risk(out)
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
                if isinstance(k, str) and _wipe_sensitive_key(k):
                    kinds.append("SENSITIVE_FIELD")
                    out[k] = "[REDACTED_FIELD]"
                    # Still redact the key name? keep key, wipe value.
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


def deletion_receipt(
    *,
    data_class: str,
    count: int,
    operator: str = "szl-live-eval-sampler",
    inventory_sha256: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    """A receipt that a class of samples was deleted. Does not include content."""
    receipt = {
        "receipt_type": "deletion",
        "schema_version": "1.0.0",
        "data_class": data_class,
        "items_count": int(count),
        "deleted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "operator": operator,
        "inventory_sha256": inventory_sha256,
        "note": note or "Content is not included. This receipt only records that a deletion happened.",
    }
    # Digest over the receipt without a self-hash.
    blob = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    receipt["receipt_sha256"] = hashlib.sha256(blob).hexdigest()
    return receipt


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Fail-closed PII redaction for the #4 sampler.")
    p.add_argument("--text", help="Redact a single string and print JSON.")
    p.add_argument("--jsonl", type=Path, help="Redact each JSONL row.")
    p.add_argument("--out", type=Path, help="Output path.")
    p.add_argument("--deletion-receipt", action="store_true")
    p.add_argument("--class", dest="data_class", default="redacted_production_samples")
    p.add_argument("--count", type=int, default=0)
    p.add_argument("--operator", default="szl-live-eval-sampler")
    args = p.parse_args(argv)

    if args.deletion_receipt:
        rec = deletion_receipt(data_class=args.data_class, count=args.count, operator=args.operator)
        text = json.dumps(rec, indent=2, sort_keys=True) + "\n"
        if args.out:
            args.out.write_text(text, encoding="utf-8")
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

    p.error("pass --text, --jsonl, or --deletion-receipt")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
