# SPDX-License-Identifier: Apache-2.0
# (c) 2026 SZL Holdings - Stephen P. Lutar - ORCID 0009-0001-0110-4173
"""Portability chain over recorded szl_evidence_core kernel runs (FA4/TK lane).

Doctrine (inherits the chain kernel's honesty box):
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no report parameter:
  the recorded report is produced by RUNNING the kernel itself
  (UnifiedReceiptChain / ReceiptChain emit+verify), and every verification
  re-runs the kernel and compares canonical bytes. Every outcome the kernel
  honestly produces -- including a verify() that reports ok=False on a
  tampered replay -- is valid recorded evidence; reproducing the same
  outcome is a parity PASS. No manufactured green: a broken chain is
  recorded as exactly that, never upgraded.
- DETERMINISTIC PROJECTION. Records carry only the deterministic projection
  of each kernel run: seq/kernel/op/attrs/prev/digest of emitted receipts
  (the kernel's wall-clock ``ts`` field is stripped and never hashed),
  head/count, and the (ok, depth, first_break, status) tuple of verify().
  No clock, no RNG, no host paths, no tensor objects enter a record.
- PROBE-FREE VERIFICATION. verify_receipts re-runs the kernel in-package.
  No network, no environment probes gate the verdict. The chain is sealed
  with an honest UNSIGNED_HONEST signature: this module never signs
  anything, and signature material other than UNSIGNED_HONEST fails closed.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused.
- NON-FINITE INPUTS ARE REFUSED AT THE SPEC BOUNDARY. Specs or records
  carrying NaN/Infinity can never be sealed into canonical bytes
  (strict_load refuses them), so they fail closed as STRICT_LOAD_NONFINITE.
- HONESTY BOUNDARY (inherited from the kernel): a digest is an integrity
  fingerprint, not a signature. Unanchored verification checks internal
  consistency, not authorship. production_admission stays NOT_EVALUATED by
  construction, and a parity-PASS receipt authorizes nothing: no trust, no
  admission, no promotion. Lambda uniqueness stays Conjecture 1, untouched.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .canonical import (
    CANON_RECEIPT,
    GENESIS,
    UNSIGNED_HONEST,
    CanonicalizationError,
    canonical_bytes,
    digest,
)
from .chain import KERNEL_ALGORITHM, ReceiptChain, UnifiedReceiptChain

__all__ = [
    "CHAIN_KIND",
    "ChainError",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "SEAL_ALGORITHM",
    "SPEC_FLAGS",
    "UNSIGNED_HONEST",
    "build_chain",
    "make_record",
    "normalize_relpath",
    "strict_load",
    "verify_receipts",
]

CHAIN_KIND = "szl-evidence-core.portability/v1"
SEAL_ALGORITHM = "sha256"
LAMBDA_STATUS = "Conjecture 1 - untouched by this module"
PRODUCTION_ADMISSION = "NOT_EVALUATED"

#: Deterministic spec flags. Each enabled flag runs one fixed kernel op.
SPEC_FLAGS = (
    "emit_basic",
    "emit_energy",
    "emit_lambda",
    "emit_norm",
    "receipt_chain_roundtrip",
    "tampered_replay",
    "nonfinite_attr",
    "reserved_key_payload",
)


class ChainError(Exception):
    """Typed fail-closed error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


def normalize_relpath(path: str) -> str:
    """Normalize a run-relative POSIX path; refuse drive/absolute/traversal."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_EMPTY")
    p = path.replace("\\", "/")
    if p.startswith("/") or p.startswith("\\"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED", path)
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        raise ChainError("RELPATH_DRIVE_PREFIX_REFUSED", path)
    parts = [seg for seg in p.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in parts):
        raise ChainError("RELPATH_TRAVERSAL_REFUSED", path)
    if not parts:
        raise ChainError("RELPATH_EMPTY")
    return "/".join(parts)


def strict_load(text: str) -> Any:
    """json.loads that refuses NaN/Infinity constants fail-closed."""
    if not isinstance(text, str):
        raise ChainError("STRICT_LOAD_TYPE_REFUSED")

    def _no_constants(name: str) -> Any:
        raise ChainError("STRICT_LOAD_NONFINITE", name)

    try:
        return json.loads(text, parse_constant=_no_constants)
    except ChainError:
        raise
    except Exception as exc:  # malformed JSON
        raise ChainError("STRICT_LOAD_MALFORMED", str(exc)[:120])


def _projection(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic projection of an emitted receipt: drop the wall-clock ts."""
    return {k: rec[k] for k in ("seq", "kernel", "op", "attrs", "prev", "digest") if k in rec}


def _verification_projection(v: Any) -> List[Any]:
    return [bool(v.ok), int(v.depth), int(v.first_break), str(v.status)]


def _run_ops(spec: Dict[str, bool]) -> Dict[str, Any]:
    """RUN the kernel over the enabled spec flags; return the report.

    This is the only place a report comes from: computed, never supplied.
    """
    unknown = sorted(set(spec) - set(SPEC_FLAGS))
    if unknown:
        raise ChainError("SPEC_UNKNOWN_FLAG", ",".join(unknown))
    for flag in SPEC_FLAGS:
        if flag not in spec:
            raise ChainError("SPEC_MISSING_FLAG", flag)
        if not isinstance(spec[flag], bool):
            raise ChainError("SPEC_FLAG_NOT_BOOL", flag)

    ops: List[Dict[str, Any]] = []
    unified = UnifiedReceiptChain()
    if spec["emit_basic"]:
        ops.append(_projection(unified.emit("evidence-core", "canon", {"profile": "receipt", "n": 3})))
    if spec["emit_energy"]:
        ops.append(_projection(unified.emit("evidence-core", "energy", {"joules": 12.5, "source": "MEASURED-NVML"})))
    if spec["emit_lambda"]:
        ops.append(_projection(unified.emit("evidence-core", "lambda", {"score": 0.875, "tau": 0.5})))
    if spec["emit_norm"]:
        ops.append(_projection(unified.emit_norm("canon", {"x": 1.0}, {"y": 2.0}, 1e-12)))
    receipt = ReceiptChain()
    if spec["receipt_chain_roundtrip"]:
        d1 = receipt.emit({"op": "admit", "lane": "fa4tk"})
        d2 = receipt.emit({"op": "seal", "lane": "fa4tk"})
        ops.append({"receipt_chain": {"digests": [d1, d2], "head": receipt.head(), "count": len(receipt)}})
    if spec["reserved_key_payload"]:
        try:
            receipt.emit({"seq": 99, "op": "reserved"})
            ops.append({"reserved_key": "NOT_REFUSED"})
        except Exception as exc:
            ops.append({"reserved_key": "REFUSED", "exc": type(exc).__name__})
    if spec["nonfinite_attr"]:
        try:
            unified.emit("evidence-core", "nonfinite", {"x": float("nan")})
            ops.append({"nonfinite_attr": "NOT_REFUSED"})
        except Exception as exc:
            ops.append({"nonfinite_attr": "REFUSED", "exc": type(exc).__name__})

    verify = unified.verify()
    report = {
        "algorithm": unified.algorithm,
        "count": unified.count(),
        "head": unified.head(),
        "verify": _verification_projection(verify),
        "ops": ops,
    }
    if spec["tampered_replay"]:
        if unified.count() == 0:
            raise ChainError("SPEC_TAMPER_NEEDS_EMIT")
        # Honest kernel outcome on a corrupted record list: flip one digest
        # byte in an exported blob and let verify_json say what it says.
        blob = unified.to_json()
        records = json.loads(blob)
        records[0]["digest"] = ("0" if records[0]["digest"][0] != "0" else "1") + records[0]["digest"][1:]
        tampered = UnifiedReceiptChain.verify_json(json.dumps(records))
        report["tampered_replay"] = _verification_projection(tampered)
    return report


def make_record(relpath: str, spec: Dict[str, bool]) -> Dict[str, Any]:
    """Build one portability record. The report is COMPUTED by the kernel."""
    if not isinstance(spec, dict):
        raise ChainError("SPEC_TYPE_REFUSED")
    return {
        "kind": CHAIN_KIND,
        "relpath": normalize_relpath(relpath),
        "spec": {flag: bool(spec.get(flag, False)) for flag in SPEC_FLAGS},
        "report": _run_ops(spec),
    }


def _seal(links: List[str], head: str, signature: str) -> Dict[str, Any]:
    if signature != UNSIGNED_HONEST:
        raise ChainError("SIGNATURE_MATERIAL_REFUSED", str(signature)[:40])
    return {
        "kind": CHAIN_KIND,
        "seal_algorithm": SEAL_ALGORITHM,
        "signature": UNSIGNED_HONEST,
        "lambda_status": LAMBDA_STATUS,
        "production_admission": PRODUCTION_ADMISSION,
        "link_count": len(links),
        "links": links,
        "head": head,
    }


def build_chain(records: List[Dict[str, Any]], signature: str = UNSIGNED_HONEST) -> Dict[str, Any]:
    """Hash-link canonical record bytes; seal UNSIGNED_HONEST."""
    if not isinstance(records, list) or not records:
        raise ChainError("CHAIN_EMPTY")
    links: List[str] = []
    prev = GENESIS
    for rec in records:
        if not isinstance(rec, dict) or rec.get("kind") != CHAIN_KIND:
            raise ChainError("RECORD_KIND_REFUSED")
        try:
            body = canonical_bytes(rec, profile=CANON_RECEIPT)
        except CanonicalizationError as exc:
            raise ChainError("RECORD_NONFINITE_REFUSED", str(exc)[:120])
        except Exception as exc:
            raise ChainError("RECORD_CANON_REFUSED", str(exc)[:120])
        link = digest(prev.encode("ascii") + body, SEAL_ALGORITHM)
        links.append(link)
        prev = link
    return _seal(links, prev, signature)


def verify_receipts(chain: Dict[str, Any], records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Full parity check: re-link the records, then re-run each kernel spec.

    Returns a parity report. Any mismatch, structural doubt, label upgrade,
    or non-honest signature raises ChainError -- fail closed, never waived.
    """
    if not isinstance(chain, dict) or chain.get("kind") != CHAIN_KIND:
        raise ChainError("CHAIN_KIND_REFUSED")
    if chain.get("signature") != UNSIGNED_HONEST:
        raise ChainError("SIGNATURE_MATERIAL_REFUSED", str(chain.get("signature"))[:40])
    if chain.get("production_admission") != PRODUCTION_ADMISSION:
        raise ChainError("LABEL_UPGRADE_REFUSED", str(chain.get("production_admission"))[:40])
    links = chain.get("links")
    if not isinstance(links, list) or not links:
        raise ChainError("CHAIN_EMPTY")
    if chain.get("link_count") != len(links):
        raise ChainError("CHAIN_COUNT_MISMATCH")
    if chain.get("head") != links[-1]:
        raise ChainError("CHAIN_HEAD_MISMATCH")
    if not isinstance(records, list) or len(records) != len(links):
        raise ChainError("RECORDS_COUNT_MISMATCH")

    rebuilt = build_chain(records, signature=chain["signature"])
    if rebuilt["head"] != chain.get("head") or rebuilt["links"] != chain.get("links"):
        raise ChainError("PARITY_MISMATCH", "sealed links differ from rebuilt links")
    per_record = []
    for rec in records:
        rerun = _run_ops(rec["spec"])
        if canonical_bytes(rerun, profile=CANON_RECEIPT) != canonical_bytes(rec["report"], profile=CANON_RECEIPT):
            raise ChainError("PARITY_MISMATCH", rec.get("relpath", "?"))
        per_record.append({"relpath": rec["relpath"], "parity": "PASS"})
    return {
        "kind": CHAIN_KIND,
        "parity": "PASS",
        "records": per_record,
        "production_admission": PRODUCTION_ADMISSION,
        "lambda_status": LAMBDA_STATUS,
        "signature": UNSIGNED_HONEST,
    }
