# SPDX-License-Identifier: Apache-2.0
# (c) 2026 SZL Holdings - Stephen P. Lutar - ORCID 0009-0001-0110-4173
"""Honest, falsifiable tests for szl_evidence_core.portability (FA4/TK lane).

Every vector is deterministic and offline. The suite asserts:
- records embed kernel-computed reports (never a report parameter)
- parity is recomputed on every replay; honest kernel refusals (reserved
  keys, non-finite attrs) and an honest ok=False tampered replay are valid
  recorded evidence, never coerced
- the chain is fail-closed: tamper, forge, non-honest signature, or label
  upgrade and it rejects
- no receipt authorizes trust: production_admission stays NOT_EVALUATED and
  Lambda stays Conjecture 1 -- untouched
"""

import copy
import json

import pytest

from szl_evidence_core import portability as P

SPEC_ALL = {flag: True for flag in P.SPEC_FLAGS}
SPEC_MIN = {
    "emit_basic": True,
    "emit_energy": False,
    "emit_lambda": False,
    "emit_norm": False,
    "receipt_chain_roundtrip": True,
    "tampered_replay": False,
    "nonfinite_attr": False,
    "reserved_key_payload": False,
}


def _record(relpath="runs/fa4tk/evidence-core/report.json", spec=None):
    return P.make_record(relpath, SPEC_MIN if spec is None else spec)


# ---- normalize_relpath ---------------------------------------------------- #


def test_relpath_plain_ok():
    assert P.normalize_relpath("runs/go/receipt.json") == "runs/go/receipt.json"


def test_relpath_backslash_normalized():
    assert P.normalize_relpath("runs\\go\\receipt.json") == "runs/go/receipt.json"


def test_relpath_drive_refused():
    with pytest.raises(P.ChainError, match="RELPATH_DRIVE_PREFIX_REFUSED"):
        P.normalize_relpath("C:/x/y.json")


def test_relpath_absolute_refused():
    with pytest.raises(P.ChainError, match="RELPATH_ABSOLUTE_REFUSED"):
        P.normalize_relpath("/etc/passwd")


def test_relpath_traversal_refused():
    with pytest.raises(P.ChainError, match="RELPATH_TRAVERSAL_REFUSED"):
        P.normalize_relpath("runs/../../etc.json")


def test_relpath_empty_refused():
    with pytest.raises(P.ChainError, match="RELPATH_EMPTY"):
        P.normalize_relpath("")


# ---- strict_load ----------------------------------------------------------- #


def test_strict_load_accepts_plain_object():
    assert P.strict_load('{"a": 1, "b": [true, null, "x"]}') == {"a": 1, "b": [True, None, "x"]}


def test_strict_load_refuses_nan():
    with pytest.raises(P.ChainError, match="STRICT_LOAD_NONFINITE"):
        P.strict_load('{"x": NaN}')


def test_strict_load_refuses_infinity():
    with pytest.raises(P.ChainError, match="STRICT_LOAD_NONFINITE"):
        P.strict_load('{"x": Infinity}')


def test_strict_load_malformed():
    with pytest.raises(P.ChainError, match="STRICT_LOAD_MALFORMED"):
        P.strict_load("{not json")


# ---- spec validation ------------------------------------------------------- #


def test_spec_unknown_flag_refused():
    spec = dict(SPEC_MIN)
    spec["bogus"] = True
    with pytest.raises(P.ChainError, match="SPEC_UNKNOWN_FLAG"):
        P.make_record("runs/x.json", spec)


def test_spec_missing_flag_refused():
    spec = dict(SPEC_MIN)
    del spec["emit_basic"]
    with pytest.raises(P.ChainError, match="SPEC_MISSING_FLAG"):
        P.make_record("runs/x.json", spec)


# ---- report is computed by the kernel -------------------------------------- #


def test_report_is_computed_not_supplied():
    rec = _record()
    assert rec["kind"] == P.CHAIN_KIND
    assert rec["report"]["algorithm"] == "sha3_256"
    assert rec["report"]["count"] >= 1
    assert rec["report"]["verify"][0] is True
    # the deterministic projection carries digests but never the wall-clock ts
    for op in rec["report"]["ops"]:
        if "seq" in op:
            assert "ts" not in op


def test_tampered_replay_records_honest_broken_verify():
    spec = dict(SPEC_MIN)
    spec["emit_basic"] = True
    spec["tampered_replay"] = True
    rec = P.make_record("runs/tamper.json", spec)
    assert rec["report"]["tampered_replay"][0] is False  # ok=False, recorded verbatim
    assert rec["report"]["verify"][0] is True  # the untampered chain itself is fine


def test_reserved_key_payload_recorded_as_refused():
    spec = dict(SPEC_MIN)
    spec["reserved_key_payload"] = True
    rec = P.make_record("runs/reserved.json", spec)
    entry = [o for o in rec["report"]["ops"] if "reserved_key" in o][0]
    assert entry["reserved_key"] == "REFUSED"


def test_nonfinite_attr_recorded_as_refused():
    spec = dict(SPEC_MIN)
    spec["nonfinite_attr"] = True
    rec = P.make_record("runs/nonfinite.json", spec)
    entry = [o for o in rec["report"]["ops"] if "nonfinite_attr" in o][0]
    assert entry["nonfinite_attr"] == "REFUSED"


# ---- chain sealing ---------------------------------------------------------- #


def test_build_chain_deterministic():
    r1 = _record("runs/a.json")
    r2 = _record("runs/b.json")
    c1 = P.build_chain([r1, r2])
    c2 = P.build_chain([copy.deepcopy(r1), copy.deepcopy(r2)])
    assert c1 == c2
    assert c1["signature"] == P.UNSIGNED_HONEST
    assert c1["production_admission"] == "NOT_EVALUATED"
    assert c1["head"] == c1["links"][-1]


def test_build_chain_empty_refused():
    with pytest.raises(P.ChainError, match="CHAIN_EMPTY"):
        P.build_chain([])


def test_build_chain_wrong_signature_refused():
    with pytest.raises(P.ChainError, match="SIGNATURE_MATERIAL_REFUSED"):
        P.build_chain([_record()], signature="SIG/ed25519-fake")


def test_build_chain_foreign_record_refused():
    bad = _record()
    bad["kind"] = "something.else/v9"
    with pytest.raises(P.ChainError, match="RECORD_KIND_REFUSED"):
        P.build_chain([bad])


# ---- parity verification ---------------------------------------------------- #


def test_verify_receipts_parity_pass():
    recs = [_record("runs/a.json"), _record("runs/b.json", SPEC_ALL)]
    chain = P.build_chain(recs)
    report = P.verify_receipts(chain, recs)
    assert report["parity"] == "PASS"
    assert report["production_admission"] == "NOT_EVALUATED"
    assert len(report["records"]) == 2


def test_verify_receipts_detects_tampered_record():
    recs = [_record("runs/a.json"), _record("runs/b.json")]
    chain = P.build_chain(recs)
    tampered = copy.deepcopy(recs)
    tampered[1]["report"]["head"] = "0" * 64
    with pytest.raises(P.ChainError, match="PARITY_MISMATCH|RECORD_CANON"):
        P.verify_receipts(chain, tampered)


def test_verify_receipts_detects_swapped_chain():
    recs = [_record("runs/a.json")]
    chain = P.build_chain(recs)
    other = P.build_chain([_record("runs/other.json")])
    with pytest.raises(P.ChainError, match="PARITY_MISMATCH"):
        P.verify_receipts(chain, [_record("runs/other.json")])
    assert other["head"] != chain["head"]


def test_verify_receipts_label_upgrade_refused():
    recs = [_record()]
    chain = P.build_chain(recs)
    forged = copy.deepcopy(chain)
    forged["production_admission"] = "ADMITTED"
    with pytest.raises(P.ChainError, match="LABEL_UPGRADE_REFUSED"):
        P.verify_receipts(forged, recs)


def test_verify_receipts_records_count_mismatch():
    recs = [_record("runs/a.json")]
    chain = P.build_chain(recs)
    with pytest.raises(P.ChainError, match="RECORDS_COUNT_MISMATCH"):
        P.verify_receipts(chain, recs + [_record("runs/b.json")])


def test_verify_receipts_head_mismatch():
    recs = [_record("runs/a.json")]
    chain = P.build_chain(recs)
    forged = copy.deepcopy(chain)
    forged["head"] = "f" * 64
    with pytest.raises(P.ChainError, match="CHAIN_HEAD_MISMATCH"):
        P.verify_receipts(forged, recs)


# ---- honesty invariants ----------------------------------------------------- #


def test_labels_honest():
    assert P.PRODUCTION_ADMISSION == "NOT_EVALUATED"
    assert "Conjecture 1" in P.LAMBDA_STATUS
    assert P.UNSIGNED_HONEST == "UNSIGNED_HONEST"


def test_record_serializes_strict_json():
    # a record must round-trip through strict_load (no non-finite constants)
    rec = P.make_record("runs/strict.json", SPEC_ALL)
    blob = json.dumps(rec)
    assert P.strict_load(blob) == rec
