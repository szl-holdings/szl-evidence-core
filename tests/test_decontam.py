#!/usr/bin/env python3
"""Tests for tools/decontam.py on small fixtures. No network, no downloads."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decontam  # noqa: E402

FX = Path(__file__).resolve().parent / "fixtures"
SCHEMA = ROOT / "schemas" / "contamination_verdict.schema.json"


def _load(name: str) -> decontam.DataSet:
    role = "train" if "train" in name else "heldout"
    return decontam.DataSet(id=Path(name).stem, role=role, path=FX / name)


def _run(train: str, heldout: str, embedder=None, **kwargs):
    emb = embedder or decontam.discover_embedder(mode="off")
    return decontam.run_decontam(
        [_load(train)],
        [_load(heldout)],
        embedder=emb,
        **kwargs,
    )


def _required_ok(instance: dict, schema: dict, path="$") -> list[str]:
    """Tiny required/enum/const checker so tests do not need the jsonschema package."""
    errors: list[str] = []

    def walk(inst, sch, p):
        if "$ref" in sch:
            ref = sch["$ref"]
            assert ref.startswith("#/$defs/")
            walk(inst, schema["$defs"][ref.split("/")[-1]], p)
            return
        typ = sch.get("type")
        types = typ if isinstance(typ, list) else [typ] if typ else []
        if types and typ != "object" and typ != "array":
            py = { "string": str, "integer": int, "number": (int, float), "boolean": bool, "null": type(None) }
            if inst is None and "null" in types:
                return
            if "null" in types and inst is None:
                return
            ok = False
            for t in types:
                if t == "null" and inst is None:
                    ok = True
                elif t in py and isinstance(inst, py[t]) and not (t == "integer" and isinstance(inst, bool)):
                    ok = True
                elif t == "number" and isinstance(inst, (int, float)) and not isinstance(inst, bool):
                    ok = True
            if types and typ and not any(t in {"object", "array"} for t in types) and not ok:
                # allow union with null already handled
                if inst is None and "null" in types:
                    pass
                elif not ok:
                    errors.append(f"{p}: expected {types}, got {type(inst).__name__}")
                    return
        if "const" in sch and inst != sch["const"]:
            errors.append(f"{p}: expected const {sch['const']!r}")
        if "enum" in sch and inst not in sch["enum"]:
            errors.append(f"{p}: {inst!r} not in enum")
        if typ == "object" or (isinstance(types, list) and "object" in types):
            if inst is None and "null" in types:
                return
            if not isinstance(inst, dict):
                errors.append(f"{p}: expected object")
                return
            for req in sch.get("required", []):
                if req not in inst:
                    errors.append(f"{p}: missing required {req}")
            props = sch.get("properties") or {}
            if sch.get("additionalProperties") is False:
                for k in inst:
                    if k not in props:
                        errors.append(f"{p}: unexpected property {k}")
            for k, v in inst.items():
                if k in props:
                    walk(v, props[k], f"{p}.{k}")
        if typ == "array" or (isinstance(types, list) and "array" in types):
            if not isinstance(inst, list):
                if inst is None and "null" in types:
                    return
                errors.append(f"{p}: expected array")
                return
            item_s = sch.get("items")
            if item_s:
                for i, v in enumerate(inst):
                    walk(v, item_s, f"{p}[{i}]")

    walk(instance, schema, path)
    return errors


class DecontamTests(unittest.TestCase):
    def test_n_is_locked(self):
        with self.assertRaises(ValueError):
            decontam.ngrams(["a"] * 20, n=8)
        with self.assertRaises(SystemExit):
            decontam.main(["--train", str(FX / "clean_train.jsonl"),
                            "--heldout", str(FX / "clean_heldout.jsonl"),
                            "--out", "/tmp/should-not-write.json",
                            "--n", "8"])

    def test_clean_pass(self):
        v = _run("clean_train.jsonl", "clean_heldout.jsonl")
        self.assertEqual(v["verdict"], "PASS")
        self.assertEqual(v["rotation_verdict"], "CLEAN")
        self.assertEqual(v["n"], 13)
        self.assertEqual(v["totals"]["hits_13gram_content"], 0)
        self.assertEqual(v["methods"]["embedding"]["status"], "UNAVAILABLE")
        self.assertFalse(v["methods"]["embedding"]["remote_api"])

    def test_content_leak_fail(self):
        v = _run("leak_train.jsonl", "leak_heldout.jsonl")
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["rotation_verdict"], "CONTAMINATED")
        self.assertGreaterEqual(v["totals"]["hits_13gram_content"], 1)
        self.assertTrue(v["fail_reasons"])

    def test_wrapper_and_imports_do_not_fail(self):
        v = _run("wrapper_train.jsonl", "wrapper_heldout.jsonl")
        self.assertEqual(v["verdict"], "PASS", v["fail_reasons"])
        self.assertEqual(v["totals"]["hits_13gram_content"], 0)
        # The shared wrapper/imports may show up as boilerplate-only.
        self.assertGreaterEqual(v["totals"]["hits_13gram_boilerplate_only"], 0)

    def test_exact_name_and_statement_fail(self):
        v = _run("name_train.jsonl", "name_heldout.jsonl")
        self.assertEqual(v["verdict"], "FAIL")
        self.assertGreaterEqual(v["totals"]["hits_exact_name"] + v["totals"]["hits_exact_statement"], 1)

    def test_canary_in_train_fails(self):
        v = _run("canary_train.jsonl", "canary_heldout.jsonl")
        self.assertEqual(v["verdict"], "FAIL")
        self.assertGreaterEqual(v["totals"]["hits_canary"], 1)

    def test_short_rows_no_ngram_hit(self):
        v = _run("short_train.jsonl", "short_heldout.jsonl")
        self.assertEqual(v["totals"]["hits_13gram_content"], 0)

    def test_schema_and_digest(self):
        v = _run("clean_train.jsonl", "clean_heldout.jsonl", status="EXAMPLE")
        schema = json.loads(SCHEMA.read_text())
        errors = _required_ok(v, schema)
        self.assertEqual(errors, [], errors)
        out = Path("/tmp/szl-decontam-clean-verdict.json")
        digest = decontam.write_verdict(out, v)
        self.assertEqual(len(digest), 64)
        self.assertEqual(decontam.sha256_file(out), digest)

    def test_cli_and_rotation_summary(self):
        out = Path("/tmp/szl-decontam-rot-verdict.json")
        rot = Path("/tmp/szl-decontam-rot-summary.json")
        rc = decontam.main([
            "--train", f"clean_train={FX / 'clean_train.jsonl'}",
            "--heldout", f"clean_heldout={FX / 'clean_heldout.jsonl'}",
            "--out", str(out),
            "--rotation-summary", str(rot),
            "--embedder", "off",
            "--status", "DRAFT",
        ])
        self.assertEqual(rc, 0)
        summary = json.loads(rot.read_text())
        self.assertEqual(summary["decontam_verdict"], "CLEAN")
        self.assertEqual(len(summary["decontam_receipt"]), 64)
        self.assertEqual(summary["sets"][0]["decontam_verdict"], "CLEAN")

        out2 = Path("/tmp/szl-decontam-rot-fail.json")
        rot2 = Path("/tmp/szl-decontam-rot-fail-summary.json")
        rc2 = decontam.main([
            "--train", str(FX / "leak_train.jsonl"),
            "--heldout", str(FX / "leak_heldout.jsonl"),
            "--out", str(out2),
            "--rotation-summary", str(rot2),
            "--embedder", "off",
        ])
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(rot2.read_text())["decontam_verdict"], "CONTAMINATED")

    def test_manifest_records_rev_and_sha(self):
        train = FX / "clean_train.jsonl"
        held = FX / "clean_heldout.jsonl"
        man = Path("/tmp/szl-decontam-pins.json")
        man.write_text(json.dumps({
            "sets": [
                {
                    "id": "pin-train",
                    "role": "train",
                    "repo": "SZLHOLDINGS/example-train",
                    "revision": "deadbeef",
                    "sha256": decontam.sha256_file(train),
                    "path": str(train),
                },
                {
                    "id": "pin-hold",
                    "role": "heldout",
                    "repo": "SZLHOLDINGS/szl-heldout-rotation-private",
                    "revision": "a394e925511411fc06ae882113e980fdb08c746d",
                    "sha256": decontam.sha256_file(held),
                    "path": str(held),
                    "canary_guid": "00000000-0000-4000-8000-000000000000",
                },
            ]
        }, indent=2), encoding="utf-8")
        out = Path("/tmp/szl-decontam-manifest-verdict.json")
        rc = decontam.main(["--manifest", str(man), "--out", str(out), "--embedder", "off"])
        self.assertEqual(rc, 0)
        v = json.loads(out.read_text())
        self.assertEqual(v["train_sets"][0]["revision"], "deadbeef")
        self.assertEqual(v["train_sets"][0]["sha256"], decontam.sha256_file(train))
        self.assertEqual(v["heldout_sets"][0]["repo"], "SZLHOLDINGS/szl-heldout-rotation-private")

    def test_plugin_embedder_can_fail(self):
        # Deterministic bag-of-tokens vectors so identical texts match.
        def bag(texts):
            vocab = {}
            def vec(t):
                v = [0.0] * 32
                for w in t.split():
                    vocab.setdefault(w, len(vocab))
                    v[hash(w) % 32] += 1.0
                return v
            return [vec(t) for t in texts]

        # Use leak fixtures: texts share many tokens so cosine should trip 0.5
        emb = decontam.CallableEmbedder(bag, backend="plugin", model="bag32")
        v = _run("leak_train.jsonl", "leak_heldout.jsonl", embedder=emb)
        self.assertEqual(v["methods"]["embedding"]["status"], "RUN")
        self.assertEqual(v["methods"]["embedding"]["backend"], "plugin")
        self.assertIsNotNone(v["totals"]["hits_embedding"])

    def test_auto_embedder_unavailable_without_local_model(self):
        emb = decontam.discover_embedder(mode="auto")
        self.assertEqual(getattr(emb, "status"), "UNAVAILABLE")
        self.assertTrue(getattr(emb, "reason"))


if __name__ == "__main__":
    unittest.main()
