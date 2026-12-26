#!/usr/bin/env python3
"""Validate EXAMPLE lineage and a live verdict against the JSON Schemas."""
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decontam  # noqa: E402

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None


class SchemaTests(unittest.TestCase):
    def test_example_lineage_matches_schema(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "lineage.schema.json").read_text())
        example = json.loads((ROOT / "lineage" / "EXAMPLE-fixture-lineage.json").read_text())
        self.assertTrue(example["example"])
        self.assertEqual(example["release_gate"]["status"], "EXAMPLE")
        self.assertFalse(example["release_gate"]["publication_eligible"])
        jsonschema.validate(example, schema)

    def test_example_dataset_pins_match_fixture_bytes(self):
        for dataset in self._lineage()["datasets"]:
            with self.subTest(dataset=dataset["id"]):
                path = ROOT / "tests" / "fixtures" / Path(dataset["repo"]).name
                self.assertEqual(dataset["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_live_verdict_matches_schema(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "contamination_verdict.schema.json").read_text())
        fx = ROOT / "tests" / "fixtures"
        train = decontam.DataSet(id="clean_train", role="train", path=fx / "clean_train.jsonl")
        held = decontam.DataSet(id="clean_heldout", role="heldout", path=fx / "clean_heldout.jsonl")
        v = decontam.run_decontam([train], [held], embedder=decontam.discover_embedder(mode="off"))
        jsonschema.validate(v, schema)
        ref = v["train_sets"][0]
        self.assertTrue(ref["sha256_verified"])
        for bad in (None, "short", "a" * 64 + "\n"):
            with self.subTest(sha256=bad), self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate({**v, "train_sets": [{**ref, "sha256": bad}]}, schema)
        del ref["sha256"]
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(v, schema)

    # ---- Kimi review (draft PR #40): cross-field constraints ------------------------------

    def _lineage(self):
        return json.loads((ROOT / "lineage" / "EXAMPLE-fixture-lineage.json").read_text())

    def _real(self):
        """A passing, non-example lineage (dummy digests)."""
        d = self._lineage()
        d["example"] = False
        for dataset in d["datasets"]:
            del dataset["rights_status"]  # EXAMPLE marker on the checked-in fixtures
        d["contamination_verdict"]["verdict"] = "PASS"
        d["training_receipt"]["digest"] = "sha256:" + "a" * 64
        d["release_gate"] = {"status": "PASS", "publication_eligible": True}
        return d

    def _invalid(self, doc):
        schema = json.loads((ROOT / "schemas" / "lineage.schema.json").read_text())
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(doc, schema)

    def _valid(self, doc):
        schema = json.loads((ROOT / "schemas" / "lineage.schema.json").read_text())
        jsonschema.validate(doc, schema)

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_lineage_dataset_and_rights_inputs(self):
        for key, value in (("datasets", []), ("license_rights_refs", []),
                           ("license_rights_refs", ["NOTICE", " \t"])):
            with self.subTest(key=key, value=value):
                self._invalid({**self._real(), key: value})
        for key, value in (
            ("id", ""), ("repo", " "), ("revision", "\n"), ("role", "unknown"),
            ("sha256", None), ("sha256", "a" * 63), ("sha256", "g" * 64),
            ("sha256", "a" * 64 + "\n"), ("sha256", "sha256:" + "a" * 64),
            ("rights_ref", None), ("rights_ref", " "), ("rights_status", "EXAMPLE"),
            ("license", "\t"),
        ):
            with self.subTest(key=key, value=value):
                d = self._real()
                d["datasets"][-1][key] = value
                self._invalid(d)

        d = self._real()
        del d["datasets"][0]["rights_ref"]
        self._invalid(d)
        d["release_gate"] = {"status": "HOLD", "publication_eligible": False}
        self._valid(d)

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_lineage_sha256_must_match_the_entire_field(self):
        d = self._real()
        d["base_model"]["sha256"] = "a" * 64
        self._valid(d)
        for section, field in (("base_model", "sha256"), ("training_receipt", "digest"),
                               ("contamination_verdict", "digest")):
            with self.subTest(section=section):
                bad = {**d[section], field: d[section][field] + "\n"}
                self._invalid({**d, section: bad})

    def test_lineage_cross_field_constraints(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        self._valid(self._real())  # the constraints do not reject a genuine passing lineage
        # example:false + EXAMPLE verdict + publication_eligible:true (the reviewed hole)
        d = self._lineage(); d["example"] = False; d["release_gate"]["publication_eligible"] = True
        self._invalid(d)
        d = self._real(); d["contamination_verdict"]["verdict"] = "EXAMPLE"; self._invalid(d)
        d = self._real(); d["training_receipt"]["digest"] = "EXAMPLE"; self._invalid(d)
        d = self._real(); d["release_gate"]["status"] = "EXAMPLE"; self._invalid(d)
        # example:true can never be eligible, and must carry the EXAMPLE gate status
        d = self._lineage(); d["release_gate"]["publication_eligible"] = True; self._invalid(d)
        d = self._lineage(); d["release_gate"]["status"] = "PASS"; self._invalid(d)
        # an EXAMPLE verdict or receipt is only legal when example is true
        d = self._real(); d["example"] = True; self._invalid(d)

    def test_publication_eligible_needs_a_real_passing_lineage(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        for mutate in (
            lambda d: d["release_gate"].__setitem__("status", "HOLD"),
            lambda d: d["release_gate"].__setitem__("status", "PENDING"),
            lambda d: d["contamination_verdict"].__setitem__("verdict", "FAIL"),
            lambda d: d["contamination_verdict"].__setitem__("verdict", "PENDING"),
            lambda d: d["training_receipt"].__setitem__("digest", "PENDING"),
            lambda d: d["training_receipt"].__setitem__("digest", "sha256:short"),
        ):
            d = self._real(); mutate(d); self._invalid(d)

    def test_publication_eligible_is_required(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        d = self._real(); del d["release_gate"]["publication_eligible"]; self._invalid(d)

    def test_non_eligible_holds_are_still_valid(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        d = self._real(); d["release_gate"] = {"status": "HOLD", "publication_eligible": False}
        d["training_receipt"]["digest"] = "PENDING"
        self._valid(d)

    def test_verdict_schema_requires_status_and_canary(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "contamination_verdict.schema.json").read_text())
        fx = ROOT / "tests" / "fixtures"
        train = decontam.DataSet(id="t", role="train", path=fx / "clean_train.jsonl")
        held = decontam.DataSet(id="h", role="heldout", path=fx / "clean_heldout.jsonl")
        v = decontam.run_decontam([train], [held], embedder=decontam.discover_embedder(mode="off"))
        jsonschema.validate(v, schema)
        for mutate in (lambda d: d.pop("status"),
                       lambda d: d.__setitem__("status", "WHATEVER"),
                       lambda d: d["methods"].pop("canary"),
                       lambda d: d["totals"].pop("hits_heldout_duplicate"),
                       lambda d: d["per_heldout"][0].pop("hits_short_exact")):
            bad = json.loads(json.dumps(v)); mutate(bad)
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(bad, schema)

    def test_checked_in_example_verdict_digest_matches_lineage_reference(self):
        raw = (ROOT / "lineage" / "EXAMPLE-fixture-contamination_verdict.json").read_bytes()
        self.assertEqual(self._lineage()["contamination_verdict"]["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertNotIn("/workspace/", raw.decode())


if __name__ == "__main__":
    unittest.main()
