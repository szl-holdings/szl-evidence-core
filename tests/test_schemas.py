#!/usr/bin/env python3
"""Validate EXAMPLE lineage and a live verdict against the JSON Schemas."""
from __future__ import annotations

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

    def test_live_verdict_matches_schema(self):
        if jsonschema is None:
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "contamination_verdict.schema.json").read_text())
        fx = ROOT / "tests" / "fixtures"
        train = decontam.DataSet(id="clean_train", role="train", path=fx / "clean_train.jsonl")
        held = decontam.DataSet(id="clean_heldout", role="heldout", path=fx / "clean_heldout.jsonl")
        v = decontam.run_decontam([train], [held], embedder=decontam.discover_embedder(mode="off"))
        jsonschema.validate(v, schema)


if __name__ == "__main__":
    unittest.main()
