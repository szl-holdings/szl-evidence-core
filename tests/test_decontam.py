#!/usr/bin/env python3
"""Tests for tools/decontam.py on small fixtures. No network, no downloads."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_grouped_manifest_preserves_pins_and_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "pins.json"
            train = Path(tmp) / "train.jsonl"
            raw = (FX / "clean_train.jsonl").read_bytes() + b"\r\n"
            train.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            tr = {"path": train.name, "sha256": "sha256:" + digest.upper()}
            ho = {"path": str(FX / "clean_heldout.jsonl")}
            manifest.write_text(json.dumps({"train_sets": [tr], "heldouts": [ho]}))
            out = Path(tmp) / "verdict.json"
            rc = decontam.main(["--manifest", str(manifest), "--out", str(out), "--embedder", "off"])
            self.assertEqual(rc, 0)
            verdict = json.loads(out.read_text())
            ref = verdict["train_sets"][0]
            self.assertEqual(ref["id"], "train")
            self.assertEqual(ref["sha256"], digest)
            self.assertTrue(ref["sha256_verified"])
            self.assertEqual(verdict["heldout_sets"][0]["role"], "heldout")

            ho["role"] = "eval_only"
            for data in ({"train_sets": [tr], "heldout_sets": [ho]}, [{**tr, "role": "train"}, ho]):
                manifest.write_text(json.dumps(data))
                self.assertEqual([s.role for s in decontam.load_manifest(manifest)], ["train", "eval_only"])

    def test_invalid_manifest_refuses_run_without_writing_verdict(self):
        tr = {"path": str(FX / "clean_train.jsonl"), "role": "train"}
        ho = {"path": str(FX / "clean_heldout.jsonl"), "role": "heldout"}
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "pins.json"
            out = Path(tmp) / "verdict.json"
            (Path(tmp) / "empty.jsonl").write_text("\n")
            bad_inputs = [
                {}, [], {"sets": {}}, {"train_sets": [ho]}, {"sets": [tr, ho], "heldouts": [ho]},
                {"train_sets": [tr], "heldouts": [ho], "heldout_sets": [ho]},
                [None, ho], [{"path": tr["path"]}, ho],
            ]
            for key, value in (
                ("id", " "), ("role", []), ("path", 1), ("path", "missing.jsonl"),
                ("path", "empty.jsonl"), ("repo", False), ("revision", " "),
                ("sha256", None), ("sha256", 1), ("sha256", "x" * 64),
                ("sha256", decontam.sha256_file(FX / "clean_train.jsonl") + "\n"),
            ):
                bad_inputs.append([{**tr, key: value}, ho])
            for data in bad_inputs:
                with self.subTest(data=data):
                    manifest.write_text(json.dumps(data))
                    rc = decontam.main(["--manifest", str(manifest), "--out", str(out), "--embedder", "off"])
                    self.assertEqual(rc, 2)
                    self.assertFalse(out.exists())

    def test_dataset_hash_and_rows_use_one_read(self):
        path = FX / "clean_train.jsonl"
        with patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened:
            ds = decontam.DataSet(id="t", role="train", path=path)
        opened.assert_called_once_with(path, "rb")
        self.assertEqual(ds.sha256, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertTrue(ds.rows)

    def test_in_memory_digest_is_validated_but_never_verified(self):
        args = dict(id="t", role="train", path=None, rows=[{"text": "fixture"}])
        for bad in ("", "a" * 63, "a" * 65, "g" * 64, 1):
            with self.subTest(sha256=bad), self.assertRaisesRegex(ValueError, "sha256"):
                decontam.DataSet(**args, sha256=bad)
        ds = decontam.DataSet(**args, sha256="sha256:" + "A" * 64)
        self.assertEqual(ds.sha256, "a" * 64)
        self.assertFalse(ds.to_ref()["sha256_verified"])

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


# ---- Kimi review of draft PR #40 -------------------------------------------------------------

def _ds(i, role, rows):
    return decontam.DataSet(id=i, role=role, path=None, rows=rows)


def _words(prefix, n=30):
    return " ".join(f"{prefix}{i}" for i in range(n))


def _filler(n):
    return [{"id": f"f{k}", "text": _words(f"u{k}x")} for k in range(n)]


class KimiReviewFixesTests(unittest.TestCase):
    emb = staticmethod(lambda: decontam.discover_embedder(mode="off"))

    def test_heldout_copied_many_times_into_train_fails(self):
        held = _words("w")
        train = [{"id": f"dup{i}", "text": held} for i in range(6)] + _filler(30)
        v = decontam.run_decontam([_ds("t", "train", train)], [_ds("h", "heldout", [{"id": "h0", "text": held}])],
                                  embedder=self.emb())
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["rotation_verdict"], "CONTAMINATED")
        self.assertEqual(v["totals"]["hits_heldout_duplicate"], 6)
        self.assertTrue(any("duplicate" in r for r in v["fail_reasons"]))

    def test_single_copy_still_fails_as_before(self):
        held = _words("w")
        v = decontam.run_decontam([_ds("t", "train", [{"id": "t0", "text": held}] + _filler(30))],
                                  [_ds("h", "heldout", [{"id": "h0", "text": held}])], embedder=self.emb())
        self.assertEqual(v["verdict"], "FAIL")
        self.assertGreaterEqual(v["totals"]["hits_13gram_content"], 1)

    def test_shared_template_with_unique_content_does_not_trip_duplicate_rule(self):
        template = _words("tpl", 25)
        train = [{"id": f"t{k}", "text": template + " " + _words(f"tr{k}x", 10)} for k in range(40)]
        held = [{"id": f"h{k}", "text": template + " " + _words(f"ho{k}x", 10)} for k in range(10)]
        v = decontam.run_decontam([_ds("t", "train", train)], [_ds("h", "heldout", held)], embedder=self.emb())
        self.assertEqual(v["totals"]["hits_heldout_duplicate"], 0)
        self.assertEqual(v["verdict"], "PASS", v["fail_reasons"])

    def test_short_rows_exact_match_fails_and_is_reported(self):
        text = "What is the capital of France exactly today"  # 8 tokens, no 13-gram can exist
        v = decontam.run_decontam([_ds("t", "train", [{"id": "t", "text": text}])],
                                  [_ds("h", "heldout", [{"id": "h", "text": text}])], embedder=self.emb())
        self.assertEqual(v["verdict"], "FAIL")
        self.assertEqual(v["totals"]["hits_short_exact"], 1)
        self.assertEqual(v["totals"]["n_short_train_rows"], 1)
        self.assertEqual(v["totals"]["n_short_heldout_rows"], 1)
        # case and whitespace differences are normalised away
        v2 = decontam.run_decontam([_ds("t", "train", [{"id": "t", "text": text.upper() + "  "}])],
                                   [_ds("h", "heldout", [{"id": "h", "text": text}])], embedder=self.emb())
        self.assertEqual(v2["totals"]["hits_short_exact"], 1)

    def test_short_rows_are_counted_even_without_a_match(self):
        v = _run("short_train.jsonl", "short_heldout.jsonl")
        self.assertEqual(v["totals"]["hits_short_exact"], 0)
        self.assertGreaterEqual(v["totals"]["n_short_heldout_rows"], 1)
        self.assertIn("UNKNOWN", v["methods"]["ngram"]["short_row_policy"])

    def test_manifest_sha256_mismatch_refuses_the_run(self):
        train, held = FX / "clean_train.jsonl", FX / "clean_heldout.jsonl"
        with self.assertRaises(ValueError) as cm:
            decontam.DataSet(id="t", role="train", path=train, sha256="0" * 64)
        self.assertIn("sha256 mismatch", str(cm.exception))
        man = Path("/tmp/szl-decontam-badpin.json")
        man.write_text(json.dumps({"sets": [
            {"id": "t", "role": "train", "path": str(train), "sha256": "f" * 64},
            {"id": "h", "role": "heldout", "path": str(held), "sha256": decontam.sha256_file(held)},
        ]}), encoding="utf-8")
        out = Path("/tmp/szl-decontam-badpin-verdict.json")
        if out.exists():
            out.unlink()
        rc = decontam.main(["--manifest", str(man), "--out", str(out), "--embedder", "off"])
        self.assertEqual(rc, 2)
        self.assertFalse(out.exists(), "no verdict may be written for unverified input")

    def test_verified_sha256_is_recorded_and_prefix_form_accepted(self):
        train = FX / "clean_train.jsonl"
        digest = decontam.sha256_file(train)
        ds = decontam.DataSet(id="t", role="train", path=train, sha256="sha256:" + digest.upper())
        self.assertEqual(ds.sha256, digest)
        self.assertTrue(ds.to_ref()["sha256_verified"])
        self.assertFalse(_ds("t", "train", [{"text": "x"}]).to_ref()["sha256_verified"])

    def test_ollama_host_guard_uses_exact_hostname(self):
        for ok in ("http://127.0.0.1:11434", "http://localhost:11434", "http://localhost", "http://[::1]:11434"):
            decontam._require_local_host(ok)
        for bad in ("http://localhost.evil.example", "http://127.0.0.1.evil.example:11434",
                    "http://127.0.0.1@evil.example", "https://127.0.0.1:11434", "http://evil.example/127.0.0.1",
                    "http://127.0.0.1:notaport", "ftp://localhost", ""):
            with self.assertRaises(ValueError, msg=bad):
                decontam._require_local_host(bad)
            with self.assertRaises(ValueError, msg=bad):
                decontam.OllamaEmbedder("nomic-embed-text", host=bad)

    def test_canary_status_is_skipped_when_nothing_was_checked(self):
        v = _run("clean_train.jsonl", "clean_heldout.jsonl")
        self.assertEqual(v["methods"]["canary"]["status"], "SKIPPED")
        self.assertEqual(v["methods"]["canary"]["n_canaries_checked"], 0)
        v2 = _run("canary_train.jsonl", "canary_heldout.jsonl")
        self.assertEqual(v2["methods"]["canary"]["status"], "RUN")
        self.assertGreaterEqual(v2["methods"]["canary"]["n_canaries_checked"], 1)

    def test_rotation_revision_is_unknown_unless_supplied(self):
        v = _run("clean_train.jsonl", "clean_heldout.jsonl")
        self.assertEqual(decontam.build_rotation_summary(v, "0" * 64, None)["rotation_revision_inspected"], "UNKNOWN")
        self.assertEqual(
            decontam.build_rotation_summary(v, "0" * 64, None, "abc123")["rotation_revision_inspected"], "abc123")

    def test_rotation_summary_marks_duplicate_and_short_hits_contaminated(self):
        text = "What is the capital of France exactly today"
        v = decontam.run_decontam([_ds("t", "train", [{"id": "t", "text": text}])],
                                  [_ds("h", "heldout", [{"id": "h", "text": text}])], embedder=self.emb())
        self.assertEqual(decontam.build_rotation_summary(v, "0" * 64, None)["sets"][0]["decontam_verdict"],
                         "CONTAMINATED")

    def test_new_verdict_fields_satisfy_the_schema(self):
        schema = json.loads(SCHEMA.read_text())
        v = _run("clean_train.jsonl", "clean_heldout.jsonl", status="EXAMPLE")
        self.assertEqual(_required_ok(v, schema), [])
        self.assertEqual(v["status"], "EXAMPLE")
        for k in ("n_short_train_rows", "n_short_heldout_rows", "hits_heldout_duplicate", "hits_short_exact"):
            self.assertIn(k, v["totals"])
            self.assertIn(k, v["per_heldout"][0])


if __name__ == "__main__":
    unittest.main()
