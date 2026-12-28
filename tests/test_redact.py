#!/usr/bin/env python3
"""Tests for tools/redact.py. No network."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import redact  # noqa: E402


class RedactTests(unittest.TestCase):
    def test_email_phone_ip(self):
        text = "Write to ada@example.com or call (415) 555-0123 from 192.0.2.8 tonight."
        r = redact.redact_text(text)
        self.assertFalse(r.dropped)
        self.assertIn("EMAIL", r.kinds)
        self.assertIn("PHONE", r.kinds)
        self.assertIn("IPV4", r.kinds)
        self.assertNotIn("ada@example.com", r.text)
        self.assertNotIn("415) 555-0123", r.text)
        self.assertNotIn("192.0.2.8", r.text)
        self.assertIn("[REDACTED_EMAIL]", r.text)

    def test_ipv6(self):
        r = redact.redact_text("source 2001:db8:85a3::8a2e:370:7334 left")
        self.assertIn("IPV6", r.kinds)
        self.assertNotIn("2001:db8:85a3::8a2e:370:7334", r.text)

    def test_keys_and_pem(self):
        boundary = "-" * 5
        pem = f"{boundary}BEGIN RSA PRIVATE KEY{boundary}\nNOT-A-REAL-PEM-KEY\n{boundary}END RSA PRIVATE KEY{boundary}"
        text = (
            pem
            + " AKIAIOSFODNN7EXAMPLE"
            + " ghp_" + ("a" * 36)
            + " github_pat_" + ("b" * 22)
            + " hf_" + ("c" * 22)
            + " sk-ant-api03-" + ("d" * 20)
            + " Bearer abcdefghijklmnopqrstuvwxyz012345"
        )
        r = redact.redact_text(text)
        self.assertFalse(r.dropped, r.reason)
        for kind in ("PEM_KEY", "AWS_ACCESS_KEY", "GITHUB_TOKEN", "GITHUB_PAT", "HF_TOKEN", "ANTHROPIC_KEY", "BEARER"):
            self.assertIn(kind, r.kinds, kind)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", r.text)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", r.text)
        self.assertIn("[REDACTED_PEM_KEY]", r.text)
        self.assertNotIn("NOT-A-REAL-PEM-KEY", r.text)
        self.assertNotIn("ghp_" + ("a" * 36), r.text)
        self.assertNotIn("hf_" + ("c" * 22), r.text)

    def test_plain_test_marker_does_not_masquerade_as_pem(self):
        r = redact.redact_text("TEST-KEY-FIXTURE-NOT-REAL")
        self.assertFalse(r.dropped)
        self.assertNotIn("PEM_KEY", r.kinds)
        self.assertEqual(r.text, "TEST-KEY-FIXTURE-NOT-REAL")

    def test_assigned_secret(self):
        r = redact.redact_text("config api_key=supersecretvalue999")
        self.assertIn("ASSIGNED_SECRET", r.kinds)
        self.assertNotIn("supersecretvalue999", r.text)

    def test_name_heuristic(self):
        r = redact.redact_text("Hello, my name is Alice Johnson and I need help.")
        self.assertIn("NAME", r.kinds)
        self.assertNotIn("Alice Johnson", r.text)
        # Lean-like text without a name cue must not be wiped wholesale.
        lean = redact.redact_text("theorem NatAddZero (n : Nat) : n + 0 = n := by simp")
        self.assertNotIn("NAME", lean.kinds)
        self.assertIn("NatAddZero", lean.text)

    def test_json_sensitive_fields(self):
        obj = {
            "prompt": "user ada@example.com asked a question",
            "authorization": "Bearer supersecrettokenvalue",
            "email": "ada@example.com",
            "ok": True,
            "n": 3,
        }
        red, kinds, dropped, reason = redact.redact_obj(obj)
        self.assertFalse(dropped, reason)
        self.assertEqual(red["authorization"], "[REDACTED_FIELD]")
        self.assertEqual(red["email"], "[REDACTED_FIELD]")
        self.assertNotIn("ada@example.com", red["prompt"])
        self.assertIn("SENSITIVE_FIELD", kinds)
        self.assertIn("EMAIL", kinds)

    def test_fail_closed_on_error(self):
        # Force an error path by patching a rule temporarily? Use null text.
        r = redact.redact_text(None)  # type: ignore
        self.assertTrue(r.dropped)

    def test_mixed_case_cues_keep_name_capitalization_constraints(self):
        for cue in ("My name is", "I am", "I'm", "THIS IS", "Dr.", "Prof", "mS.", "This is Dr."):
            with self.subTest(cue=cue):
                r = redact.redact_text(f"{cue} Alice Example and friends.")
                self.assertEqual(r.text, f"{cue} [REDACTED_NAME] and friends.")
                self.assertEqual(r.kinds, ["NAME"])
                self.assertEqual(redact.redact_text(r.text).text, r.text)
        for prose in ("This is a test", "I am trying again", "theorem NatAddZero"):
            self.assertEqual(redact.redact_text(prose).text, prose)

    def test_whole_ipv6_addresses_and_delimiters(self):
        for addr in ("fe80::1", "2001:db8::", "2001:db8::1234:5678", "::1", "::",
                     "FE80::a%eth0", "::ffff:192.0.2.8", "1:2:3:4:5:6:7:8"):
            with self.subTest(addr=addr):
                r = redact.redact_text(f"source [{addr}]:443, then {addr}.")
                self.assertEqual(r.text, "source [[REDACTED_IPV6]]:443, then [REDACTED_IPV6].")
                self.assertEqual(r.kinds, ["IPV6"])
        self.assertEqual(redact.redact_text("fe80::1: request").text, "[REDACTED_IPV6]: request")
        prose = "time 12:34:56 and code a:b:c"
        self.assertEqual(redact.redact_text(prose).text, prose)

    def test_synthetic_jwt_in_text_and_nested_values(self):
        # Deliberately synthetic fragments, no encoded credentials or keys.
        token = ".".join(("eyJFixture", "fake_Payload", "fake-Signature_"))
        r = redact.redact_text(f"({token}), Bearer {token}")
        self.assertEqual(r.text, "([REDACTED_JWT]), [REDACTED_BEARER]")
        self.assertEqual(redact.redact_text(r.text).text, r.text)
        result, kinds, dropped, _ = redact.redact_obj({"prompt": [token, "v1.2.3"]})
        self.assertFalse(dropped)
        self.assertEqual(result, {"prompt": ["[REDACTED_JWT]", "v1.2.3"]})
        self.assertEqual(kinds, ["JWT"])
        bad_key = redact.redact_obj({token: "first", "[REDACTED_JWT]": "second"})
        self.assertEqual(bad_key, (None, ["JWT"], True, "sensitive_key_name"))
        self.assertEqual(redact.redact_text(".".join(("eyJFixture", "dummy", ""))).text,
                         "[REDACTED_JWT]")
        with patch.object(redact, "RULES", [rule for rule in redact.RULES if rule[0] != "JWT"]):
            r = redact.redact_text(token)
            self.assertTrue(r.dropped)
            self.assertEqual(r.reason, "residual_high_risk:JWT")
            self.assertIsNone(r.as_dict()["text"])

    def test_escaped_assignments_preserve_json_and_do_not_leave_tails(self):
        for value in ('fixture"tail', 'a\\b', 'ends\\', 'a\\"b', 'line\nbreak',
                      '[REDACTED_FAKE]"tail'):
            with self.subTest(value=value):
                r = redact.redact_text(json.dumps({"api_key": value, "keep": 1}))
                self.assertFalse(r.dropped)
                self.assertEqual(json.loads(r.text), {"api_key": "[REDACTED_ASSIGNED_SECRET]", "keep": 1})
                self.assertEqual(redact.redact_text(r.text).text, r.text)
        r = redact.redact_text(r"password='fake\'tail\\end' ok")
        self.assertEqual(r.text, "password='[REDACTED_ASSIGNED_SECRET]' ok")
        for malformed in ('token="unfinished', 'pwd="fixture' + "\\", r"password='fake\'"):
            r = redact.redact_text(malformed)
            self.assertTrue(r.dropped)
            self.assertNotIn("fixture", json.dumps(r.as_dict()))

    # ---- Kimi review (draft PR #40): quoted assignments, sk-proj keys, residual check ----
    # All values below are dummy strings.
    def test_quoted_assignments_are_redacted(self):
        cases = [
            ('api_key = "TEST-TOKEN-FIXTURE-NOT-REAL"', "TEST-TOKEN-FIXTURE-NOT-REAL"),
            ('token: "TEST-TOKEN-FIXTURE-NOT-REAL"', "TEST-TOKEN-FIXTURE-NOT-REAL"),
            ("password='hunter2hunter2'", "hunter2hunter2"),
            ('password="hunter2hunter2"', "hunter2hunter2"),
            ('{"password": "pw12345", "x": 1}', "pw12345"),
            ("passwd=hunter2", "hunter2"),
            ('client_secret: "zzzzzzzzzzzz"', "zzzzzzzzzzzz"),
            ("api_key=TEST-TOKEN-FIXTURE-NOT-REAL", "TEST-TOKEN-FIXTURE-NOT-REAL"),
        ]
        for text, secret in cases:
            r = redact.redact_text(text)
            self.assertFalse(r.dropped, text)
            self.assertIn("ASSIGNED_SECRET", r.kinds, text)
            self.assertNotIn(secret, r.text, text)
        # quote characters survive so the surrounding JSON still parses
        r = redact.redact_text('{"password": "pw12345"}')
        self.assertEqual(json.loads(r.text), {"password": "[REDACTED_ASSIGNED_SECRET]"})

    def test_prose_with_token_word_is_not_eaten(self):
        for t in ("the token: the end", "token: short", "password: abc"):
            self.assertEqual(redact.redact_text(t).text, t)

    def test_sk_proj_and_stripe_style_keys(self):
        for key in ("sk-proj-" + "A" * 30 + "-_x", "sk-svcacct-" + "B" * 30, "sk-" + "C" * 30,
                    "sk_live_" + "d" * 20, "rk_test_" + "e" * 20):
            r = redact.redact_text("use " + key + " now")
            self.assertFalse(r.dropped, key)
            self.assertNotIn(key, r.text, key)
            self.assertTrue({"OPENAI_KEY", "STRIPE_KEY"} & set(r.kinds), key)

    def test_redaction_is_idempotent_and_never_drops_its_own_placeholder(self):
        once = redact.redact_text('api_key="TEST-TOKEN-FIXTURE-NOT-REAL" password=hunter2hunter2')
        twice = redact.redact_text(once.text)
        self.assertFalse(twice.dropped)
        self.assertEqual(once.text, twice.text)

    def test_residual_high_risk_check_covers_every_high_risk_rule(self):
        self.assertEqual({k for k, _ in redact._HIGH_RISK_PATTERNS}, redact.HIGH_RISK)
        # Force a rule bug: a pattern whose replacement re-forms a secret. The sample is dropped.
        import re
        original = redact.RULES[:]
        try:
            redact.RULES[:] = [("OPENAI_KEY", re.compile(r"\bsk-X"))] + [r for r in original if r[0] != "OPENAI_KEY"]
            # the broken rule leaves the tail of the key, so the real pattern still sees a key
            r = redact.redact_text("sk-" + "Y" * 30)
            self.assertTrue(r.dropped)
            self.assertTrue(r.reason.startswith("residual_high_risk:"))
        finally:
            redact.RULES[:] = original

    def test_json_token_and_password_keys_wiped(self):
        red, _, dropped, _ = redact.redact_obj({"token": "t", "pwd": "p", "client_secret": "s", "ok": 1})
        self.assertFalse(dropped)
        self.assertEqual({k: red[k] for k in ("token", "pwd", "client_secret")},
                         {k: "[REDACTED_FIELD]" for k in ("token", "pwd", "client_secret")})

    def test_cli_text(self):
        rc = redact.main(["--text", "mail me at ada@example.com"])
        self.assertEqual(rc, 0)


class ReceiptTests(unittest.TestCase):
    """Synthetic caller reports only. No storage operations or real checks."""

    def setUp(self):
        self.inputs = dict(
            data_class="redacted_live_sample", count=2, operator="fixture-only",
            deleted_at="2000-01-01T00:00:00Z", object_digests=["A" * 64, "b" * 64],
            method="unlink", verification="stat_absent",
        )

    def test_receipt_binds_all_metadata_and_digests(self):
        rec = redact.deletion_receipt(**self.inputs)
        self.assertEqual(rec["schema"], "szl.deletion_receipt/v1")
        self.assertEqual(rec["receipt_type"], "deletion")
        self.assertEqual(rec["items_count"], 2)
        self.assertEqual(rec["object_digests"], ["a" * 64, "b" * 64])
        self.assertEqual(rec["verification_source"], "caller_reported")
        for field in ("deleted_at", "method", "verification", "operator", "data_class"):
            self.assertEqual(rec[field], self.inputs[field])
        self.assertNotIn("note", rec)
        self.assertNotIn("samples", rec)
        digest = rec.pop("digest")
        self.assertEqual(rec.pop("receipt_sha256"), digest)
        body = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(hashlib.sha256(body).hexdigest(), digest)
        for change in (dict(method="shred"), dict(object_digests=["b" * 64, "a" * 64])):
            other = redact.deletion_receipt(**(self.inputs | change))
            self.assertNotEqual(other["digest"], digest)

    def test_incomplete_or_unsafe_receipts_are_rejected(self):
        for change in (
            dict(count=0, object_digests=[]), dict(count=1), dict(count=True, object_digests=["a" * 64]),
            dict(object_digests=["z" * 64, "b" * 64]), dict(object_digests=["a" * 64 + "\n", "b" * 64]),
            dict(object_digests="a" * 64), dict(inventory_sha256="fixture"),
            dict(method="unknown"), dict(verification="pending"), dict(verification=None),
            dict(data_class="unknown"), dict(operator=""), dict(operator="fixture@example.com"),
            dict(operator="hf_" + "a" * 24), dict(deleted_at="2000-02-30T00:00:00Z"),
            dict(deleted_at="9999-01-01T00:00:00Z"), dict(deleted_at="2000-01-01"),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                redact.deletion_receipt(**(self.inputs | change))
        with self.assertRaises(TypeError):
            redact.deletion_receipt(**self.inputs, note="free text")

    def test_receipt_cli_requires_explicit_evidence_before_output(self):
        args = ["--deletion-receipt", "--class", "redacted_live_sample", "--count", "2"]
        evidence = ["--object-digest", "a" * 64, "--object-digest", "b" * 64,
                    "--deleted-at", self.inputs["deleted_at"], "--operator", "fixture-only",
                    "--method", "object_store_lifecycle", "--verification", "list_absent"]
        for missing in ([], evidence[:-2], evidence[:-1] + ["pending"]):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()), patch.object(Path, "open") as opened:
                with self.assertRaises(SystemExit) as error:
                    redact.main(args + missing + ["--out", "unused.json"])
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(out.getvalue(), "")
                opened.assert_not_called()
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(redact.main(args + evidence), 0)
        rec = json.loads(output.getvalue())
        self.assertEqual(rec["verification"], "list_absent")
        self.assertEqual(rec["method"], "object_store_lifecycle")
        self.assertEqual(rec["object_digests"], ["a" * 64, "b" * 64])


if __name__ == "__main__":
    unittest.main()
