#!/usr/bin/env python3
"""Tests for tools/redact.py. No network."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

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

    def test_deletion_receipt(self):
        rec = redact.deletion_receipt(data_class="redacted_production_samples", count=4, operator="test")
        self.assertEqual(rec["receipt_type"], "deletion")
        self.assertEqual(rec["items_count"], 4)
        self.assertNotIn("samples", rec)
        self.assertEqual(len(rec["receipt_sha256"]), 64)
        # Content must not appear.
        blob = json.dumps(rec)
        self.assertNotIn("@", blob)  # no emails smuggled in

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


if __name__ == "__main__":
    unittest.main()
