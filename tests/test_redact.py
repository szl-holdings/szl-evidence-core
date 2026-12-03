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
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKFAKE\n-----END RSA PRIVATE KEY-----"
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
        self.assertNotIn("ghp_" + ("a" * 36), r.text)
        self.assertNotIn("hf_" + ("c" * 22), r.text)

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

    def test_cli_text(self):
        rc = redact.main(["--text", "mail me at ada@example.com"])
        self.assertEqual(rc, 0)

    def test_quoted_assignment_redacted(self):
        """H4: quoted assignments must be redacted (not only unquoted values)."""
        cases = [
            'config api_key = "abcd1234efgh5678"',
            'token: "abcd1234efgh5678"',
            "password=\"hunter2hunter2\"",
        ]
        for src in cases:
            with self.subTest(src=src):
                r = redact.redact_text(src)
                self.assertFalse(r.dropped, r.reason)
                self.assertIn("ASSIGNED_SECRET", r.kinds)
                self.assertNotIn("abcd1234efgh5678", r.text)
                self.assertNotIn("hunter2hunter2", r.text)
                self.assertIn("[REDACTED_ASSIGNED_SECRET]", r.text)

    def test_sk_proj_key_redacted(self):
        """H4: sk-proj- style keys (hyphen/underscore after sk-) must be redacted."""
        fake = "sk-proj-AAAABBBBCCCCDDDDEEEE"
        r = redact.redact_text("provider key " + fake + " used here")
        self.assertFalse(r.dropped, r.reason)
        self.assertIn("OPENAI_KEY", r.kinds)
        self.assertNotIn(fake, r.text)
        self.assertIn("[REDACTED_OPENAI_KEY]", r.text)
        # unhyphenated sk- keys must still match
        fake2 = "sk-AAAABBBBCCCCDDDDEEEEFFFF"
        r2 = redact.redact_text("legacy " + fake2)
        self.assertIn("OPENAI_KEY", r2.kinds)
        self.assertNotIn(fake2, r2.text)

    def test_high_risk_residual_drops(self):
        """H4: HIGH_RISK is used; a leftover high-risk span fails closed."""
        self.assertIn("ASSIGNED_SECRET", redact.HIGH_RISK)
        self.assertIn("OPENAI_KEY", redact.HIGH_RISK)
        leftover = "still has sk-proj-AAAABBBBCCCCDDDDEEEEFFFF in it"
        kinds = redact.residual_high_risk(leftover)
        self.assertIn("OPENAI_KEY", kinds)
        # Successfully redacted text must not be treated as residual.
        r = redact.redact_text('config api_key="abcd1234efgh5678"')
        self.assertFalse(r.dropped, r.reason)
        self.assertEqual(redact.residual_high_risk(r.text), [])


if __name__ == "__main__":
    unittest.main()
