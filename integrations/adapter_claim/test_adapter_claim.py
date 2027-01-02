"""Offline interoperability on generated test material. No production keys."""
import json
import sys
import tempfile
import unittest
from pathlib import Path


def deny_network(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto"}:
        raise RuntimeError("the model signing test must stay offline")


if __name__ == "__main__":
    sys.addaudithook(deny_network)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import adapter_claim


def fixture_keys(directory, prefix):
    key = ec.generate_private_key(ec.SECP256R1())
    private = directory / (prefix + ".priv")
    public = directory / (prefix + ".pub")
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private, public


class AdapterClaimTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.private, self.public = fixture_keys(self.folder, "one")
        self.adapter = self.folder / "weights.bin"
        self.config = self.folder / "config.json"
        self.receipt = self.folder / "eval.json"
        self.signature = self.folder / "claim.sig"
        self.adapter.write_bytes(b"synthetic adapter bytes")
        self.config.write_bytes(b'{"r":4}')
        self.receipt.write_bytes(b'{"claim_id":"P5.1","errors":3}')
        self.args = dict(adapter=self.adapter, config=self.config, receipt=self.receipt,
                         claim_id="P5.1", signature=self.signature)

    def test_round_trip_and_tamper(self):
        adapter_claim.sign(private_key=self.private, **self.args)
        self.assertIn("dsseEnvelope", json.loads(self.signature.read_bytes()))
        result = adapter_claim.verify(public_key=self.public, **self.args)
        self.assertEqual(result["claim_id"], "P5.1")
        self.assertEqual(result["production_disposition"], "HOLD")
        with self.assertRaises(FileExistsError):
            adapter_claim.sign(private_key=self.private, **self.args)

        for path, change in (
            (self.adapter, b"changed adapter"),
            (self.config, b'{"r":5}'),
            (self.receipt, b'{"claim_id":"P5.1","errors":0}'),
            (self.signature, b"{}"),
        ):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(change)
                with self.assertRaises(adapter_claim.Refused):
                    adapter_claim.verify(public_key=self.public, **self.args)
                path.write_bytes(original)

        _, wrong = fixture_keys(self.folder, "other")
        with self.assertRaises(adapter_claim.Refused):
            adapter_claim.verify(public_key=wrong, **self.args)
        self.args["claim_id"] = "P5.2"
        with self.assertRaises(adapter_claim.Refused):
            adapter_claim.verify(public_key=self.public, **self.args)

    def test_claim_binding_even_without_inline_id(self):
        self.receipt.write_bytes(b'{"errors":3}')
        adapter_claim.sign(private_key=self.private, **self.args)
        self.args["claim_id"] = "other"
        with self.assertRaises(adapter_claim.Refused):
            adapter_claim.verify(public_key=self.public, **self.args)

    def test_refuse_bad_inputs_before_signing(self):
        for raw in (b'{}', b'{"claim_id":"wrong"}', b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.subTest(raw=raw):
                self.receipt.write_bytes(raw)
                with self.assertRaises(ValueError):
                    adapter_claim.sign(private_key=self.private, **self.args)
                self.assertFalse(self.signature.exists())


if __name__ == "__main__":
    unittest.main()
