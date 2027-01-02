"""Source-only offline adapter binding. Uses Sigstore Model Signing's key mode."""
from __future__ import annotations

import argparse
import base64
import json
import re
import shutil
import tempfile
from pathlib import Path

from model_signing import signing, verifying


class Refused(ValueError):
    """No verified binding is available."""


def _unique(pairs):
    obj = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("duplicate JSON key")
        obj[name] = value
    return obj


def _invalid(value):
    raise ValueError("non-finite JSON constant")


def _object(raw: bytes) -> dict:
    obj = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid)
    if not isinstance(obj, dict) or not obj:
        raise ValueError("expected a nonempty JSON object")
    return obj


def _file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError("expected a nonempty regular file")
    return path


def _stage(root: Path, claim_id: str, adapter: Path, config: Path, receipt: Path) -> Path:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/#-]{0,199}", claim_id):
        raise ValueError("invalid claim identifier")
    model = root / "adapter-claim"
    model.mkdir()
    # Fixed role names. Never traverse the caller's model or key directory.
    shutil.copyfile(_file(adapter), model / "adapter_model.safetensors")
    config_bytes = _file(config).read_bytes()
    _object(config_bytes)
    (model / "adapter_config.json").write_bytes(config_bytes)
    raw = _file(receipt).read_bytes()
    record = _object(raw)
    for obj in (record, record.get("payload")):
        if isinstance(obj, dict) and obj.get("claim_id", claim_id) != claim_id:
            raise ValueError("receipt claim ID disagrees with the expected claim")
    (model / "evaluation.json").write_bytes(raw)
    claim = {"schema": "szl.adapter-claim/v1", "claim_id": claim_id}
    (model / "claim.json").write_bytes(
        json.dumps(claim, sort_keys=True, separators=(",", ":")).encode()
    )
    return model


def _require_profile(bundle: bytes) -> None:
    # Supplement upstream verification with this integration's required roles.
    # A valid signature on a partial manifest is insufficient.
    envelope = _object(bundle)["dsseEnvelope"]
    if envelope["payloadType"] != "application/vnd.in-toto+json":
        raise Refused("expected an in-toto payload")
    statement = _object(base64.b64decode(envelope["payload"], validate=True))
    if statement["predicateType"] != "https://model_signing/signature/v1.0":
        raise Refused("unexpected model signing profile")
    resources = statement["predicate"]["resources"]
    names = {"adapter_model.safetensors", "adapter_config.json", "evaluation.json", "claim.json"}
    if (len(resources) != len(names)
            or {r["name"] for r in resources} != names
            or any(r["algorithm"] != "sha256" for r in resources)):
        raise Refused("all four SHA-256 resources must be signed")


def sign(*, private_key: Path, signature: Path, adapter: Path,
         config: Path, receipt: Path, claim_id: str) -> None:
    """Emit a detached model-signing bundle. Never replace an existing path."""
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        model = _stage(root, claim_id, adapter, config, receipt)
        bundle = root / "claim.sig"
        signer = signing.Config().use_elliptic_key_signer(private_key=_file(private_key))
        signer.sign(model, bundle)
        raw = bundle.read_bytes()
        _require_profile(raw)
        with signature.open("xb") as out:
            out.write(raw)


def verify(*, public_key: Path, signature: Path, adapter: Path,
           config: Path, receipt: Path, claim_id: str) -> dict:
    """Check the expected claim and exact bytes under an independently supplied key."""
    try:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            model = _stage(root, claim_id, adapter, config, receipt)
            raw = _file(signature).read_bytes()
            _require_profile(raw)
            bundle = root / "claim.sig"
            bundle.write_bytes(raw)
            verifier = verifying.Config().use_elliptic_key_verifier(public_key=_file(public_key))
            verifier.verify(model, bundle)
    except Exception as exc:
        # Parse errors and upstream verifier failures both refuse the binding.
        raise Refused("adapter claim did not verify") from exc
    return {
        "status": "VERIFIED_WITH_SUPPLIED_KEY",
        "claim_id": claim_id,
        "production_disposition": "HOLD",
        "publication_eligible": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("sign", "verify"):
        cmd = actions.add_parser(name)
        cmd.add_argument("--claim-id", required=True)
        for option in ("adapter", "config", "receipt", "signature"):
            cmd.add_argument("--" + option, type=Path, required=True)
        key = "--private-key" if name == "sign" else "--public-key"
        cmd.add_argument(key, type=Path, required=True)
    options = vars(parser.parse_args())
    try:
        if options.pop("action") == "sign":
            sign(**options)
        else:
            print(json.dumps(verify(**options), sort_keys=True))
    except Exception:
        parser.exit(2, "REFUSED: adapter claim operation failed\n")


if __name__ == "__main__":
    main()
