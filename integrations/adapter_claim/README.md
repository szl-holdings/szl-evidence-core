# Offline adapter claim binding

This source-only tool uses the [Sigstore model-transparency implementation](https://github.com/sigstore/model-transparency/tree/v1.1.1)
in explicit local-key mode. The standard-library evidence core has no imports
from this tool. The tool, dependency and fixtures stay outside the wheel.

## Test with synthetic bytes

From an isolated Python 3.12 environment in this directory, run

```sh
python -m pip install -r requirements.txt
python test_adapter_claim.py -v
```

The test generates ephemeral P-256 keys under a private temporary directory
and blocks Python network connections. It signs and verifies a synthetic
adapter, configuration, evaluation and claim ID. Edits to any input, a
mismatched public key, malformed bundles or an unexpected claim must fail.
The integration uses neither Sigstore identity login nor a transparency log.
No real key or model is required. No bundle is uploaded.

## Interface

The expected claim ID comes from the caller's registry. Use a single
adapter file and JSON objects for the configuration and evaluation receipt.
The receipt may carry `claim_id` directly or under `payload`. Any such
field must agree. A receipt without an inline ID is associated through
the separately signed `claim.json` resource.

```sh
python adapter_claim.py sign --claim-id P5.1 --private-key test.priv \
  --adapter weights.safetensors --config config.json \
  --receipt eval.json --signature claim.sig

python adapter_claim.py verify --claim-id P5.1 --public-key test.pub \
  --adapter weights.safetensors --config config.json \
  --receipt eval.json --signature claim.sig
```

Supply a PEM public key independently of the bundle. The sample names
above refer to isolated test material. The signer requires a local test
PEM and refuses to overwrite the requested output. Verification prints
JSON only on success. Failures exit with status 2. Allocate temporary
space for a copy of the three inputs. The adapter is opaque bytes and
never loaded for inference.

Model Signing signs a directory with exactly four SHA-256 resources.
The receipt and configuration remain byte-exact. A detached Sigstore
bundle contains an in-toto model signature. Verification reconstructs
the directory from the expected claim ID and supplied artifacts, checks
the four required resource names, and runs the upstream verifier.

The result covers integrity relative to the supplied public key. Key
ownership, trusted time, registry authorization, evaluation truth,
embedded signatures, model quality and release approval remain outside
this check. The result is always on HOLD for production.
