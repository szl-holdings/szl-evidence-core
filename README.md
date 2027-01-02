# szl-evidence-core

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

The primitives under every SZL receipt, extracted once from 99 repositories.
Standard library only. No network, no signing, no claim beyond integrity.

```
python -m szl_evidence_core selftest                 # 122 fixtures, Gate 0
python -m szl_evidence_core vectors                  # szl.lambda/v1 reference, 60/60 bitwise
python -m szl_evidence_core compat <estate-root>     # byte-equality vs the ORIGINAL _chain.py files
python -m szl_evidence_core audit <estate-root>      # primitive divergence across 35 receipt files
python -m szl_evidence_core lambda-divergence <root> # 7 estate gates vs the golden vectors
```

Exit codes: 0 PASS, 1 REVIEW, 2 BLOCKED, 3 NOT_RUN/ERROR.

| module | what it is | provenance |
|---|---|---|
| `canonical` | two named canon profiles, algorithm-declared digests, fail-closed on NaN and non-string keys | new; numbers in its docstring come from `audit` |
| `chain` | `UnifiedReceiptChain`, `ReceiptChain`, `tensor_digest` | faithful port of szl-kernels `_chain.py` @ `c2b2fc8`; proven by `compat` |
| `lambda_gate` | `lambda_v1`, `gate_v1`, `evaluate_mapping`, `check_conformance` | szl-lambda-gate reference @ `fad9311` vendored byte-for-byte |
| `jcs` | RFC 8785 canonical JSON, third canon profile `CANON_JCS` | 20,012 doubles + 4,999 documents identical to the `rfc8785` reference |
| `merkle` | RFC 9162 tree hash, inclusion and consistency proofs; `UnifiedReceiptChain.checkpoint_v2` | 9/9 roots, 36/36 inclusion, 36/36 consistency vs transparency-dev vectors |

```python
from szl_evidence_core import UnifiedReceiptChain, evaluate_mapping

chain = UnifiedReceiptChain()                       # SHA3-256, 64-zero genesis, as the kernels
verdict = evaluate_mapping({"a1": .9, "a2": .9, "a3": .9, "a4": 0.0},
                           {"a1": .25, "a2": .25, "a3": .25, "a4": .25}, tau=0.8)
verdict.verdict, verdict.code, verdict.value        # ('NO_GO', 'ZERO_VETO', 0.0)  — exactly 0.0
chain.emit("lambda_gate", "gate", verdict.as_attrs())
chain.to_envelope()                                 # declares algorithm, canon, genesis, trust tier
```

What the audit measured, and this package fixes, is in `MIGRATION.md`. Who leads this
way of thinking and what we took from them is in `docs/FRONTIER.md`.
Evidence of every run is in `evidence/`.

Merkle proof verification rejects malformed tree sizes, indices, roots, and proof
hashes before evaluating a path, including equal-size consistency comparisons.
Roots and proof nodes must be `bytes` of the selected fixed-output hash's digest
length. Consistency verification retains its positive-earlier-size domain;
an empty tree hash is available through `mth([])`. These checks prove neither
the identity nor the truthfulness of a party supplying a valid root.


Compatibility runs fail if a discovered `_chain.py` cannot be imported or exposes
neither supported chain API. For a fixed estate, repeat `--require-chain` with
each expected path relative to the checkout root; a missing file then blocks the
run even when other consumers pass. CI requires all seven consumer paths and
fails on a clone error. The check compares the fetched source, not an immutable
historical consumer revision.

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.

## Scope and data boundary

szl-evidence-core provides integrity primitives for SZL receipts. It uses the standard library only, with no network, no signing, and no claim beyond integrity. Whether the repository is non-clinical or synthetic-only, and whether it accepts patient data or PHI, is UNKNOWN.

## What this is NOT

- It provides no network access or signing and makes no claim beyond integrity.
- Merkle proof checks do not prove the identity or truthfulness of a party supplying a valid root.
- Compatibility checks compare fetched source, not an immutable historical consumer revision.

## Separate integration fixture

[Adapter claim binding](integrations/adapter_claim/README.md) exercises
offline model signing on ephemeral fixtures. It lives outside the Python
package and uses an isolated environment. The core wheel and its dependency
contract are unchanged.

## License

Apache-2.0 — see [LICENSE](LICENSE).
