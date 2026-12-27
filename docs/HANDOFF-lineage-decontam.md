# Per-consumer handoff (local drafts)

All paths are relative to this directory, and to the same paths once they land
in `szl-holdings/szl-evidence-core` (the closest existing repo to the
`szl-evidence` name in the plan; `szl-evidence` itself does not exist).
Do not merge, publish, or sign from this handoff.

## Kamay — provenance and signing release (FP-5 / FP-7)

- Schema: `schemas/lineage.schema.json`
- Example (EXAMPLE only): `lineage/EXAMPLE-fixture-lineage.json`
- Paired verdict example: `lineage/EXAMPLE-fixture-contamination_verdict.json`
- Verdict schema: `schemas/contamination_verdict.schema.json`
- A lineage file at `lineage/<model>.json` must include base repo and
  revision, every dataset repo/revision/sha256/role (`train` | `heldout` |
  `eval_only`), the contamination verdict digest, the training receipt digest,
  license/rights refs, and `release_gate.status`.
- Treat any file with `"example": true` or `release_gate.status=EXAMPLE` as
  non-releasable. Do not sign it.
- Still open: wiring `model-provenance.yml` / `model-publish-gate.yml` to
  require a validating lineage file and a PASS verdict; real (non-EXAMPLE)
  lineage for a named model; fixing a11oy `cosign.yml` (Kamay's CI work).

## Rikuy — held-out rotation

- Tool: `tools/decontam.py`
- Check a new rotation batch against pinned train sets:

```bash
python tools/decontam.py \
  --manifest pins.json \
  --heldout new_cycle_probes.jsonl \
  --out contamination_verdict.json \
  --rotation-summary rotation_decontam.json \
  --rotation-revision-inspected <rotation repo revision you actually read> \
  --embedder auto
```

- `pins.json` is a top-level `sets` array (or a bare array) of objects with id, role, repo, revision,
  sha256, path, optional canary_guid. A `sha256` that does not match the file refuses the run (exit 2).
  Without `--rotation-revision-inspected` the summary records `UNKNOWN` for the inspected revision.
- `rotation_verdict` is `CLEAN` (PASS) or `CONTAMINATED` (FAIL). n stays 13.
- Canary GUIDs on held-out rows fail the gate if they appear in train text.
- Still open: a read of `SZLHOLDINGS/szl-heldout-rotation-private@a394e925`
  was not repeated after the box reset (no content download was attempted
  here). Confirm the rotation-schema field names against that private repo
  before relying on `--rotation-summary`. Embeddings stay `UNAVAILABLE`
  until a local embedder is present; that alone does not fail the gate.

## Saywa — #4 live-eval sampler

- Policy: `docs/RETENTION.md` (draft, not enacted)
- Tool: `tools/redact.py`

```bash
python tools/redact.py --text "<sample>"
python tools/redact.py --jsonl samples.jsonl --out samples.redacted.jsonl
```

- For `--deletion-receipt`, follow the [required inputs](RETENTION.md#recording-a-completed-check).
  Count alone is insufficient. The tool only records an external caller's completed absence check.
- Redact before storage. If redaction cannot run, drop the sample.
- Private data goes only to local models (no `:cloud`, no remote judges).
- Still open: named yes before deploying the sampler or starting the 90-day
  redacted-sample clock; optional local NER hook.

## YUH 2 — ledger

- No ledger rows are included in this PR. Rows are proposals made outside the repo; YUH 2 writes the ledger.

## Ayni

- Draft PR target: `szl-holdings/szl-evidence-core` (public; CODEOWNERS is
  `@stephenlutar2-hash` only). Opening the PR is the approved next step;
  merging is not.
