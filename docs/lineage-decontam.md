# Frontier practices drafts — lineage, decontam, retention (Qullqa)

Local drafts for frontier-practices plan items #5 (decontam) and #7 (lineage),
plus the #4 sampler retention and PII rules. Nothing here is merged, published,
signed, or enacted until a named yes.

`n` is locked at 13. Do not loosen it. Strip SFT wrappers and import headers
and re-run at the same `n`. Private data goes only to local models. Embeddings
use a local sentence-transformers cache or a local Ollama tag; otherwise the
embedding method is `UNAVAILABLE` and the 13-gram verdict still stands. No
remote APIs and no bulk weight downloads.

## Layout

- `tools/decontam.py` — 13-gram overlap, boilerplate split, optional local embeddings, canary GUIDs
- `tools/redact.py` — fail-closed PII redaction and deletion receipts
- `schemas/contamination_verdict.schema.json`
- `schemas/lineage.schema.json`
- `docs/RETENTION.md`
- `lineage/EXAMPLE-fixture-lineage.json` — **EXAMPLE only**, not a release
- `tests/` and `tests/fixtures/` — synthetic fixtures, no private Hub content

## Tests

```bash
python -m pytest -q tests/
```

## Consumers

See `HANDOFF-lineage-decontam.md`.

## What the tools check, and what they do not

- `decontam.py` scans 13-grams (n locked), exact declaration names/heads, canary GUIDs, an optional local
  embedding, heldout duplicates (a train row that reproduces >= 50% of a heldout row's rare 13-grams), and an
  exact whole-row match for rows under 13 tokens. Substring or paraphrase overlap involving a short row, and
  anything a missing local embedder would have caught, is **UNKNOWN**, not clean.
- A manifest `sha256` is verified against the file; a mismatch refuses the run.
- `redact.py` redacts known key shapes, assigned secrets (quoted or not), contact identifiers and cue-based names
  (heuristic; not a guarantee). If a high-risk pattern survives redaction the sample is dropped.
- Nothing here sets LIVE, MEASURED or `publication_eligible`. A `PASS`/`CLEAN` verdict is evidence for one
  pair of files only, not a release decision.
