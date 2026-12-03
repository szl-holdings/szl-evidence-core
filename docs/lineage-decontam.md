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
- `ledger/yuh2_ledger_rows_draft.csv` — draft rows for YUH 2

## Tests

```bash
python -m pytest -q tests/
```

## Consumers

See `HANDOFF.md`.
