# Retention and PII redaction — SZL live-eval sampler (#4)

Status: **draft policy**, local only. Not enacted, not a legal opinion, and not
authorization to sample production traffic. Saywa owns the sampler pipeline;
Qullqa owns this retention and redaction rule set. Nothing here authorizes
push, deploy, spend, or the sampling of private traffic.

Related: `tools/redact.py`, `tools/decontam.py`, `schemas/lineage.schema.json`.
Frontier-practices plan item #4 (live evals on sampled production traffic).

## Hard rules

1. **Private data goes only to local models.** Sampled prompts, completions,
   receipts that may contain user content, and any unredacted debug copy may be
   sent only to local Ollama tags (or another on-box model). They must never be
   sent to `:cloud` tags, `treyleo16`, hosted judges, or any remote API.
2. **Redact before storage.** The sampler runs `tools/redact.py` (or an
   equivalent that meets these rules) *before* a sample is written to disk,
   object storage, or a dashboard. Fail closed: if redaction cannot run, drop
   the sample rather than store it raw.
3. **No secrets in logs, prompts, receipts, or this repository.**
4. **Unredacted private traffic is not a retention class we keep.** Do not
   persist it. A short encrypted quarantine (below) is the only exception and
   still needs a named yes before use.
5. **Deletion is receipted.** When a retention window ends, delete the objects
   and write a `deletion_receipt` (see `tools/redact.py --deletion-receipt`).
   Keep the receipt, not the data.

## Data classes and windows

Windows are measured from the time the object is first stored. They are
draft defaults for Stephen to confirm before the sampler is deployed.

| Class | What it is | Retain | Storage | End of life |
|---|---|---|---|---|
| `private_raw` | Unredacted production prompts, completions, or receipts | **0 days.** Do not persist. | Memory only, or a named-yes encrypted quarantine of at most 24 hours | Delete immediately; write a deletion receipt if a quarantine file was created |
| `redacted_live_sample` | Sampler output after `redact.py` | 90 days | Access-controlled store; no public bucket | Delete + deletion receipt |
| `live_eval_score` | Per-sample grades, judge marks, abstention flags (no raw text) | 13 months | Same store, separate prefix | Delete + deletion receipt, or roll into an aggregate and then delete |
| `aggregate_metrics` | Daily/weekly accuracy, refusal, ECE, abstention, drift PSI/KS | 13 months (draft; longer if a regulator or contract requires it) | Dashboard + signed summary receipts | Delete or archive the signed summary only |
| `deletion_receipt` | Proof a class was deleted | 3 years | Evidence store, no payload | Retain, then review |
| `contamination_verdict` | `contamination_verdict.json` for a train run | Life of the model + 3 years | Alongside lineage | Retain with lineage |
| `lineage_manifest` | `lineage/<model>.json` | Life of the model + 3 years | Provenance store | Retain with the signing bundle |
| `training_pin` / `frozen_heldout` | Pinned train and held-out files identified by repo, revision, and sha256 | Life of every model trained on them + 1 year after the set is retired | Existing dataset pins; private held-outs stay private | Do not silently overwrite; retire with a receipt |
| `encrypted_backup` of a class above | R2 or other backup of that class | Same window as the source class | Encrypted at rest; private key offline | Delete with the source class and receipt the deletion |

Backups must not outlive the source class. Unencrypted backups of PII are not
allowed.

## Redaction rules (fail-closed)

`tools/redact.py` must redact, at minimum:

- Email addresses
- Phone numbers
- Keys and tokens (PEM private keys, JWT-like strings, AWS access-key ids,
  GitHub PATs, Slack tokens, bearer / `sk-` style secrets, `api_key=` values)
- IPv4 and IPv6 addresses
- Names where detectable (introductions such as "my name is …", and
  capitalized First Last pairs after a short non-name blocklist)

Replacement markers are typed (`[REDACTED_EMAIL]`, `[REDACTED_PHONE]`,
`[REDACTED_TOKEN]`, `[REDACTED_IPV4]`, `[REDACTED_IPV6]`,
`[REDACTED_PRIVATE_KEY]`, `[REDACTED_NAME]`) so graders can see that a slot
was removed without seeing the value.

Fail closed means:

- If a detector cannot run, drop the sample.
- Name detection is heuristic and incomplete. Over-redaction is preferred to
  leaving a name in storage. An optional local NER tag may be plugged in later;
  it must also be local, with no remote APIs and no bulk weight downloads.
- Do not log the pre-redaction text, the regex captures, or the secret
  material.

Synthetic documentation values (for example `192.0.2.1`, `jane@example.com`)
are still redacted by the tool; that is intentional.

## Sampler placement

1. Read the signed router receipt.
2. Decide whether the request is in the sample.
3. Redact the payload with `redact.py`.
4. Persist only the redacted sample plus non-textual metadata (ids, timestamps,
   route, model id).
5. Grade with a **local** judge and/or a human spot-check. Human review uses
   the redacted sample.
6. Emit scores and drift features. Do not ship raw text to a dashboard that
   leaves the local trust boundary.

## Deletion receipts

A deletion receipt is a small JSON object with:

- `schema`: `szl.deletion_receipt/v1`
- `deleted_at` (UTC)
- `data_class` (from the table above)
- `object_digests` (sha256 of each deleted object, never the object itself)
- `method` (`unlink`, `shred`, or the object-store lifecycle action)
- `operator`
- `verification` (`stat_absent`, `list_absent`, or an equivalent check)
- `digest` of the receipt body

NOT YET IMPLEMENTED: `tools/redact.py --deletion-receipt` currently emits only `receipt_type`, `schema_version`,
`data_class`, `items_count`, `deleted_at`, `operator`, `inventory_sha256`, `note` and `receipt_sha256`. The
`object_digests`, `method` and `verification` fields above are policy requirements that the tool does not
produce or check yet; until it does, a receipt from the tool does not prove verified deletion.

Write the receipt only after verification shows the object is gone. Do not
embed leftover payload in the receipt.

## What this draft does not do

- It does not deploy the sampler or change production retention.
- It does not authorize GPU or judge spend.
- It does not change LIVE / MEASURED / publication_eligible flags.
- It is not a substitute for a counsel-reviewed privacy policy.
