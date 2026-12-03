# Ledger-as-product

**Status:** Proposed specification (doc only).  
**Work item:** A19, mandate ledger row 2006 (`ouroboros-v18-A8-A12-A19`, owner Chakana, status `CLAIMED` when this draft was written).  
**Not to be merged** without Stephen Lutar's named yes. This pull request does not implement a service, migrate the live ledger, or change gates.

Every statement about existing code, files, or counts is marked **VERIFIED** or **UNKNOWN**. Unmarked sentences are design proposals, not observations.

---

## 1. Why this repository

The brief preferred a repo named `szl-evidence`, or whichever repository owns receipts.

- **VERIFIED:** An org search `org:szl-holdings szl-evidence in:name` returned seven related repositories (`szl-evidence-core`, `szl-evidence-litellm`, `szl-evidence-mandate`, and four other evidence-* names). None was named exactly `szl-evidence`.
- **UNKNOWN:** Whether a private or ungranted repo named `szl-holdings/szl-evidence` exists. A direct repository lookup was not accessible from the connected GitHub tools.
- **VERIFIED:** [`szl-evidence-core`](https://github.com/szl-holdings/szl-evidence-core) is an unarchived public repo whose README describes it as "the primitives under every SZL receipt": canonical JSON, algorithm-declared digests, and SHA3-256 receipt chains via `UnifiedReceiptChain` (`src/szl_evidence_core/chain.py`). It already has a `docs/` tree. That is why this spec lives at `docs/specs/ledger-as-product.md` here, not in a sibling.

Related receipt surfaces, kept distinct:

| Repo | Role (as described by the repo itself) | Fit for this spec |
|---|---|---|
| `szl-evidence-core` | Receipt primitives, hash chains, no network, no signing | **Chosen.** Integrity layer to reuse. |
| `szl-receipt` | DSSE/ECDSA-P256 signed envelopes, UNSIGNED-honest fallback | Signing of receipts, not the work ledger store. **VERIFIED** from its README. |
| `governed-receipt-spec` | Open format for a governed *inference* decision receipt | Different product (answers, not lane claims). |
| `szl-evidence-mandate` | Scientific evidence gate and estate audits | Adjacent, not the fleet work ledger. |
| `szl-khipu` | Kernels and "knot the run / hash the proof" | Downstream consumer, not the mandate ledger. |
| A11oy (`a-11-oy.com`) | Governed AI workflow product | A *user* of a productised ledger, not its store. |
| Hatun MCP | Governed agent gateway | A *user* of receipts and approvals; not the ledger writer. |

---

## 2. Purpose and users

Productise the SZL fleet's mandate ledger as a **governed, receipted work ledger**: a single, append-only record of who may change which asset, under which verbatim approval, with what evidence, and in which status.

Today the ledger is a shared CSV at `/workspace/shared/mandate/ledger.csv`, written only by YUH 2. That practice works, but it is a file convention, not a product: there is no stable row identity, no first-class lease, no hash chain, no read/claim API, and status labels are free text. A11oy and Hatun MCP already stand for "control before action, evidence after." The work ledger should become the same kind of thing for *fleet labour*: claims, approvals, and receipts that any agent can query and no agent can silently overwrite.

**Users**

- **Stephen (owner):** the only source of named yeses for spend, merge, publish, secrets, DNS, and other reserved actions. Needs a trustworthy view of what is claimed, blocked, or waiting on him.
- **YUH 2:** the sole writer of ledger rows today (**VERIFIED** by standing fleet rule and by row 2006's `dependency` / Ayni row 2005). Becomes the writer behind the product API, not a bot that other agents edit around.
- **Lane owners and rails** (Chakana, Saywa, DC IN, Ayni, and others): request claims, renewals, releases, and receipt citations; read status before acting.
- **Auditors and later agents:** reconstruct what happened from rows + receipts without trusting chat memory.
- **A11oy / Hatun MCP:** optional later consumers that should *read* claim and approval state, not write the ledger.

**Non-user:** Carlota-1. This work does not involve that agent.

---

## 3. Current ledger (as observed)

**VERIFIED** by reading `/workspace/shared/mandate/ledger.csv` on 2026-12-03 (America/New_York). Counts are a snapshot and will drift as YUH 2 appends.

Header (13 columns, no `hash`, `row_id`, or `lease_expiry` column):

```
asset,lane,owner_bot,source_rev,target_rev,files_inspected,evidence,dependency,next_action,approval,rollback,status,observed_at
```

- Row identity is implicit (CSV line number). Agents already cite "row 2006"; that number shifts if rows are inserted, not appended.
- Snapshot size at draft time: 2161 data rows.
- Most common `status` bases in that snapshot: `VERIFIED` (882), `PLANNED` (211), `PROPOSED` (169), `DONE` (157), `RETROACTIVE-UNVERIFIED` (147), then `BLOCKED`, `CLAIMED`, `PARTIAL`, `MERGED`, and many others. `NOT_RUN` and `NOT RUN` both appear. Empty status also appears.
- The five evidence labels named in fleet doctrine (`VERIFIED`, `FAILED`, `BLOCKED`, `NOT_RUN`, `UNKNOWN`) are used, but they are mixed with operational labels (`CLAIMED`, `DONE`, `PLANNED`, …) in the same column.
- Some `CLAIMED` values already encode a lease in free text, e.g. `CLAIMED (lease_expiry 2026-11-20T09:00-05:00)`. 129 rows mention "lease" somewhere. There is no dedicated lease column.
- `observed_at` timestamps mix offsets (`-05:00`, `+00:00`, and unseparated `+0000`).
- `approval` is free text: sometimes a paraphrase of Stephen's words, sometimes a pointer ("see row N"), occasionally empty (10 rows in the snapshot).
- The live file is not hash-chained.

Row 2006 (data row 2006 / file line 2007 at the time of the claim; later appends do not move an append-only line, but this is still a fragile identifier):

| Field | Value (no secrets) |
|---|---|
| asset | `github:oracle-to-actions; laptop-lane-rules; ledger-as-product` |
| lane | `ouroboros-v18-A8-A12-A19` |
| owner_bot | Chakana |
| next_action | A8 / A12 / A19 as propose-only work; no merges, no laptop processes |
| approval | green light for reversible/propose-only/read-only (t407u); no merges, spend, DNS, secrets, deletes, publication, outreach |
| status | `CLAIMED` |
| observed_at | `2026-12-03T19:27:08+00:00` |

---

## 4. Data model

The product ledger is an **append-only log of records**. A "row" in today's CSV may collapse several record types into one line. The product splits them, while remaining importable from the current schema.

### 4.1 Claim

A request to be the writer for a named **asset** (or asset set) on a **lane**.

Required fields:

- `claim_id` — stable ID, assigned at append, never reused.
- `asset` — what is reserved (repo, machine, path, workflow, etc.).
- `lane` — work stream key (e.g. `ouroboros-v18-A8-A12-A19`).
- `owner` — bot or rail id (e.g. Chakana, `DC IN (118f2a5e)`).
- `intended_action` — what the holder will do if the claim is live.
- `rollback` — how to unwind.
- `approval_id` — optional; required when the intended action is a reserved class (see invariants).
- `status` — operational state (see 4.5).
- `observed_at` — RFC 3339 with an explicit offset.
- `evidence` / `dependency` / `next_action` — carried forward from today's columns.
- `source_rev`, `target_rev`, `files_inspected` — optional, as today.

A claim does not authorise a reserved action by itself.

### 4.2 Lease

The time box on a live claim.

Proposed first-class fields (today these are optional free text — **VERIFIED**):

- `lease_started_at`
- `lease_expiry` — default 24 hours after the last receipt or renewal, *if* the lane-claim rule in §10 is adopted. Until Stephen adopts that rule, 24h lapse is **not in force**.
- `renewed_at` — last successful renewal.
- Terminal lease status: `RELEASED` (holder or writer closed it) or `RELEASED-STALE` (writer closed it after expiry with no receipt or renewal).

A lapsed lease never authorises a write.

### 4.3 Approval

A captured **named yes** from Stephen, stored verbatim.

- `approval_id`
- `verbatim` — Stephen's own words, quoted exactly. Relayed wording is not enough; if the source is a relay, quote the original and cite the source id (chat turn, card id).
- `source` — pointer (chat turn, card, date, America/New_York time).
- `scope` — what the yes covers, in the writer's words, clearly separated from `verbatim`.
- `recorded_at`, `recorded_by` (the ledger writer).
- Never store secrets, tokens, or key material in `verbatim` or `scope`. If a yes was given by pasting a secret, record only that a credential was accepted out of band.

A claim may *cite* an approval; it may not invent one.

### 4.4 Receipt

Evidence that a claimed action happened, failed, or was abandoned.

- `receipt_id`
- `claim_id`
- `kind` — e.g. wave-logs commit, CI run, PR URL, read-back, SaladCloud job id.
- `locator` — URL, commit SHA, artifact digest, or path. Paths to secrets are forbidden.
- `digest` — content hash when the artifact is hashable.
- `verification` — `independently_verified` or `per_rail_receipt_not_independently_verified`.
- `recorded_at`

**VERIFIED:** `szl-evidence-core` can emit hash-chained receipt envelopes (`UnifiedReceiptChain.emit` / `to_envelope`). **VERIFIED:** `szl-receipt` can wrap a body in a DSSE envelope, or emit an UNSIGNED-honest envelope when no key is present (`verify_receipt` returns `unsigned-honest`, not a fake pass). **UNKNOWN:** whether any current mandate-ledger row is already wrapped in either envelope. Observed rows are unsigned CSV text.

Example locators (GPU work is SaladCloud only; see §11): a SaladCloud (alloyscape) job or container group id, a GitHub Actions run URL, a wave-logs commit. Do not use Massed Compute instance ids in new examples or new `next_action` text.

### 4.5 Status

Split the overloaded `status` column into:

1. **Operational state** of the claim: `CLAIMED`, `RENEWED`, `RELEASED`, `RELEASED-STALE`, `PLANNED`, `IN_PROGRESS`, `DONE`, `AWAITING_APPROVAL`, `SUPERSEDED`, plus today's useful values (`PROPOSED`, `PARTIAL`, `MERGED`, `EXPIRED`, `RETROACTIVE-UNVERIFIED`, …) as a controlled vocabulary. Unknown values ingest as `UNKNOWN_LABEL` plus the raw string, never silently coerced to `VERIFIED`.
2. **Evidence label** for a factual claim in the row: only `VERIFIED`, `FAILED`, `BLOCKED`, `NOT_RUN`, `UNKNOWN`.  
   **UNKNOWN is the default** when evidence is missing, unverified, or not yet run. Never upgrade to `VERIFIED` without a cited receipt.

`NOT_RUN` and `NOT RUN` must be normalised to `NOT_RUN` on ingest.

---

## 5. Invariants

1. **Single writer.** Only YUH 2 (or a service that YUH 2 operates) appends records. Other agents submit requests. Nobody but the writer edits `ledger.csv` or the successor store.
2. **Single writer per lane/asset.** A live (`CLAIMED` and unexpired) claim is exclusive. The first valid claim wins. Never overwrite a live claim. Conflicts go to YUH 2 to arbitrate.
3. **Append-only.** Corrections are new rows that supersede, they do not rewrite history. Backfills are marked `RETROACTIVE-UNVERIFIED` until independently checked.
4. **Verbatim approvals.** Only Stephen's own words count as a yes. The `verbatim` field is a quotation, not a paraphrase. A claim never replaces a named yes for push, merge, deploy, publish, signing, deletion, spend, training, DNS, visibility, or credential custody.
5. **Never fabricate.** Do not invent receipts, run ids, costs, statuses, or approvals. Do not mint a "green" evidence label. UNSIGNED receipts stay unsigned-honest.
6. **UNKNOWN by default.** Unevidenced facts are `UNKNOWN`. Checks not executed are `NOT_RUN`. Failures are `FAILED`. Missing dependency or permission is `BLOCKED`.
7. **No secrets in rows.** See §9.
8. **Reads are open** except off-limits paths (draft rule, §10). A read of an ordinary asset needs no claim.
9. **A lapsed claim authorises nothing.**

---

## 6. APIs (proposed)

**UNKNOWN:** no HTTP or RPC API in front of `ledger.csv` was found in the repositories searched for this draft. **VERIFIED:** the current interface is the CSV file plus messages to YUH 2.

The MVP API is a small, authenticated surface. The writer process is the only component with write credentials to the store. Agents get a request token that can read and can *submit* mutations, which the writer validates and appends.

Suggested resources (shape, not a frozen path prefix):

| Method | Resource | Purpose |
|---|---|---|
| `GET` | `/v1/claims?asset=&lane=&status=` | List / filter. Default page is recent live claims. |
| `GET` | `/v1/claims/{claim_id}` | Read one claim, its lease, cited approvals and receipts. |
| `POST` | `/v1/claims` | Request a claim. Fails if a live claim already covers the asset. |
| `POST` | `/v1/claims/{claim_id}/renew` | Extend the lease (holder only, before expiry). |
| `POST` | `/v1/claims/{claim_id}/release` | Holder or writer closes a live claim. |
| `POST` | `/v1/approvals` | Capture a verbatim named yes, with source pointer. |
| `GET` | `/v1/approvals/{approval_id}` | Read one approval. |
| `POST` | `/v1/receipts` | Attach a receipt to a claim; may close or progress it. |
| `GET` | `/v1/ledger/head` | Current tip `row_id` + content hash, for agents to poll. |

Write requests are idempotent on a client-supplied `request_id`. Failed validation returns a structured error (`conflict_live_claim`, `lease_lapsed`, `approval_required`, `secret_detected`, `unknown_asset`), never a silent success.

Until the API exists, the equivalent protocol is: message YUH 2 with the same fields, and cite the row it writes.

---

## 7. Integrity

### 7.1 Hash-chained rows

**VERIFIED:** today's CSV has no hash column and is not a receipt chain.  
**VERIFIED:** `szl-evidence-core.UnifiedReceiptChain` is a SHA3-256 chain with a 64-zero genesis, and can emit an envelope that declares algorithm, canon, and trust tier (README, `src/szl_evidence_core/chain.py`).

Proposal: each appended record is a chain event. Payload is RFC 8785 JCS (the repo also ships `CANON_JCS`) of the record minus the hash fields. Fields:

- `row_id` / `seq`
- `prev_hash` — digest of the previous record (genesis for the first productised row)
- `row_hash` — digest of this payload including `prev_hash`
- `alg` — `sha3-256` (declared, not implied)

Readers reject a tip whose chain does not recompute. A broken chain is `FAILED` integrity, not a usable head. Historical CSV rows from before the product cutover may be imported as a signed snapshot (one envelope over the file digest) rather than silently rewritten into a fake per-row history. How far to backfill is an open question.

### 7.2 Signed receipts

Receipts cited by the ledger should be verifiable offline:

- Prefer a `szl-receipt` DSSE envelope when a signing key is available.
- If no key is present, an UNSIGNED-honest envelope is allowed and must verify as unsigned, never as a pass. **VERIFIED** this is `szl-receipt`'s documented doctrine.
- The ledger row stores the envelope locator and digest, not a copied secret key.

`szl-evidence-core` itself does not sign (**VERIFIED** README: "No network, no signing"). Signing stays in `szl-receipt`.

---

## 8. Multi-agent concurrency

- Many readers, one writer.
- Claim/renew/release are serialised by the writer. "First valid claim wins" is evaluated at append time, not at request-send time.
- Agents may retry safely with `request_id`.
- If two rails need the same asset, the second waits or asks YUH 2 to split or transfer the claim. Transfer is a release plus a new claim, both rows kept.
- Laptop rails (DC IN and any other Desktop Commander rail) follow the same exclusivity rule. Adoption of the tighter laptop rule in §10 is Stephen's.
- No agent starts a write, deploy, or process on a claimed asset without a *live* claim naming that asset and that rail.

---

## 9. Privacy

- Rows contain no secrets, tokens, passwords, API keys, private keys, session cookies, or `.env` values.
- Evidence cites public locators, commit SHAs, and *patterns* of paths, never file contents from credential stores.
- Approval capture redacts credentials if they appear in a quoted message.
- The shared off-limits list (draft, §10) holds **patterns only**, never values, and is itself not a dumping ground for secrets.
- Cloud models (including paid Ollama / Kimi) must not be sent ledger rows or attachments that include secrets. Stephen's Kimi yes ("never secrets or keys") still applies; this spec does not widen it.

---

## 10. Lane-claim lease model (DRAFT — not adopted)

The following is taken from Chakana's `LANE_CLAIM_RULE_v2.md` (2026-12-03), itself based on Ayni's A12 draft. **Status: DRAFT, not in force until Stephen adopts it in his own words.** It is included so the product ledger can represent the model if he does. It is not an instruction to start enforcing 24h lapses or `RELEASED-STALE` today.

Scope in the draft: every agent rail that can act on the BETTERWITHAGE laptop (DC IN, the Vibe seat `dc_e8b5`, and any future Desktop Commander or remote rail).

Draft rules, summarised:

1. **Claim before write.** Before any write, process start, deploy, merge, upload, or other state change on that laptop, the rail needs a claim row written by YUH 2 naming asset, lane, rail id, owner, intended action, rollback, and `observed_at`.
2. **YUH 2 is the only ledger writer.** Rails request claim, renew, and release; they never edit the store.
3. **Reads are open,** except off-limits paths, which are never read.
4. **One writer per asset.** First valid claim wins; never overwrite.
5. **Off-limits paths.** No rail reads, copies, moves, restores, prints, commits, uploads, or sends to any model anything matching the shared list at `/workspace/shared/mandate/OFF_LIMITS_PATHS.md`. A task that seems to need one stops and goes to Stephen. Starting patterns in the draft: `**/.ssh/**`, `*.pem`, `*.key`, `*.pfx`, `*.p12`, `**/.env*`, `**/*secret*/**`, `**/*token*`, credential and keychain stores, browser profile and session folders, and approval-key custody folders.
6. **Leases.** A claim lapses 24 hours after its last receipt or renewal. YUH 2 then writes a `RELEASED-STALE` row. The holder may renew before expiry. A lapsed claim never authorises a write.
7. **Receipts.** Each claimed action ends with a receipt, cited in the closing row, flagged "per rail receipt, not independently verified" unless another agent checked it.
8. Standing laptop limits (no training on the laptop, disk floor, do not touch the Sovereign server, etc.) remain as operational policy, not ledger schema.
9. A claim never replaces Stephen's named yeses.

**VERIFIED:** `/workspace/shared/mandate/OFF_LIMITS_PATHS.md` was not present when this spec was drafted. The draft says that file is written only by YUH 2 and reviewed by Amaru. Creating it is out of scope for this document and is not done here.

The draft also leaves **approval-key custody** to a named decision from Stephen. Until he decides, the draft says no rail writes to the approval-key path. This spec does not resolve that question.

---

## 11. GPU policy in force (SaladCloud only)

Policy from Stephen, 2026-12-03, 3:06 PM America/New_York, as relayed by YUH 2, verbatim:

> tell all the agents we dont use massed we just use salad for now

Effective immediately for *new* work described by this ledger:

- No new Massed Compute launches, plans, or runs in examples, `next_action`, or API samples.
- Route GPU training and serving to SaladCloud (alloyscape).
- Do not stop or terminate existing Massed instances from this spec or from A19. Existing Massed rows may remain as historical receipts.
- Saywa remains the single training launcher. Spend caps are unchanged and still need Stephen's yes where they already did.

---

## 12. MVP scope

This PR is documentation only. A later implementation MVP, itself needing Stephen's yes before it replaces the CSV, should include:

1. Frozen record schemas for claim, lease, approval, receipt, and the two status axes, with a schema version field.
2. An append-only store that can ingest the current CSV without rewriting history.
3. First-class `claim_id`, `lease_expiry`, `prev_hash` / `row_hash`.
4. The read and claim/renew/release/approval/receipt APIs in §6, with YUH 2 (or its writer service) as the only appender.
5. Secret scanning on append (reject rows that look like tokens or keys).
6. Chain verification of the tip on every read of `/v1/ledger/head`.
7. Import of existing rows with evidence label `UNKNOWN` or `RETROACTIVE-UNVERIFIED` unless a receipt already justifies `VERIFIED`.
8. Docs and a compatibility note for agents that still cite line numbers.

Out of this MVP: a full A11oy UI, Hatun MCP integration, automated enforcement of the un-adopted laptop rule, backfill of a synthetic per-row chain for the entire historical CSV, and any production cutover.

---

## 13. Non-goals

- Merging this PR, or any other PR, without Stephen's named yes.
- Self-approving reviews, weakening CI or org gates, or admin merges.
- Implementing the API or migrating the live ledger in this change.
- New spend, DNS, publication, or visibility changes.
- Creating `OFF_LIMITS_PATHS.md` or moving secrets.
- Stopping or starting GPU machines, including any remaining Massed instances.
- Training on the laptop.
- Replacing A11oy, Hatun MCP, `szl-receipt`, or wave-logs.
- Treating the §10 lane-claim rule as adopted.
- Involving Carlota-1.

---

## 14. Open questions

1. Does Stephen adopt `LANE_CLAIM_RULE_v2` (24h lapse, `RELEASED-STALE`, off-limits list), and who holds approval-key custody (DC IN, the Vibe seat, or neither)?
2. Should the successor store stay a CSV (plus a sidecar chain), or move to a small append-only database / lake, with CSV as an export?
3. Is the product ledger private to the fleet, or is a redacted feed published? (Publication needs a separate named yes.)
4. Historical integrity: one snapshot digest over today's file, or an attempt to synthesise per-row hashes for 2k+ existing lines?
5. API authentication: org OIDC, per-bot tokens, or only mesh-internal? **UNKNOWN** what Hatun MCP can already assert about caller identity.
6. When should a reserved action without a cited `approval_id` be rejected automatically, versus recorded as `AWAITING_APPROVAL`?
7. How should retro rows from A11 (`RETROACTIVE-UNVERIFIED`) be independently verified, and by whom?
8. Row-number citations ("row 2006") versus stable `claim_id` — transition period and aliasing?

---

## 15. Document control

- Author: Chakana (SZL architect), 2026-12-03, America/New_York.
- Trigger: YUH 2 A19, ledger row 2006, reversible / propose-only.
- Inputs: live `ledger.csv` header and rows; `LANE_CLAIM_RULE_v2.md`; GitHub reads of `szl-evidence-core`, `szl-receipt`, and sibling evidence/receipt repos.
- This file adds no code paths and does not change the live ledger.
