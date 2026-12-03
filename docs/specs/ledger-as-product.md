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

- **Stephen (owner):** the only source of named yeses for reserved actions. The reserved class is exactly the list in §5 invariant 4: push, merge, deploy, publish, signing, deletion, spend, training, DNS, visibility, and secrets / credential custody. Needs a trustworthy view of what is claimed, blocked, or waiting on him.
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
- `asset` — what is reserved (repo, machine, path, workflow, etc.). May name a set. The writer stores a canonical list of members (today's semicolon-separated string is one spelling, not a second identifier space). A claim is atomic over the whole set: it is accepted for all members or it fails; never a partial grant. Two live claims conflict if their member sets overlap or one contains the other. `unknown_asset` is returned for a malformed identifier; a formal asset registry is an open question (§14).
- `lane` — work stream key (e.g. `ouroboros-v18-A8-A12-A19`).
- `owner` — the bot or person accountable for the work (e.g. Chakana).
- `rail` — the executor rail that will act (e.g. `DC IN (118f2a5e)`, `dc_e8b5`). This is distinct from `owner`. A live claim must name both. Today's CSV has no rail column; until one exists, the writer records rail in `owner_bot` or `next_action` only as a transitional spelling, and new product records always set `rail`.
- `intended_action` — what the holder will do if the claim is live.
- `rollback` — how to unwind.
- `approval_id` — optional on non-reserved work; required when `intended_action` is in the reserved class (§5 invariant 4). If a reserved claim arrives without a citable approval, the writer either rejects with `approval_required` or appends it as `AWAITING_APPROVAL` (see §14 question 6); it must not become a writable live claim until an `approval_id` is cited.
- `status` — operational state (see 4.5).
- `evidence_label` — one of the five evidence labels in 4.5. Default `UNKNOWN`. Required on every claim record; not a substitute for `status`.
- `observed_at` — RFC 3339 with an explicit offset. The writer assigns `observed_at`, `lease_started_at`, `lease_expiry`, and `renewed_at`; it does not trust a client-supplied clock.
- `evidence` / `dependency` / `next_action` — carried forward from today's columns.
- `source_rev`, `target_rev`, `files_inspected` — optional, as today.

A claim does not authorise a reserved action by itself.

### 4.2 Lease

The time box on a live claim.

Proposed first-class fields (today these are optional free text — **VERIFIED**):

- `lease_started_at`
- `lease_expiry` — default 24 hours after the last receipt or renewal, *if* the lane-claim rule in §10 is adopted. Until Stephen adopts that rule, 24h lapse is **not in force**.
- `renewed_at` — last successful renewal.
- Terminal lease status: `RELEASED` (holder or writer closed it) or `RELEASED-STALE` (writer closed it after expiry with no receipt or renewal). `EXPIRED` is not a stored operational state; it is the derived condition `now >= lease_expiry`. The writer should then append `RELEASED-STALE`, but a claim is already lapsed once the expiry timestamp is reached, even if that closing row has not been written yet.

Lease evaluation, when 24h lapse is in force:

- The writer uses a single clock, recorded as RFC 3339 with an explicit offset (UTC preferred).
- While a claim is live, a successful renewal or a receipt attached to that claim sets `lease_expiry` to 24 hours after the writer's `recorded_at` for that event. Receipts do not extend a lapsed claim; `POST .../renew` after expiry fails with `lease_lapsed`.
- A write is authorised only if the claim is still live at the moment of the write, not merely at the start of a long action. If work may outlast the lease, the holder renews first.
- Lapse is computed from `lease_expiry`, not from the presence of a `RELEASED-STALE` row.

A lapsed lease never authorises a write.

### 4.3 Approval

A captured **named yes** from Stephen, stored verbatim.

- `approval_id`
- `verbatim` — Stephen's own words, quoted exactly, when the quotation contains no secret. Relayed wording is not enough; if the source is a relay, quote the original and cite the source id (chat turn, card id). If credentials appear in the source message, store a *redacted quotation* with explicit markers (for example `[REDACTED-CREDENTIAL]`), set `verbatim_redacted: true`, and do not claim a byte-for-byte copy of the original message. Keep the source pointer; do not store the secret, and do not store a hash of the secret.
- `source` — pointer (chat turn, card, date, America/New_York time).
- `scope` — what the yes covers, in the writer's words, clearly separated from `verbatim`. The writer must not broaden this beyond the yes.
- Structured scope, proposed and machine-checkable, alongside the prose `scope`: `scope_actions`, `scope_assets`, `expires_at`, `one_time` (default true for spend and credential-custody yeses unless the yes says otherwise), and optional `revoked_by` / superseding `approval_id`. A claim may cite an approval only when the intended action and asset are inside that structured scope and the approval is unexpired and unrevoked. A generic yes is not reusable outside the scope recorded with it.
- `recorded_at`, `recorded_by` (always the ledger writer). Only the writer appends approval records, and only from a verifiable source pointer to Stephen's own words (or a relay that quotes those words and cites the source id). A request token cannot mint an approval.
- Never store secrets, tokens, or key material in `verbatim` or `scope`. If a yes was itself given by pasting a secret, do not quote it at all: record only that a credential was accepted out of band, with a source pointer and no secret material.

A claim may *cite* an approval; it may not invent one.

### 4.4 Receipt

Evidence that a claimed action happened, failed, or was abandoned.

- `receipt_id`
- `claim_id` — must name an existing claim. The writer rejects receipts for unknown, released, or other holders' claims unless the writer itself is attaching a close-out.
- `kind` — e.g. wave-logs commit, CI run, PR URL, read-back, SaladCloud job id.
- `locator` — URL, commit SHA, artifact digest, or path. Paths to secrets are forbidden. For `independently_verified`, the locator must be retrievable by a verifier (URL, commit, or content digest), not only a private filesystem path.
- `digest` — content hash when the artifact is hashable.
- `digest_alg` — declared algorithm for `digest` (for example `sha256` or `sha3-256`). Required when `digest` is present; do not inherit it silently from the row-chain `alg`.
- `verification` — `independently_verified` or `per_rail_receipt_not_independently_verified`. Default is `per_rail_receipt_not_independently_verified`. The writer does not take the client's word for independence: `independently_verified` also requires `verified_by` (a different rail or person than the holder), `verified_at`, and a method or evidence locator.
- `recorded_at`

**VERIFIED:** `szl-evidence-core` can emit hash-chained receipt envelopes (`UnifiedReceiptChain.emit` / `to_envelope`). **VERIFIED:** `szl-receipt` can wrap a body in a DSSE envelope, or emit an UNSIGNED-honest envelope when no key is present (`verify_receipt` returns `unsigned-honest`, not a fake pass). **UNKNOWN:** whether any current mandate-ledger row is already wrapped in either envelope. Observed rows are unsigned CSV text.

Example locators (GPU work is SaladCloud only; see §11): a SaladCloud (alloyscape) job or container group id, a GitHub Actions run URL, a wave-logs commit. Do not use Massed Compute instance ids in new examples or new `next_action` text.

### 4.5 Status

Split the overloaded `status` column into two axes. They are not interchangeable.

1. **Operational state** of the claim, a finite vocabulary: `PLANNED`, `PROPOSED`, `AWAITING_APPROVAL`, `CLAIMED`, `RENEWED`, `IN_PROGRESS`, `PARTIAL`, `DONE`, `MERGED`, `RELEASED`, `RELEASED-STALE`, `SUPERSEDED`, `RETROACTIVE-UNVERIFIED`. Unknown values ingest as `UNKNOWN_LABEL` plus the raw string, never silently coerced to `VERIFIED` or to a live state. `EXPIRED` is not stored; see 4.2. `RETROACTIVE-UNVERIFIED` is an operational origin (a backfill), not an evidence label; its `evidence_label` stays `UNKNOWN` until independently checked.
2. **Evidence label** for a factual assertion in the record: only `VERIFIED`, `FAILED`, `BLOCKED`, `NOT_RUN`, `UNKNOWN`.  
   **UNKNOWN is the default** when evidence is missing, unverified, or not yet run. Never upgrade to `VERIFIED` without a cited receipt whose `verification` is `independently_verified`. A per-rail receipt is not sufficient.

Live and writable:

- **Live** (exclusive of the asset): an unexpired claim in `CLAIMED`, `RENEWED`, `IN_PROGRESS`, or `AWAITING_APPROVAL`.
- **Writable** (authorises a write named in the claim): an unexpired claim in `CLAIMED`, `RENEWED`, or `IN_PROGRESS`. `AWAITING_APPROVAL` holds the asset but authorises no reserved write until an `approval_id` is cited and the state becomes `CLAIMED` (or `IN_PROGRESS`).

`NOT_RUN` and `NOT RUN` must be normalised to `NOT_RUN` on ingest (evidence axis only). Historical rows that used an evidence word as `status` keep a mapped `evidence_label` and a separate operational state.

---

## 5. Invariants

1. **Single writer.** Only YUH 2 (or a service that YUH 2 operates) appends records. Other agents submit requests. Nobody but the writer edits `ledger.csv` or the successor store. "One writer" means one active appender at a time. Appends are conditional on the expected `seq` / `prev_hash`; a mismatch is retried, never forked. Failover and leader election are out of the documentation MVP and are noted in §14.
2. **One live writer per asset, across all lanes.** Exclusivity is per asset (and per member of an asset set), not per lane-and-asset pair. Two lanes may not hold live claims on the same asset. A live claim is an unexpired record in `CLAIMED`, `RENEWED`, `IN_PROGRESS`, or `AWAITING_APPROVAL` (see 4.5). The first valid claim wins. Never overwrite a live claim. Conflicts go to YUH 2 to arbitrate.
3. **Append-only.** Corrections are new rows that supersede, they do not rewrite history. Backfills are marked operationally `RETROACTIVE-UNVERIFIED`, with evidence label `UNKNOWN`, until independently checked.
4. **Verbatim approvals.** Only Stephen's own words count as a yes. The `verbatim` field is a quotation, not a paraphrase, except where §4.3 requires redaction. A claim never replaces a named yes for the reserved class: push, merge, deploy, publish, signing, deletion, spend, training, DNS, visibility, and secrets / credential custody. That list is the only reserved class; §2 uses the same list.
5. **Never fabricate.** Do not invent receipts, run ids, costs, statuses, or approvals. Do not mint a "green" evidence label. UNSIGNED receipts stay unsigned-honest.
6. **UNKNOWN by default.** Unevidenced facts are `UNKNOWN`. Checks not executed are `NOT_RUN`. Failures are `FAILED`. Missing dependency or permission is `BLOCKED`. `VERIFIED` requires a cited, independently verified receipt.
7. **No secrets in rows.** See §9.
8. **Reads are open to authenticated fleet requestors** except off-limits paths (draft rule, §10). A read of an ordinary asset needs no claim. This is not a public internet feed; publishing a redacted feed needs a separate named yes (§14). If a path may match the off-limits list, or the list file is missing, the read fails closed.
9. **A lapsed claim authorises nothing.**
10. **Claim before write, on governed assets.** No agent starts a write, deploy, process start, or other state change on a governed asset without a *writable* live claim that names that asset and that rail. An unclaimed governed asset is not implicit permission. The ledger itself does not physically stop an unmediated executor; see §8 for the trust boundary.

---

## 6. APIs (proposed)

**UNKNOWN:** no HTTP or RPC API in front of `ledger.csv` was found in the repositories searched for this draft. **VERIFIED:** the current interface is the CSV file plus messages to YUH 2.

The MVP API is a small, authenticated surface. The writer process is the only component with write credentials to the store. Agents get a request token that can read (except off-limits) and can *submit* the mutations their role allows, which the writer validates and appends.

Role matrix (the writer still performs every append):

| Actor | May submit |
|---|---|
| Any authenticated fleet requestor | Read claims, approvals, receipts, and the event feed (minus off-limits and secret material). Request a new claim for themselves. |
| Claim holder (named `owner` / `rail`) | Renew or release their live claim; attach a per-rail receipt to it. |
| Ledger writer (YUH 2 or its service) | All of the above, plus capture approvals, mark `independently_verified` when the verifier identity is present, close stale claims, and perform transfers. |
| Stephen | The only source of named yeses. Approvals are recorded by the writer from a verifiable source pointer, not by a general request token. |

Suggested resources (shape, not a frozen path prefix):

| Method | Resource | Purpose |
|---|---|---|
| `GET` | `/v1/claims?asset=&lane=&status=` | List / filter. Default page is recent live claims. |
| `GET` | `/v1/claims/{claim_id}` | Read one claim, its lease, cited approvals and receipts. |
| `POST` | `/v1/claims` | Request a claim. Fails if a live claim already covers the asset (overlap or containment of asset sets included). |
| `POST` | `/v1/claims/{claim_id}/renew` | Extend the lease (holder only, before expiry). |
| `POST` | `/v1/claims/{claim_id}/release` | Holder or writer closes a live claim. |
| `POST` | `/v1/claims/{claim_id}/transfer` | Atomic transfer: append the release and the successor claim in one writer transaction. The old claim stays live until both events are committed. A non-atomic "release then new claim" is not a transfer. |
| `POST` | `/v1/approvals` | Writer-only capture of a verbatim named yes, with source pointer. |
| `GET` | `/v1/approvals/{approval_id}` | Read one approval (redacted form if `verbatim_redacted`). |
| `POST` | `/v1/receipts` | Attach a receipt to a claim; may close, progress, or, while live, extend the lease (see 4.2). |
| `GET` | `/v1/receipts/{receipt_id}` | Read one receipt. |
| `GET` | `/v1/ledger/events?after_seq=` | Paginated append-only event feed, for auditors and offline chain checks. |
| `GET` | `/v1/ledger/head` | Current tip `row_id` + content hash, for agents to poll. |

Write requests are idempotent on a client-supplied `request_id`. The key is (`principal`, `operation`, `request_id`) and is stored durably with the original response. A retry with the same key and the same payload returns the original result; a retry with the same key and a different payload fails with `idempotency_conflict`. Failed validation returns a structured error (`conflict_live_claim`, `lease_lapsed`, `approval_required`, `secret_detected`, `unknown_asset`, `idempotency_conflict`), never a silent success.

Until the API exists, the equivalent protocol is: message YUH 2 with the same fields, and cite the row it writes.

---

## 7. Integrity

### 7.1 Hash-chained rows

**VERIFIED:** today's CSV has no hash column and is not a receipt chain.  
**VERIFIED:** `szl-evidence-core.UnifiedReceiptChain` is a SHA3-256 chain with a 64-zero genesis, and can emit an envelope that declares algorithm, canon, and trust tier (README, `src/szl_evidence_core/chain.py`).

Proposal: each appended record is a chain event (claim, lease change, approval, receipt, transfer, release, or import snapshot). Fields on every event:

- `schema_version`
- `row_id` / `seq` — `seq` is a monotonic integer assigned by the writer; `row_id` is the stable identifier. Both are included in the hash input.
- `prev_hash` — digest of the previous record (genesis for the first productised row)
- `row_hash` — digest of the hash input
- `alg` — `sha3-256` (declared, not implied)

Hash input is RFC 8785 JCS (the repo also ships `CANON_JCS`) of every field except `row_hash` and any detached signature envelope. The input **includes** `prev_hash`, `seq`, `row_id`, `alg`, and `schema_version`. "Minus the hash fields" means minus `row_hash` (and signatures), not minus `prev_hash`. Genesis `prev_hash` is 64 zero hex characters, matching `UnifiedReceiptChain`.

Readers reject a tip whose chain does not recompute. A broken chain is `FAILED` integrity, not a usable head. `/v1/ledger/head` returns the current tip. Full chain verification is done incrementally: the writer (and any auditor) keeps a verified prefix and extends it; a poll of `/head` must not require an O(n) walk of the whole log on every read. Auditors reconstruct the log from `GET /v1/ledger/events` plus the tip hash.

Threat model: a content chain detects accidental or partial mutation *given a previously witnessed tip*. It does not stop a compromised writer-plus-store from replacing the entire chain with a different, internally consistent history. Signed or externally witnessed checkpoints, and the trust keys for an import snapshot, are out of this documentation MVP and are listed in §14. UNSIGNED-honest envelopes stay honest; they do not authenticate the writer.

Historical CSV rows from before the product cutover may be imported as a snapshot (one envelope over the file digest) rather than silently rewritten into a fake per-row history. How far to backfill, and who signs that snapshot, are open questions.

### 7.2 Signed receipts

Receipts cited by the ledger should be verifiable offline:

- Prefer a `szl-receipt` DSSE envelope when a signing key is available.
- If no key is present, an UNSIGNED-honest envelope is allowed and must verify as unsigned, never as a pass. **VERIFIED** this is `szl-receipt`'s documented doctrine.
- The ledger row stores the envelope locator and digest, not a copied secret key.

`szl-evidence-core` itself does not sign (**VERIFIED** README: "No network, no signing"). Signing stays in `szl-receipt`.

---

## 8. Multi-agent concurrency

- Many readers, one writer.
- Claim/renew/release/transfer are serialised by the writer. "First valid claim wins" is evaluated at append time, not at request-send time.
- Agents may retry safely with `request_id` under the idempotency rule in §6.
- If two rails need the same asset, the second waits or asks YUH 2 to split or transfer the claim. Transfer is the atomic `POST .../transfer` in §6: both the release and the successor claim are appended in one transaction, and the old claim stays live until that transaction commits. A two-step release followed by a new claim can lose the asset to a third party and is not a transfer.
- Laptop rails (DC IN and any other Desktop Commander rail) follow the same exclusivity rule. Adoption of the tighter laptop rule in §10 is Stephen's.
- No agent starts a write, deploy, process start, or other state change on a *governed* asset without a *writable* live claim naming that asset and that rail. Unclaimed is not permission.

Trust boundary: this product is a coordination and evidence record. The writer serialises the log; it does not, by itself, mediate every executor. Exclusivity and "control before action" hold only if each governed rail checks a signed (or writer-served) writable live claim, and any required approval, immediately before acting, and re-checks if the lease may have lapsed (TOCTOU). Until that check exists on a rail, the rule is advisory for that rail. State that limit plainly; do not claim code enforcement the ledger does not have.

---

## 9. Privacy

- Rows contain no secrets, tokens, passwords, API keys, private keys, session cookies, or `.env` values.
- Evidence cites public locators, commit SHAs, and *patterns* of paths, never file contents from credential stores.
- Approval capture follows §4.3: redact credentials with explicit markers and set `verbatim_redacted`, or, if the yes was itself a pasted secret, record only that a credential was accepted out of band. Never claim a redacted string is a byte-for-byte verbatim quote.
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

Policy from Stephen, 2026-12-03, 3:06 PM America/New_York. These are presented as Stephen's own words, relayed by YUH 2. Per §4.3 a relay is allowed only when the original words are quoted and a source id is cited. The quotation below is the original wording as YUH 2 relayed it. The source id (chat turn or card id) was **UNKNOWN** at the time of this spec; until that pointer is attached, treat the capture as a relayed quotation of Stephen's words, not as a fully source-cited approval record.

> tell all the agents we dont use massed we just use salad for now

Effective immediately for *new* work described by this ledger:

- No new Massed Compute launches, plans, or runs in examples, `next_action`, or API samples.
- Route GPU training and serving to SaladCloud (alloyscape).
- Do not stop or terminate existing Massed instances from this spec or from A19. Existing Massed rows may remain as historical receipts.
- Saywa remains the single training launcher. Spend caps are unchanged and still need Stephen's yes where they already did.

---

## 12. MVP scope

This PR is documentation only. A later implementation MVP, itself needing Stephen's yes before it replaces the CSV, should include:

1. Frozen record schemas for claim, lease, approval, receipt, and the two status axes, with a schema version field, including `rail`, `evidence_label`, and structured approval scope.
2. An append-only store that can ingest the current CSV without rewriting history, with compare-and-append on `seq` / `prev_hash`.
3. First-class `claim_id`, `lease_expiry`, `prev_hash` / `row_hash`.
4. The APIs in §6 (including transfer, receipt GET, and the event feed), with YUH 2 (or its writer service) as the only appender, and the role matrix above.
5. Secret scanning on append (reject rows that look like tokens or keys). Redaction of approvals follows §4.3 and is not a byte-for-byte claim when markers are inserted.
6. Incremental chain verification so `/v1/ledger/head` never returns an unverified tip; full O(n) recomputation is for checkpoints and audits, not every poll.
7. Import of existing rows with evidence label `UNKNOWN` (and operational state `RETROACTIVE-UNVERIFIED` where they are backfills) unless an independently verified receipt already justifies `VERIFIED`.
8. Docs and a compatibility note for agents that still cite line numbers.

Out of this MVP: a full A11oy UI, Hatun MCP integration, automated enforcement of the un-adopted laptop rule, backfill of a synthetic per-row chain for the entire historical CSV, signed/witnessed checkpoints and snapshot key management, a formal asset registry, and any production cutover.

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
4. Historical integrity: one snapshot digest over today's file, or an attempt to synthesise per-row hashes for 2k+ existing lines? Who signs that snapshot, and with what key-management regime?
5. API authentication: org OIDC, per-bot tokens, or only mesh-internal? **UNKNOWN** what Hatun MCP can already assert about caller identity.
6. When should a reserved action without a cited `approval_id` be rejected automatically, versus recorded as `AWAITING_APPROVAL`?
7. How should retro rows from A11 (`RETROACTIVE-UNVERIFIED`) be independently verified, and by whom?
8. Row-number citations ("row 2006") versus stable `claim_id` — transition period and aliasing?
9. Is there a formal asset registry, or are well-formed identifiers enough for MVP?
10. Should later versions add signed or externally witnessed head checkpoints, to resist a compromised writer-plus-store rewriting a consistent chain?
11. What is the source id (chat turn or card) for the 2026-12-03 3:06 PM America/New_York SaladCloud-only policy quoted in §11?

---

## 15. Document control

- Author: Chakana (SZL architect), 2026-12-03, America/New_York.
- Trigger: YUH 2 A19, ledger row 2006, reversible / propose-only.
- Inputs: live `ledger.csv` header and rows; `LANE_CLAIM_RULE_v2.md`; GitHub reads of `szl-evidence-core`, `szl-receipt`, and sibling evidence/receipt repos.
- This file adds no code paths and does not change the live ledger.
- 2026-12-03 later the same day, America/New_York: clarifications after a Kimi K3.1 Pro review, triaged by Chakana. The review text was cut off at the token cap and was treated as untrusted advice; only findings verified against this document were applied. No merge, and no implementation, in this change.
