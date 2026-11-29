# Leader-Study Round-3 Absorb: receipts-for-AI space (2026-11-29)

Lap: ouroboros round-3 leader study (Vibe web seat + device Kimi advisory lane).
Scope gate: public-surface study only. Every item carries a source and an
applicability test. Unverifiable claims are marked unverified and NOT adopted.

This lap executes the outstanding c2t4 unknown-field-injection vector (see the
implementation annotation appended to `docs/leaders-study-c2t4-absorb.md`):
`verify_air_receipt` now enforces a claim allowlist (`ALLOWED_CLAIMS`) and
fails closed with `HOLD_UNKNOWN_CLAIM` on any claim the builder never emits,
even when the attacker correctly recomputes `evidence_sha256`. The Kimi
work-as-one advisory session reviewed the design (advisory-only, never gates;
one valid core adopted: the builder-to-verifier round-trip regression test).

## Leaders studied (fresh since the 2026-11-20 round-2 pack)

1. RFC 9942, COSE Receipts (Standards Track, published June 2026).
   - Source: https://datatracker.ietf.org/doc/html/rfc9942
   - Absorb action: cite as the published anchor for Verifiable Data
     Structure receipt semantics (inclusion, consistency, disclosure and
     non-inclusion proofs). The estate's `merkle` module already ships
     RFC 9162 inclusion/consistency proofs; RFC 9942 citation belongs in
     FRONTIER docs, not new code.
   - Applicability test: `python -m szl_evidence_core selftest` continues to
     pass with the citation added; no proof code changes required.

2. SCITT Profile for AI-Agent Action Receipts
   (draft-noa-scitt-ai-agent-receipt-01, Aug 2026).
   - Source: https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/
   - Absorb action: convergent with the estate's lane-receipt honesty
     doctrine: narrow checkable claims plus explicit non-claims. The claim
     allowlist executed in this lap is that same doctrine for AIR receipts:
     what the builder never claims, the verifier never accepts.
   - Applicability test: injected unknown claims (verdict, trust, go,
     policy_identity, approver, authorization) all HOLD with a correctly
     recomputed digest; builder output still round-trips to
     ACCEPT_DETAILS_ONLY.

3. Enforcement Attestation Receipts for AI Inference Decisions
   (advanced -02 to -05 since the c2t4 study).
   - Source: https://datatracker.ietf.org/doc/draft-chueayen-attestation-receipts/
   - Absorb action: watch-only for this repo (capability-ledger alignment
     evidence, as recorded in c2t4); the kill-switch-as-signed-entry design
     and the never-GO gate are unchanged.
   - Applicability test: no code path in szl-evidence-core reads this draft;
     citation update only.

4. x402 Foundation, operationally launched under the Linux Foundation.
   - Source: https://www.x402.org/ ; https://x402.org/foundation
   - Absorb action: watch-only. The estate's #3945 x402 gate stays
     owner-gated; nothing here adopts or cites x402 machinery in code.
   - Applicability test: none required (no adoption).

5. IETF RATS Attested Inference Receipt (AIR), still draft -02 (July 2026).
   - Source: https://datatracker.ietf.org/doc/draft-tsyrulnikov-rats-attested-inference-receipt/02/
   - Status: unchanged since the c2t4 study; the estate JSON profile of the
     AIR claim set remains aligned. The unknown-claim allowlist executed in
     this lap keeps the profile honest while AIR evolves: a future draft
     claim is adopted by extending `ALLOWED_CLAIMS` and the round-trip test
     together, never by silent acceptance.

## Follow-ups flagged

- Landed in the follow-up PR: `verify_air_receipt` now accepts
  `strict_envelope` (default `False`). When set, any envelope key outside the
  `ENVELOPE_KEYS` allowlist (exactly the keys `build_air_receipt` emits) is
  held with `HOLD_UNKNOWN_ENVELOPE_KEY` before digest checks. The default
  stays permissive and disclosed: chain.py and downstream consumers decorate
  envelopes, so consumers opt in where decoration is not expected.
