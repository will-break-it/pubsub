# Roadmap — next steps

This is the working roadmap for the fork `will-break-it/pubsub`. It is a
delegation document: each item is scoped narrowly enough to hand to one person
or one work session, and it records where the item's decisions already live.
**Nothing here targets the upstream `input-output-hk/pubsub`; all work is
fork-only.**

## Where we are

- CIP-0201 / CPS-0038 are submitted and in review (CIP PRs #1271 / #1270);
  merging as *Proposed* is the year-end target.
- M4 (symmetric links + verifiable gate) is the selected design; the reference
  configuration is k = 10, B = 500(→512), C = 23(→24).
- On-chain semantics are pinned in ADRs 0045–0048 and in
  `pubsub-node/docs/contract-requirements.md`. The three validators in
  `contracts/` compile (Aiken v1.1.24, stdlib v4.0.0) and pass their tests;
  none is deployed.

## Priority 1 — finish the on-chain side (unblocks "economically viable testnet")

1. ~~**Fix the Aiken toolchain and compile the scaffold.**~~ Done
   2026-12-15: the pin was v1.1.21 against a stdlib that needs v1.1.24.
2. ~~**Implement the deferred validator rules.**~~ Done 2026-12-15 against
   `pubsub-node/docs/contract-requirements.md` (C1, C2, P1 to P5, N1 to N6,
   T1 to T4, T7), with 111 tests. The participation fee of ADR 0047 is not
   implemented (deposit only, as the reference node assumes). Still to do:
   deploy to a public testnet and run a node against it, which needs a
   machine that reaches the testnet and an indexer. See `contracts/README.md`.
3. **Replace mock crypto with real Ed25519** in `pubsub-node` (`crypto/mock.rs`
   → RFC 8032), and wire the registries to the on-chain counterparts.

## Priority 2 — deployment profile (identity cost, subroutine to priority 1)

4. **Publish a candidate (deposit, `f`, epoch-length) triple.** The identity
   cost is now a flow: deposit (stock) + per-epoch/per-topic fee `f` (flow).
   See `docs/identity-cost-sizing.md`; size it against a stated attacker capital
   budget (ADR 0047, `docs/testnet-viability-gaps.md`).

## Priority 3 — validate the configuration (AP5 remainder)

5. Run the outstanding "What remains to be measured" cells, in CIP order:
   - corrected row floors B = 256 @ 5,667 and B = 512 @ 11,881 *with* the
     candidate admission budget and churn (configs exist under
     `pubsub-node/configs/experiments/corrected-floors/`);
   - the last row at 20,000 with B = 512 / C = 24 and a flooder;
   - the delivery-critical row (B = 128 @ 3,000);
   - the M4 bucket-count ladder at k = 10.
   Note: large-population sweeps are multi-hour; run them as background jobs.

## Priority 4 — protocol completion (spec-level, no code yet)

6. **Degraded mode + beacon.** `docs/beacon-and-degraded-mode.md` proposes
   ledger-nonce for the testnet; decide and record it in the deployment output.
7. **Handshake recipient + deployment binding, replay, epoch handover** —
   the open interoperability items in CIP "Path to Active".

## Definitions of done

- A priority is done when its deliverable is on `main` of this fork, behind a
  PR, with the ADR/note it references updated to *Accepted* or *superseded*.
- No item targets upstream. CI for this fork is intentionally disabled
  (see repo settings); results are validated locally.

## Open questions to route next

- Testnet subsidy: who offsets operator fees and the deposit's time-value?
  (`docs/testnet-viability-gaps.md` §4.)
- Script-credential authorisation design for `signed_by`.