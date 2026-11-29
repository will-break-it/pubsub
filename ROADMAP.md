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
- On-chain semantics are pinned in ADRs 0045–0048. The Aiken scaffold exists but
  is not yet compile-verified (toolchain).

## Priority 1 — finish the on-chain side (unblocks "economically viable testnet")

1. **Fix the Aiken toolchain and compile the scaffold.** `contracts/` has
   `types.ak`, `authorisation.ak`, and three validators; aiken v1.1.21 crashes
   silently in the current environment, including on a pristine scaffold.
   Outcome: `plutus.json` builds. See `contracts/README.md`.
2. **Implement the deferred validator rules** (currently `False` = reject):
   - `node_registry.claim_allowed` — withdrawal delay + per-epoch fee accounting
     (ADRs 0047/0048).
   - `parameter` pending-change state machine — announce / cancel / promote
     against the slot schedule (ADR 0048).
   - `authorisation.signed_by` for script credentials.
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