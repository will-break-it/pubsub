# Tasks: post-quantum authority

**Feature**: 019-post-quantum-authority · **Plan**: [`plan.md`](plan.md)

Phase 0 gates everything after it. Phase 0 passed on the emulator
([`analysis.md`](analysis.md)); the public testnet run is open.

## Phase 0

- [x] PQ01.1 Port IOG's SLH-DSA verifier into `contracts/` as a verifier script parameterised by the registry hash
- [x] PQ01.2 Write a minimal topic registry validator with the FR-005 rules and the withdraw-zero hook
- [x] PQ01.3 Measure a set-policy transaction on an emulator at protocol version 11 with a 95th-percentile signature, lists of 16, 32 and 64
- [ ] PQ01.4 Repeat on a public testnet; record results and the go or fallback decision in `analysis.md`

## Phase 1

- [ ] PQ02.1 Specify the authority type, events and identifiers in `docs/contract-requirements.md`
- [ ] PQ02.2 Record the CIP changes this needs in `docs/cip-feedback.md`
- [ ] PQ02.3 Publish the algorithm id table and its CIP-0206 mapping
- [x] PQ03.1 Topic registry validator (all kinds, two-step hand-over, recovery)
- [x] PQ03.2 Node registry validator with the root-key hook
- [x] PQ03.3 Emulator suite: hostile wrapper, second registry output, expired event, wrong key, missing co-signer

## Phase 2

- [ ] PQ04.1 Move SLH-DSA into the default build
- [x] PQ04.2 `serialiseData`-compatible Plutus Data encoder with cross-checks against Plutus
- [ ] PQ04.3 Decode the new datum fields; parse redeemers and metadata from transactions (datum fields done; redeemers and metadata open)
- [ ] PQ04.4 Verify inception, topic and node events; refuse unsigned transitions
- [ ] PQ04.5 Persist high-water marks; refuse rollbacks; raise alarms
- [ ] PQ04.6 New snapshot digest version covering authority and `seq`
- [ ] PQ05.1 Quorum count per policy version with equivocation rule
- [ ] PQ05.2 `QuorumReached` event and certificate by reference
- [ ] PQ05.3 Message retrieval by identifier
- [ ] PQ05.4 Heartbeat tracking and missing-heartbeat notice

## Phase 3

- [ ] PQ06.1 Event builder and hedged signer; second-implementation check; cost check
- [ ] PQ06.2 Two-step hand-over and recovery commands
- [ ] PQ07.1 Node tests: lying indexer, rollback, rotation during a count, frozen-mode event from a file
- [ ] PQ08.1 Operating guide

## Phase 4

- [ ] PQ09.1 Verifier review (IOG's reviewed release or external)
- [ ] PQ09.2 ACVP differential tests for the on-chain and off-chain verifiers
