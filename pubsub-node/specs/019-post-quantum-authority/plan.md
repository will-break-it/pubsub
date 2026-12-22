# Implementation Plan: post-quantum authority

**Feature**: 019-post-quantum-authority · **Date**: 2026-12-16 · **Spec**: [`spec.md`](spec.md)
**Design**: [`design/DESIGN.md`](design/DESIGN.md) · **Decisions**: ADRs 0069 to 0073

## Summary

Make authority over registry entries post-quantum and checked by every node:
signed, sequence-numbered events under SLH-DSA-SHA2-128s; registry validators
without cryptography and a separate verifier script; recovery keys and
optional classical co-signers; node entries guarded by a post-quantum root;
quorum topics with explicit rules. Builds on feature 018 (appendix F, ADRs
0065 and 0066).

## Technical context

- **Node**: Rust, MSRV 1.85; SLH-DSA through `fips205` (today behind the
  `pq-signatures` feature, moving into the default build).
- **Contracts**: Aiken v1.1.21, Plutus V3 (the `contracts/` scaffold, never
  compiled), starting from IOG's `hash-sigs-plutus` SLH-DSA verifier.
- **Chain access**: Koios (ADR 0054, 0063); redeemers and metadata are read from
  the transaction CBOR the reader already fetches.
- **Limits**: 16.5M memory units, 10 billion CPU steps, 16,384-byte transactions;
  65,536-byte message payloads.
- **Testing**: a ledger emulator for validator cases (the devnet has no ledger,
  ADR 0054); node tests for reader rules; `tests/experiments_pin.rs` unchanged
  (ADR 0064).

## Constitution check

- **I–II (pure core, determinism)**: event verification lives in the reader and
  the snapshot fold, not in the event loop's effects; quorum counting is a
  deterministic fold.
- **III (decisions recorded)**: ADRs 0069 to 0073, status Proposed.
- **IV (tests)**: every acceptance scenario in the spec has a test; validator
  cases on the emulator.
- **V (protocol documents read-only)**: nothing under `../docs/` or
  `../formal_spec/` changes. What the CIP would need is recorded as CIP
  feedback.

## Phases and work packages

Phase 0 decides whether the design holds; nothing after it starts before its
result.

| Phase | Package | Content | Exit criterion |
| --- | --- | --- | --- |
| 0 | PQ01 Budget spike | Registry validator and verifier on an emulator at protocol version 11, then a public testnet; 95th-percentile signature; lists of 16, 32, 64; withdraw-zero overhead | SC-001 holds, or the B-10 fallback is chosen and recorded |
| 1 | PQ02 Specification | Authority type, events, version 2 identifier and registration preimage, node rules, quorum rules, id table, non-protections in `docs/contract-requirements.md` and `docs/cip-feedback.md` | Reviewed against the spec's FRs |
| 1 | PQ03 Validators | Topic and node registries without cryptography (FR-005); SLH-DSA verifier script (FR-006); script-hash authorities | Emulator suite green, hostile wrapper refused |
| 2 | PQ04 Node reader | SLH-DSA in the default build; `serialiseData`-compatible encoder; redeemer and metadata parsing; event verification; high-water marks; alarms; snapshot digest version | FR-001 to FR-004, FR-009 to FR-011 tests |
| 2 | PQ05 Quorum | `QuorumReached`, certificate by reference, retrieval by identifier, rules, heartbeats | US3 scenarios |
| 3 | PQ06 Tooling | Event builder and hedged signer, second-implementation check, cost check, two-step hand-over, recovery | Round trip on testnet |
| 3 | PQ07 Tests | Lying indexer, rollback, rotation during a count, frozen-mode event from a file | SC-002 |
| 3 | PQ08 Operating guide | Ceremonies, heartbeats, emergency committee configuration, co-signer retirement date | Reviewed |
| 4 | PQ09 Review | IOG's reviewed verifier release or an external review; ACVP differential tests | No open high findings |

## Out of scope

Session version 2, ML-DSA keys, smaller SLH-DSA sets, on-chain k-of-n
authorities without a co-signer, native post-quantum Cardano credentials: see
DESIGN, "Extensions".
