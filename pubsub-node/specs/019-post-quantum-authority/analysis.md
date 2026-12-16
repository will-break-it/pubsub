# Analysis: post-quantum authority, Phase 0

**Feature**: 019-post-quantum-authority · **Tasks**: PQ01.1 to PQ01.3 · **Date**: 2026-12-16

## Decision

**Go with SLH-DSA-SHA2-128s.** A set-policy transaction with a 16-member
list, a 95th-percentile signature and the withdraw-zero verifier uses 59.8%
of mainnet's memory limit, 43.5% of its CPU limit and 58.0% of its size
limit on the ledger emulator. SC-001 holds on the emulator, with room to
spare at 64 members. The B-10 fallback is not needed.

SC-001 also asks for a public testnet run (PQ01.4). That run is still
open; the emulator applies the same phase 1 and phase 2 ledger rules and
cost model, so a different result there would point at a cost-model
difference, not at the design.

## Method

- **Contracts**: the validators in `contracts/` as built for Phase 1
  (Aiken v1.1.24, stdlib v4.0.0, Plutus V3): the topic registry with every
  rule of the contract requirements and FR-005, and the SLH-DSA verifier as a withdraw-zero script
  parameterised by both registry hashes. The verifier is IOG's
  `hash-sigs-plutus` FIPS 205 implementation (commit 87cfed6), unchanged.
- **Ledger**: Scalus 1.4.1 emulator, protocol major version 11, phase 1
  and phase 2 validation, with execution limits set to mainnet's: 16.5M
  memory units and 10B CPU steps per transaction, 16,384 bytes.
- **Transaction**: one topic registry input and its continuation, the
  parameter and both scripts as reference inputs, one zero withdrawal
  carrying the 7,856-byte signature, one fee input.
- **Signature cost**: verification cost depends on how many hash-chain
  steps the signature's WOTS+ and FORS values need. A Monte Carlo over
  random messages gave mean 1,870, median 1,875, 95th percentile 2,010,
  99th 2,055, maximum seen 2,220 steps (theoretical maximum 3,675). The
  suite re-signs each event with fresh randomness until the signature's
  step count falls in the target band, so the measured signature is a
  real 95th-percentile one.

## Results

Mainnet limits: 16,500,000 memory, 10,000,000,000 steps, 16,384 bytes.

| Publishers | Signature | Registry memory | Verifier memory | Total memory | Memory | CPU | Size |
|---|---|---|---|---|---|---|---|
| 16 | p50 (1,875 steps) | 961,218 | 8,655,324 | 9,616,542 | 58.3% | 42.2% | 9,499 B (58.0%) |
| 16 | p95 (2,010 steps) | 961,218 | 8,910,865 | 9,872,083 | 59.8% | 43.5% | 9,499 B (58.0%) |
| 32 | p95 (2,010 steps) | 1,514,834 | 9,020,673 | 10,535,507 | 63.9% | 47.0% | 10,123 B (61.8%) |
| 64 | p95 (2,010 steps) | 2,622,066 | 9,293,517 | 11,915,583 | 72.2% | 54.0% | 11,375 B (69.4%) |

The suite takes a signature whose chain steps fall in the 95th-percentile
band (2,010 to 2,030), so the step counts differ slightly between rows.

The verifier's cost grows by about 2,069 memory units and 1.01M CPU steps
per hash-chain step. A signature at the theoretical maximum of 3,675 steps
would add about 3.4M memory, bringing the 64-member case to about 15.3M
(93%), still under the limit. Such a signature is far outside anything the
Monte Carlo produced; the hedged signer (PQ06.1) can also re-sign to avoid
the tail.

The registry's own share grows with the publisher list (it decodes and
checks both datums, the list ascending): about 34,500 memory units per
member. Most of it is decoding the two datums; reading only the fields a
change touches from the raw data would cut it further.

## Correctness cases on the emulator

The same suite (PQ03.3) shows that the validators accept and refuse what
they should. Accepted: the one-shot deployment, topic creation with a
version 1 and a version 2 identifier, set policy for a 3-of-4 SLH-DSA
quorum, set policy with an Ed25519 co-signer, a classical topic, a node
registration admitted by 2 of 3 admitters, and a classical topic handed
over to a post-quantum authority (proposed by its key, accepted with the
new signing key's event). Refused, each by a script
failure:

- set policy without the verifier in the transaction;
- set policy signed by another key;
- a tampered signature;
- an expired event (validity range ending after `not_after`);
- a hostile wrapper: a valid signature over one continuation, with the
  transaction writing another datum;
- a second registry output;
- a quorum topic with an Ed25519 member;
- set policy without the co-signer;
- a post-quantum topic created with a version 1 identifier;
- an unsorted publisher list;
- a node registration with 1 of 2 required admitters;
- a hand-over accepted with a signature by another key.

The unit tests (`aiken check`) add that a hand-over or a recovery to an
authority with a co-signer needs that co-signer's signature, and that an
output paid to a registry without its guard token can only be taken back
by the owner its datum names.

The raw record is [`research/pq01-emulator-results.json`](research/pq01-emulator-results.json). Reproduce with `cd contracts && aiken build && cd emulator && npm ci && node suite.mjs`.

## What is not covered

- PQ01.4, the public testnet run.
- The node does not yet verify events (PQ04.4); it decodes the new fields
  and counts only entries that hold the creation guard token.
- The verifier has had no independent review (PQ09.1) and no ACVP
  differential test in this repository (PQ09.2).
