# Research: post-quantum authority

**Feature**: 019-post-quantum-authority · **Date**: 2026-12-16

Each entry states a decision, why it was taken, and what was rejected. The
full records are kept verbatim under [`research/`](research/):

- [`research/pq-gaps-research-2026-12-15.md`](research/pq-gaps-research-2026-12-15.md)
  — options for the three gaps appendix F left open (on-chain authority, node
  handshakes, committee signatures), with sources.
- [`research/design-v1.md`](research/design-v1.md) — the first design, superseded.
- [`research/design-v1-review.md`](research/design-v1-review.md) — the
  adversarial review of v1 that led to v2 (24 findings, alternatives table,
  keep/change/replace per element).

The external evidence is IOG's
[cardano-pq-explorations](https://github.com/input-output-hk/cardano-pq-explorations)
(reports D1.1 and D3.1, experiments; commit 87cfed6, 11 December 2026).

The requirements of committee publishers that these decisions serve are
traced in [`spec.md`](spec.md), "Motivating use case" (CR1 to CR9).

## R1. Hash-only for authority

**Decision**: SLH-DSA-SHA2-128s (FIPS 205) is the only scheme that decides
authority: authority, recovery and node root keys, and quorum members.

**Rationale**: it rests on hash functions alone, which pubsub and Cardano
already rely on; it is the conservative choice IOG's D1.1 report makes for
long-lived keys (pool cold keys, credentials); and it is the only standard
scheme Plutus V3 verifies today without new builtins (IOG `hash-sigs-plutus`:
47% of 17.5M memory and 36% of CPU on the test vector, about 50% of mainnet's
16.5M). Bitcoin's post-quantum work (BIP-360, Kudinov and Nick, SHRINCS) takes
the same hash-only line.

**Alternatives rejected**: ML-DSA alone (lattice assumption; about 2.5 times
over Plutus limits without a builtin; builtins planned March 2028 to January
2029); Falcon (FIPS 206 not final, signing side-channel risk, Plutus fit only
with a non-standard hash); one-time WOTS+ or LM-OTS (cheaper on chain, but a
second signature under one key risks forgery, and ceremonies sometimes sign
twice); stateful XMSS or LMS (state on the chain cannot see unlanded
signatures; IOG advises against them for general use).

## R2. Nodes verify; the chain is the bulletin board

**Decision**: every node verifies every authority event and keeps high-water
marks. The validator is a first guard.

**Rationale**: nodes read the registry through an indexer (ADR 0063) and never
see a validator run. A compromised indexer, a forged history from broken
classical pool keys, or a forged Leios certificate would otherwise install an
attacker's publisher list, which v1 did not prevent (review C-1).

**Alternatives rejected**: validator-only enforcement (v1); reader-only
enforcement with no validator (anyone could spend entries, and on-chain readers
of the registry could not rely on it).

## R3. Sign protocol events, not ledger bytes

**Decision**: the event covers `deployment ‖ topic_id ‖ seq ‖ kind ‖ not_after
‖ prev ‖ next`, with only datums hashed under `serialiseData`.

**Rationale**: v1 signed the serialised continuing output bound to one UTxO.
That needs a port of the ledger's output translation in every node, cannot be
used in a message or a file while frozen, has no expiry and no order (review
C-2).

## R4. Registry validators without cryptography

**Decision**: a separate verifier script per scheme, named in the entry and run
by withdraw-zero, checks signatures on chain.

**Rationale**: under the CIP a validator change is a new deployment with new
`topic_id`s. Embedding an unaudited verifier in the registry would force a
migration on the first verifier fix or the first new scheme (review C-3).

## R5. Recovery and hybrid co-signing

**Decision**: an optional cold recovery key that alone may replace the
authority; two-step hand-over; an optional classical co-signer.

**Rationale**: v1 had no way back from a leaked or mistyped key (review H-6).
A Shamir-rebuilt single key exposes the seed to whoever combines it, a step
down from a FROST committee (H-5); keeping the committee's classical threshold
key as co-signer keeps that property until Ed25519 falls.

## R6. Quorum by k separate signatures

**Decision**: k distinct SLH-DSA members publish on their own streams; nodes
report a quorum with a certificate by reference.

**Rationale**: threshold SLH-DSA cannot be made cheap (ePrint 2026/2194);
threshold ML-DSA is 2026 research, honest-majority schemes do not fit 12 of 16,
and none is standardised (NIST IR 8214C). Aggregation does not pay at k = 12.
Twelve 7,856-byte signatures exceed the 65,536-byte payload limit, so the
certificate cites message identifiers (review H-4).

## R7. Node entries guarded from the first deployment

**Decision**: an optional post-quantum root key with proof of possession,
required for every change to the entry when present.

**Rationale**: a write-once commitment (v1's `pq_id`) could be replaced by
retire, claim and re-register with a broken operator key, and was never
proven (review H-3). Suppression of announcements through captured nodes is
the attack on alert topics (H-2).

## R8. Algorithm ids are pubsub's own

**Decision**: pubsub keeps its own id registry with a mapping to CIP-0206.

**Rationale**: CIP-0206 is Proposed, reserves 0 (which pubsub uses for
Ed25519), and has no ids for the smaller SP 800-230 sets (review M-6).

## R9. Budget: one signature per transaction

**Decision**: no design step needs two authority signatures in one
transaction.

**Rationale**: one SLH-DSA-SHA2-128s verification is about 50% of mainnet's
16.5M memory units, and its redeemer is 8,104 of 16,384 bytes (review H-7). The
memory increase to 17.5M expired unenacted on 1 September 2026.

## Alignment with IOG's roadmap (D3.1)

| Roadmap item | Date | Effect here |
| --- | --- | --- |
| Primitive assessments | April to November 2027 | No final Cardano scheme yet; pubsub stays agile through verifier scripts |
| Early script releases after review | From January 2027 | Reuse IOG's reviewed verifier when it exists (work package 9) |
| Emergency plan and decision procedure | March to May 2027 | Revisit the emergency committee then |
| Minimum post-quantum mode | Q4 2027 | Target for session version 2 |
| New post-quantum Plutus builtins | March 2028 to January 2029 | Builtin-backed verifier; ML-DSA beside a hash-based key |
| Classical authorisation retired | December 2029 | Classical co-signers dropped before then |
