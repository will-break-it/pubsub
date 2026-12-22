# ADR 0072: SLH-DSA signing mode for authority keys, and pubsub's own algorithm ids

**Status**: Proposed
**Date**: 2026-12-16
**Feature**: 019-post-quantum-authority
**Source**: `specs/019-post-quantum-authority/design/DESIGN.md` ("Signature scheme and algorithm ids"); `research.md` R1, R8; review findings M-5, M-6; extends ADR 0065

## Context

ADR 0065 signs publisher messages with deterministic SLH-DSA behind a
non-default cargo feature, and takes algorithm id 4 from CIP-0206 while using 0
for Ed25519. CIP-0206 is Proposed, reserves 0, accepts only pure mode with an
empty context, and has no ids for the smaller NIST SP 800-230 sets.

## Decision

1. Authority, recovery and node root keys use SLH-DSA-SHA2-128s in pure mode
   with an empty context string, signed with the hedged variant. Domain
   separation stays in each preimage's `LP(tag)` prefix.
2. Every authority signature is verified with a second implementation before
   it is submitted, and its on-chain cost is evaluated; a signature above the
   cost target is replaced by a fresh hedged one.
3. SLH-DSA verification moves into the default build: every node verifies.
4. Algorithm ids are pubsub's own registry (0 Ed25519, 4 SLH-DSA-SHA2-128s,
   1 to 3 reserved for ML-DSA) with a published mapping to CIP-0206.
5. Datums hold raw key bytes; the CIP-0206 object form is built only where a
   builtin is called.

## Consequences

- A later CIP-0206 builtin can check the same signed bytes.
- Builds without SLH-DSA are no longer possible; ADR 0065's `SchemeNotBuilt`
  path is retired for this feature's checks.

## Alternatives rejected

- **Deterministic signing for authority keys**: weaker against side channels
  and cannot re-sign for cost.
- **Adopting CIP-0206's numbering as normative**: it may still change and lacks
  the sets pubsub may need.
