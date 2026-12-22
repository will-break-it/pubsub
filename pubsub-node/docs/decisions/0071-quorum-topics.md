# ADR 0071: Quorum topics: k separate SLH-DSA members instead of threshold signatures

**Status**: Proposed
**Date**: 2026-12-16
**Feature**: 019-post-quantum-authority
**Source**: `specs/019-post-quantum-authority/design/DESIGN.md` ("Quorum topics"); `research.md` R6; review finding H-4

## Context

Committees that today sign with a classical threshold key (for example FROST
Ed25519, 12 of 16) need a post-quantum way to publish announcements such as
key retirements. Threshold SLH-DSA cannot be made cheap; threshold ML-DSA is
unstandardised 2026 research; aggregation does not pay at k = 12; and twelve
SLH-DSA signatures (94 kB) exceed the 65,536-byte payload limit.

## Decision

1. A restricted topic's policy carries `quorum` k (1 by default). For k above
   1 the list holds SLH-DSA members only, ascending by key bytes.
2. Members publish on their own streams; the wire format does not change.
3. Counts are per policy version; a policy change discards partial counts.
4. Quorum payloads carry a committee sequence number and the hash of the
   previous payload; a member that signs two payloads at one committee
   sequence counts for neither.
5. Every verified message is still delivered on arrival. When k members have
   published byte-identical payloads, the node emits `QuorumReached` with the
   payload hash, policy version, signer keys and the k message identifiers.
6. The quorum certificate is that list of identifiers; nodes serve messages by
   identifier so third parties can verify.
7. Committees whose announcements protect funds publish a quorum heartbeat each
   epoch; a missing heartbeat is reported.

## Consequences

- For 12 of 16, safety holds against up to 7 compromised members and liveness
  survives up to 4 absent ones.
- An announcement costs about 126 kB across 16 messages before payload.
- Rotating more than n − k members needs two steps (add, wait one epoch,
  remove).

## Alternatives rejected

- **Threshold SLH-DSA or ML-DSA**: impractical or unstandardised.
- **One message with k signatures**: does not fit the payload limit.
- **STARK aggregation**: larger than twelve raw signatures.
