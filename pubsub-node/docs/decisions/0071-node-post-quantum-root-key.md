# ADR 0071: Node entries guarded by a post-quantum root key

**Status**: Proposed
**Date**: 2026-12-16
**Feature**: 019-post-quantum-authority
**Source**: `specs/019-post-quantum-authority/design/DESIGN.md` ("Node entries"); `research.md` R7; review findings H-2, H-3

## Context

Node entries are controlled by the operator's Cardano key, which must sign at
registration and is therefore public from the start. Whoever recovers it can
re-point endpoints, change topics, retire the entry, claim the deposit and
re-register. For announcement topics, capturing nodes to suppress messages is
the attack.

## Decision

1. A node registration may carry `pq_root` (an SLH-DSA key and a verifier
   hash) and a sequence number.
2. Registration uses preimage version 2:
   `LP("pubsub/register/v2") ‖ LP(deployment) ‖ LP(node_id) ‖ LP(operator) ‖
   LP(pq_root key)`, signed by the node key as today and by the root key as
   proof of possession (in metadata, checked by nodes).
3. With a root present, update, retirement and claim need a
   `pubsub/node-event/v1` event signed by the root, checked by the verifier
   script and by every node, in addition to the operator's signature.
4. Nodes remember `node_id → pq_root` across lineages and refuse a known node
   id under a different root.
5. The root stays offline; session version 2 will have it certify a hot session
   key once per epoch.
6. A deployment profile may require a root for every node.

## Consequences

- A broken operator key alone can change nothing about a rooted node.
- Handshakes stay classical until session version 2; quorum heartbeats make
  suppression visible meanwhile.

## Alternatives rejected

- **A write-once hash commitment** (design v1): replaceable through retire,
  claim and re-register, and never proven.
