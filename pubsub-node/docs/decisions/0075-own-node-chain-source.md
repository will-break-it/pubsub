# ADR 0075: Chain data from the operator's own Cardano node, indexers as backup

**Status**: Proposed
**Date**: 2026-12-22
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0054 and ADR 0063
**Source**: readiness review of 2026-12-22; `src/chain/source.rs`; [Koios tiers](https://koios.rest/pricing/Pricing.html); [pallas mini-protocols](https://docs.rs/crate/pallas-network/0.36.0/source/src/miniprotocols/README.md)

## Context

Membership, publisher rights and randomness come from the chain, and a node
reads the chain from Koios. ADR 0063 names the real answer, a node that
checks the chain itself, and leaves it out of version 1. Two problems do not
wait for it equally long.

- **One target for all.** With one public indexer as the default, whoever
  takes it down stops the network: a node that cannot prepare its next
  epoch holds for one epoch, about six hours, and then stops. An indexer
  that lies can forge a snapshot.
- **The request count.** At the default 5-second poll
  a node makes at least 34,500 requests a day, by the review's count. Koios
  allows 5,000 a day without registration and 50,000 with a free account.
  A node without an account is cut off within hours, and an account serves
  one node only.

A stake pool operator already runs a Cardano node. ADR 0074 adds stake and
Calidus registrations to what has to be read.

## Decision

1. **Now: poll once a minute on Cardano networks.** `poll_interval_ms`
   becomes 60,000 in the example configuration: about 2,900 requests a day
   by the same count. A cutoff is final minutes after it passes and epochs
   are hours long, so nothing depends on polling faster, except that a
   revoked publisher is refused up to a minute later. The node counts its
   requests and reports them in its status.
2. **Now: two indexers from different operators** in the testnet
   configuration, through the cross-check of ADR 0063.
3. **Then: a `ChainSource` over the operator's own node**, through its
   local socket.
   - **Blocks** by the node's chain-sync protocol, from a point the
     deployment's configuration names, so history before it is not read. The
     source keeps a small index on disk of the transactions that touch the
     watched scripts, and of Calidus metadata.
   - **Nonce and stake** by local state query.
   - The own node has validated the blocks, so it is trusted as the operator
     trusts it for block production.
4. **Order of trust.** The own node decides. Indexers are compared with it,
   and a difference is an alarm in the status, not a halt.
5. **When the own node is away**, the node goes on with the indexers only if
   two are configured and agree. With one it holds, as today.
6. **Core members (ADR 0074) are expected to use their own node.** Nobody
   can check this from outside, so it is a rule of the operator guide.

## To settle before building

- Whether the Rust library `pallas` answers the queries for the epoch nonce
  and for stake by pool. Its documentation lists chain-sync and local state
  query as done on the client side; these two queries were not confirmed. If
  they are missing, the choice is to add them there or to read them through
  a bridge such as Ogmios.
- How stable the nonce query is across node versions.

A two-day spike against a preview node answers both.

## Consequences

- Taking down Koios no longer stops operators that run a node.
- A dependency is added, behind a feature like `indexer`.
- An edge node without a Cardano node keeps depending on indexers.
- The check against live Koios (T133a) is still needed before any testnet.

## Alternatives rejected

- **A paid indexer account**: solves the count and leaves the single target.
- **A lighter chain node inside the pubsub node**: validating the chain is a
  project of its own.
- **Mithril certificates**: they prove past state, but not at the pace of a
  cutoff every six hours. Worth another look for bootstrapping.
