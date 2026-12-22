# ADR 0077: Chain data from the operator's own Cardano node, indexers as backup

**Status**: Proposed
**Date**: 2026-12-22; rules 1, 2, 3, 5 and 7 changed or added the same day, after a review
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0054 and ADR 0063
**Source**: readiness review of 2026-12-22; `src/chain/source.rs`, `src/chain/follower.rs`, `src/chain/cross_check.rs`; [Koios tiers](https://koios.rest/pricing/Pricing.html); [pallas mini-protocols](https://docs.rs/crate/pallas-network/0.36.0/source/src/miniprotocols/README.md)

## Context

Membership, publisher rights and randomness come from the chain, and a node
reads the chain from Koios. ADR 0063 names the real answer, a node that
checks the chain itself, and leaves it out of version 1. Two problems do not
wait for it equally long.

- **One target for all.** With one public indexer as the default, whoever
  takes it down stops the network: a node that cannot prepare its next
  epoch holds for one epoch, about six hours, and then stops. An indexer
  that lies can forge a snapshot.
- **The request count.** A poll that finds a new block makes seven requests,
  and one that finds none makes two. At the default of 5 seconds, with a
  block every 20 seconds, that is about 54,000 a day. Koios allows 5,000 a
  day without registration and 50,000 with a free account. A node without an
  account is cut off within hours, and one with an account before the day
  ends.

A stake pool operator already runs a Cardano node. ADR 0076 adds stake, pool
registrations, Calidus registrations and a membership policy to what has to
be read.

## Decision

1. **Now: poll every three minutes on Cardano networks.** `poll_interval_ms`
   defaults to 180,000 with an indexer. That is about 3,350 requests a day;
   once a minute would be 9,700, over the limit. The node counts its
   requests and reports them in its status. A cutoff is final minutes after
   it passes and epochs are hours long, so three things depend on the
   interval, and each has its answer:
   - A revoked publisher is refused up to three minutes later. That is
     accepted.
   - An epoch that starts when a ledger epoch does has to wait for a poll to
     bring its randomness. A deployment places its epoch starts at least ten
     minutes from there, as feedback item 33 already asks.
   - The runtime takes the poll interval as the age below which it does not
     close a session to make room for another. Three minutes would let far
     fewer hostile nodes fill all inbound places. That age becomes a setting
     of its own and stays at 5 seconds.
2. **Now: two indexers from different operators** in the testnet
   configuration. ADR 0063's cross-check takes an answer only when both give
   it, so either one could stop the network. It changes:
   - Where both answer and differ, the node holds, as today.
   - Where one has not answered for ten minutes, the node goes on with the
     other and raises an alarm in its status.
   - With three configured, two that agree decide.

   With two, whoever wants to forge a snapshot has to control one indexer
   and silence the other. With three, control of two.
3. **Then: a `ChainSource` over the operator's own node**, through its
   local socket.
   - **Blocks** by the node's chain-sync protocol, from a point the
     deployment's configuration names, so history before it is not read. The
     source keeps a small index on disk of the transactions that touch the
     watched scripts, and of Calidus metadata.
   - **Nonce, stake and pool registrations** by local state query.
   - The own node has validated the blocks, so it is trusted as the operator
     trusts it for block production.
4. **Order of trust.** The own node decides. Indexers are compared with it,
   and a difference is an alarm in the status, not a halt.
5. **When the own node is away**, the node goes on with its indexers by
   rule 2 and says so in its status.
6. **Core members (ADR 0076) are expected to use their own node.** Nobody
   can check this from outside, so it is a rule of the operator guide.
7. **Every source sees the same Calidus registrations.** They are metadata,
   made once and valid until replaced, so a pool may have registered long
   before a deployment began. The deployment's configuration names a second,
   earlier point for them, and a registration before it does not count,
   whichever source shows it. A pool with an older one registers again,
   which takes one transaction.

## To settle before building

- Whether the Rust library `pallas` answers the queries for the epoch nonce,
  for stake by pool and for pool registrations. Its documentation lists
  chain-sync and local state query as done on the client side; these queries
  were not confirmed. If they are missing, the choice is to add them there
  or to read them through a bridge such as Ogmios.
- How stable the nonce query is across node versions.

A two-day spike against a preview node answers both.

## Consequences

- Taking down Koios no longer stops operators that run a node, and taking
  down one of two indexers stops nobody.
- A node that has fallen back to one indexer believes that indexer. The
  alarm in its status is the only sign, so operators have to watch it.
- A dependency is added, behind a feature like `indexer`.
- An edge node without a Cardano node keeps depending on indexers.
- The check against live Koios (T133a) is still needed before any testnet.

## Alternatives rejected

- **A paid indexer account**: solves the count and leaves the single target.
- **Fewer requests in a poll**: a poll asks for the tip and two of the blocks
  twice, to notice a rollback while it reads. Leaving that out would bring
  back a fault that has been fixed.
- **A lighter chain node inside the pubsub node**: validating the chain is a
  project of its own.
- **Mithril certificates**: they prove past state, but not at the pace of a
  cutoff every six hours. Worth another look for bootstrapping.
