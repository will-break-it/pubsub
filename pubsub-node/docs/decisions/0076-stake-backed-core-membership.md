# ADR 0076: Stake-backed core members, capped per operator, with an open edge

**Status**: Proposed
**Date**: 2026-12-22; rules 2 to 7 changed the same day, after a review
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0046; proposes to withdraw ADR 0047
**Source**: readiness review of 2026-12-22; [CIP-0151](https://cips.cardano.org/cip/CIP-0151) (Active); the [ledger specification](https://intersectmbo.github.io/formal-ledger-specifications/site/Ledger.Conway.Specification.Utxow.html) (who signs a pool registration); `docs/identity-cost-sizing.md`; related: `docs/extensions/relay-tier-extension-proposal.md`

## Context

Delivery holds while hostile, offline and idle nodes together stay under
about a third. What stands behind that today is a deposit. It is the same
for an attacker as for an honest operator, it is returned, and it may be
staked meanwhile (addendum to [ADR 0046](0046-deposit-semantics.md)). Beside
2,877 honest nodes an attacker needs 1,439 of their own for a third, which
costs about 144,000 ada, locked and not spent.

No size of deposit repairs this. Holding 20% of the network costs an
attacker a quarter of what all honest operators lock together, whatever the
amount. ADR 0047's fee has the same ratio, and honest operators would pay
most of it.

Stake is different: honest pools already have it. About 952 pools hold at
least 1 million ada ([census](https://input-output-hk.github.io/spo-incentives/census.html)).
If only those counted, 20% would take another 238 such pools and 238
million ada. Stake has its own weakness: twelve operators run 222 of the
733 productive pools, 30% of them.

A Plutus script cannot read a pool's stake. Nodes can, from the ledger.

## Decision

1. **Two classes of member**, computed by every node from the snapshot.
   - **Core**: nodes linked to a stake pool with at least `stake_floor`
     active stake. The core carries the topic.
   - **Edge**: every other registered node: wallets, applications, agents,
     small pools. The deposit stays their price.
2. **The pool link.** A node entry may name a pool: `NoPool` or
   `Pool { pool_id, calidus_key, counter, signature }`. The signature is by
   the pool's Calidus key (CIP-0151) over
   `LP("pubsub/pool-link/v1") ‖ LP(deployment) ‖ LP(pool_id) ‖ LP(node_id) ‖ be64(counter)`.
   Nodes check it against the pool's Calidus registration with the highest
   nonce at the cutoff. That registration is signed by the pool's cold key,
   whose hash is the pool id, so an indexer can hide one but not forge one.
   The contracts check the shape only.
3. **One core place for a pool.** If several entries name one pool, the
   valid link with the highest counter counts, and the others are edge
   nodes. An operator can so move a pool to another node without waiting
   for a withdrawal. The counter is signed, so whoever holds the old node
   cannot take the place back by writing the old link again. The current
   slot is a good counter. Of two equal ones the lower node id counts.
4. **What is read, and as of when.** Stake and the owners of each pool come
   from the snapshot the ledger uses for leader election in the ledger epoch
   of the cutoff. It was fixed before that epoch began, so all nodes read
   the same and buying stake late changes nothing. Pool links, Calidus
   registrations and the membership policy are read at the cutoff, like the
   registries. The snapshot digest covers all of them, so nodes that would
   compute different cores show different digests.
5. **A cap for each operator.** An operator has at most 1% of the core, and
   never less than two places, by highest stake first. The count is taken
   before the cap is applied.
   - Pools belong to one operator if they share an owner key, directly or
     through other pools. The ledger wants a signature from every owner of a
     pool, so nobody can draw a stranger's pool into a group. A shared
     reward account does not count: its holder is not asked to sign.
   - A published list may join operators that are known to belong together
     under one cap. Each of them keeps the place of its largest pool, and
     the rest goes by stake. At worst the list brings an operator down to
     one place. It cannot shut one out.
6. **Links.** A core node picks 12 core nodes; the filter and the table of
   ADR 0075 count core members only. An edge node picks 12 core nodes under
   a filter of its own domain. A core node serves edge nodes from a separate
   budget, `edge_admissions` (64 a topic by default), and their sessions
   take at most half of its inbound places, 192 of 384. So a core member
   finds room however many edge nodes ask. Edge nodes do not link with each
   other and forward nothing.
7. **Where the policy lives.** `stake_floor`, the cap and the group list are
   in a *membership policy output* with its own token, under the parameter
   authority (ADR 0078). A change is announced `min_notice` ahead, as one of
   the epoch length is. On mainnet that is at least 7.6 days, since the
   members of an epoch are fixed up to that long before it starts. The
   output also states a least and a greatest floor when it is created, and
   no change can leave them.
8. **The fee of ADR 0047 is not built.** It charges honest operators and
   does not change the attacker's ratio.

**This rests on an assumption nobody has checked: that many stake pools
will run a pubsub node.** Pool operators and pubsub operators need not be
the same people. The costs below hold only if all 952 pools take part. The
attacker's cost follows the pools that do: with 50 of them, 20% of the core
costs 13 more pools, about 13 million ada, and an operator without a pool is
an edge node however well the node is run. Whether to build this record is
open until it is known who will run nodes; the floor is a question after
that one. ADR 0078, rule 4, says how a mainnet is run without it.

If it is built, `stake_floor` is proposed at **1 million ada**. A lower floor
lets in more small pools and makes a share of the core cheaper:

| Floor | Effect |
| --- | --- |
| 1 million ada | about 952 pools qualify; if all take part, 20% costs about 238 million ada of stake, 30% about 408 million |
| lower | more pools in the core, but the price of a place falls with the floor |

## What this does not solve

- Stake may be delegated to an attacker's pool; it need not be bought.
- An operator who hides that several pools are theirs escapes the cap. The
  cap works against known operators, whose outages are correlated, and not
  against a disguised attacker, who still needs the stake.
- An edge node hears nothing in an epoch in which all 12 of its picks are
  silent, about 1 in 2 million at 30%, or refuse it for lack of room. Many
  edge identities can fill the edge places. Edge service is best effort; a
  backend that must not miss an alert runs a core node or reads from
  several.
- The parameter authority can push pools out of the core by raising the
  floor, after its notice and up to the greatest floor.

## Consequences

- Pools under the floor still receive everything but carry no weight. That
  is a visible policy choice and should be discussed with operators first.
- A topic needs core members. One with none does not run, and the node says
  so. Application topics therefore need pools that agree to carry them.
- The edge is small. An edge node takes 12 places and a core node has 64 on
  a topic, so there is room for about five edge nodes for each core node:
  about 5,080 on a topic that all 952 pools carry, and 266 with 50. Wallets
  are therefore served by backends, a few nodes for each application, and
  do not each run a node.
- The node reads more from the chain: stake and owners by pool, Calidus
  registrations and the membership policy (ADR 0077).
- The node entry's layout changes, which means a new deployment.
- The CIP has one kind of member. This changes it (feedback item 48).

## Before testnet

Not needed. With free test ada neither deposits nor stake deter anyone, and
the signed admission the contracts already have (`Admitters`) is the guard.
The signers apply the operator cap by hand. On preview the class can be
computed and logged without being used.

## Alternatives rejected

- **A larger deposit**: for a 20% share to cost 1 million dollars, every
  honest operator would lock about 11,000 ada.
- **Links weighted by stake**: large pools become the network, and the
  coverage law no longer applies.
- **Only stake pools**: shuts out the wallets and applications most topics
  are for.
- **A signature by the pool's cold key**: needs the offline key each time a
  node key changes; CIP-0151 exists to avoid that.
- **Permanent admission by signers**: the signers become the network's
  security. It is what remains if this record is not built (ADR 0078, rule
  4).
