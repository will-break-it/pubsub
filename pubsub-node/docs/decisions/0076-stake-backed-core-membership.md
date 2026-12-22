# ADR 0076: Stake-backed core members, capped per operator, with an open edge

**Status**: Proposed
**Date**: 2026-12-22
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0046; proposes to withdraw ADR 0047
**Source**: readiness review of 2026-12-22; [CIP-0151](https://cips.cardano.org/cip/CIP-0151) (Active); `docs/identity-cost-sizing.md`; related: `docs/extensions/relay-tier-extension-proposal.md`

## Context

Delivery holds while hostile, offline and idle nodes together stay under
about a third. What stands behind that today is a deposit. It is the same
for an attacker as for an honest operator, it is returned, and it may be
staked meanwhile (the addendum to ADR 0046 on PR 6). On a topic of 2,877
nodes, a third costs about 144,000 ada, locked and not spent.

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
   `Pool { pool_id, calidus_key, signature }`. The signature is by the
   pool's Calidus key (CIP-0151) over
   `LP("pubsub/pool-link/v1") ‖ LP(deployment) ‖ LP(pool_id) ‖ LP(node_id)`.
   Nodes check it against the pool's Calidus registration with the highest
   nonce at the cutoff. That registration is signed by the pool's cold key,
   whose hash is the pool id, so an indexer can hide one but not forge one.
   The contracts check the shape only.
3. **One core place for a pool.** If several entries name one pool, the
   link written last counts and the others are edge nodes. An operator can
   so move a pool to another node without waiting for a withdrawal.
4. **Which stake.** The active stake the ledger uses for leader election in
   the ledger epoch of the cutoff. It was fixed before the epoch began, so
   all nodes read the same number and buying stake late changes nothing.
5. **A cap for each operator.** An operator group has at most 1% of the
   core, and never less than two places, by highest stake first. The count
   is taken before the cap is applied. Pools are one group if their
   registrations share an owner key or a reward account, or if a published
   list says so. The list can only join groups: at worst it brings an
   operator down to the cap, and it cannot shut one out.
6. **Links.** A core node picks 12 core nodes; the filter and the table of
   ADR 0075 count core members only. An edge node picks 12 core nodes under
   a filter of its own domain. A core node serves edge nodes from a separate
   budget, `edge_admissions` (64 by default). Edge nodes do not link with
   each other and forward nothing. Nothing an edge node does can use up a
   place meant for the core.
7. **Where the policy lives.** `stake_floor`, the cap and the group list are
   in a *membership policy output* with its own token, under the parameter
   authority (ADR 0078). A change is announced at least one ledger epoch
   ahead.
8. **The fee of ADR 0047 is not built.** It charges honest operators and
   does not change the attacker's ratio.

**This rests on an assumption nobody has checked: that many stake pools
will run a pubsub node.** Pool operators and pubsub operators need not be
the same people. The costs below hold only if all 952 pools take part. The
attacker's cost follows the pools that do: with 50 of them, 20% of the core
costs 13 more pools, about 13 million ada, and an operator without a pool is
an edge node however well the node is run. Whether to build this record is
open until it is known who will run nodes; the floor is a question after
that one.

If it is built, `stake_floor` is proposed at **1 million ada**. A lower floor lets in more small pools
and makes a share of the core cheaper:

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

## Consequences

- Pools under the floor still receive everything but carry no weight. That
  is a visible policy choice and should be discussed with operators first.
- A topic needs core members. One with none does not run, and the node says
  so. Application topics therefore need pools that agree to carry them.
- The node reads two more things from the chain: stake by pool and Calidus
  registrations (ADR 0077). The snapshot digest covers both.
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
  security.
