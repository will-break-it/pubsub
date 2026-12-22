# ADR 0046: Deposit semantics — reclaimable registration deposit, no decay, no slashing in v1

**Status**: Proposed
**Date**: 2026-11-25
**Feature**: the node registry deposit, CIP-0201 "Remaining design choices —
Deposit decay".

> **Proposed amendment (2026-12-22).** ADR 0076 (Proposed) would keep the deposit as the price of an edge node and tie core membership to stake.

## Context

The deposit is the protocol's Sybil resistance: one identity costs locked ada
for as long as its registration stands. CIP-0201 lists "deposit decay" as a
remaining design choice. The reader-review session (logbook 2026-09-01) walked
through decaying deposits, continuous stake redistribution and
threshold-signature participation proofs and parked all three as beyond the
proposal.

## Decision

**v1 deposit is a registration deposit: reclaimable, with no decay and no
slashing.**

- A node's entry locks `deposit` coin while the entry stands. It is returned
  once the claim rule is satisfied — after the withdrawal delay and the last
  required participation epoch — through the entry's `claim` redeemer.
- Decay (value bleeding over time), slashing (loss for provable misbehaviour)
  and participation proofs are named post-v1 mechanisms, not v1 obligations.

## Consequences

- The cost of an identity is the time-value of the locked deposit plus the cost
  of running the identities — exactly what the resource model prices.
- Rational silence and the free-riding equilibrium fold into the adversarial
  fraction μ rather than pretending to be detectable; the CIP states this
  plainly as an assumption, not a mechanism.

## Addendum (2026-12-20): the deposit may be staked

The CIP says the deposit "is neither pledge nor stake: it is not delegated,
earns nothing, and confers no weight in the protocol beyond the right to
hold one identity" ("The node registry"). The first design of the contracts
read "not delegated, earns nothing" as a rule for the deposit's address and
proposed requirement C-N8: an entry's output carries no staking credential,
so the locked ada cannot be delegated.

That reading is dropped. The deposit may sit at an enterprise address (the
registry's payment credential alone) or at a base address with any staking
credential the operator chooses, and an update may move it from one to the
other. Neither the validators nor the reader look at the staking part.

- **What the CIP's sentence means here.** The deposit earns nothing *from
  pubsub* and gives no weight *in pubsub*: no protocol reward, no
  selection weight, no vote. What the ada does on Cardano is outside the
  protocol.
- **Staking supports the chain pubsub runs on.** Forbidding delegation
  would take every registered deposit out of Cardano's stake, which weakens
  the security the protocol relies on and gains it nothing.
- **The cost of an identity is the capital locked.** The resource model
  prices an identity by the deposit it locks for as long as the entry
  stands. Staking rewards lower the opportunity cost by a few percent a
  year; a deployment that wants a given cost sets `deposit` with that in
  mind. It is the same for every operator, so it gives no one an edge.
- **No edge cases from address forms.** Accepting both forms means an
  operator's wallet, which may produce either, never makes an entry
  unreadable or stuck. The contract tests register, update, retire, claim
  and reclaim from both, and move a deposit between them.

`docs/cip-feedback.md` carries the point for the CIP's authors: the
sentence would read better as "earns nothing from the protocol".
