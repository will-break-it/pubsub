# ADR 0075: Sizing profile 2: a yearly failure target, 12 picks and a wider link filter

**Status**: Proposed
**Date**: 2026-12-22; rules 2, 3, 5 and 6 changed or added the same day, after a review
**Feature**: hardening ([plan](../hardening-plan.md)); replaces the CIP's Table 2 as `src/cip/table2.rs` builds it; amends ADR 0049
**Source**: readiness review of 2026-12-22; CIP, "The coverage law", "Including admission refusals", "Admission parameter bands"; `docs/experiments/check_sizing_profile_2.py`; `docs/experiments/m4_synthesis_predictions.py`

## Context

The CIP sizes a topic so that at most 1 epoch in 10,000 leaves some honest
node cut off, with 20% of the nodes hostile and none offline. Two things
are hidden in that.

- **Epochs add up.** At four epochs a day, 1 in 10,000 is about 14% a year.
- **Silent nodes use the same margin.** A node that is offline, or takes
  part and forwards nothing, counts as a hostile one. 20% hostile and
  12.5% of the rest offline is 30%.

The CIP's table moves from 64 to 128 buckets at 2,704 nodes. Cardano has
about 2,877 pools with stake, just past the step. The coverage law gives,
for 2,877 nodes at four epochs a day:

| Picks *k*, buckets *B* | 20% silent | 25% | 30% | 33% |
| --- | ---: | ---: | ---: | ---: |
| 10, 128 (CIP) | 5.4% a year | 20% | 61% | 90% |
| 10, 64 | 0.07% | 0.95% | 7.8% | 22% |
| 12, 128 | 4.8% | 14% | 37% | 61% |
| **12, 64 (proposed)** | **under 0.01%** | **0.03%** | **0.38%** | **1.5%** |

A failure here means that in at least one epoch of the year at least one
honest node was cut off. It is not a blackout.

More picks alone do not help at 128 buckets: too often a node has no honest
peer it may link with, and no pick count repairs that.

## Decision

1. **The target is yearly**: at most a 1% chance a year that any honest
   node on a topic is cut off for an epoch, with 30% of its nodes hostile,
   offline or idle together. At 6-hour epochs that is 6.9 × 10⁻⁶ an epoch.
2. **12 picks**, and an admission budget that grows with the topic. With 32
   for every size, full nodes refuse so many honest requests that, by the
   CIP's estimate, topics of about 4,000 to 5,199 members miss the target,
   and all above about 7,200.
3. **A new table** of buckets and budgets, with round row floors above the
   exact ones:

   | Active members | Buckets *B* | Admission budget |
   | ---: | ---: | ---: |
   | up to 49 | 1 (filter off) | every member |
   | 50 – 99 | 2 | 32 |
   | 100 – 199 | 4 | 32 |
   | 200 – 399 | 8 | 32 |
   | 400 – 899 | 16 | 32 |
   | 900 – 1,999 | 32 | 32 |
   | 2,000 – 5,199 | 64 | 48 |
   | 5,200 – 20,000 | 128 | 80 |

   Above 20,000 the table has not been checked and a deployment needs a new
   row. The node warns when a topic passes that size.
4. **Small topics are complete graphs up to 13 members**, the count at
   which 12 picks reach everyone.
5. **The profile has a number, and the number stands for all of it**: picks,
   buckets and budgets. Nodes with different tables refuse each other's
   links without saying why, and with 10 picks instead of 12 on this table a
   topic of 2,877 nodes fails 20 times as often. The CIP's profile is number
   1, this one 2. The parameter output states the number when it is created
   and it never changes. A node that does not know it refuses the deployment
   (exit code 2, like the rules of ADR 0063), and so does a node whose file
   asks for other picks or another budget.
6. **Epochs of six hours or longer.** The rows use up nearly all of the
   target at four epochs a day. With 2,000 members, three-hour epochs give
   1.9% a year and one-hour epochs 5.7%. A deployment with profile 2 states
   six hours as its shortest epoch (ADR 0078, rule 6). Shorter ones need
   another table and another number.

## What the numbers rest on

`check_sizing_profile_2.py` evaluates 774 populations up to 20,000: the 452
within 60 of a row's floor, and 322 spread over the rows up to their tops.
It includes the CIP's correction for refused admissions, with every silent
node asking all it may. All meet the target. Some of them:

| Members | *B* | Budget | A year | Mean links |
| ---: | ---: | ---: | ---: | ---: |
| 400 | 16 | 32 | 0.93% | 20 |
| 900 | 32 | 32 | 0.76% | 22 |
| 1,999 | 32 | 32 | 0.49% | 34 |
| 2,000 | 64 | 48 | 0.97% | 23 |
| 2,877 | 64 | 48 | 0.39% | 28 |
| 5,199 | 64 | 48 | 0.23% | 40 |
| 5,200 | 128 | 80 | 0.97% | 27 |
| 20,000 | 128 | 80 | 0.47% | 63 |

These are model estimates. The review also simulated 20,000 members with a
program of its own. With a budget of 32 some honest node was cut off in 282
of 6,000 epochs; with 80 in none of 6,000. That shows the budget to be the
cause, but 6,000 epochs are too few to show that the target is met.

The row floors sit close to the target, and the law leaves out groups of two
or more nodes cut off together. The profile stays Proposed until the
experiments driver has measured the floor and the top of each row and the
2,877 point.

## Consequences

- At 2,877 nodes a node holds about 28 links where the CIP's profile gives
  about 18, and at most 60 where it was 34. Traffic grows with it.
- Halving *B* lets each hostile identity reach twice as many targets, and
  from 11,881 members, where the CIP has 512 buckets, four times as many. An
  attack on one chosen node gets cheaper by about that factor. Stake-backed
  membership (ADR 0076) is what would pay for this. If it is not built, the
  profile still meets its target, and a chosen node is that much cheaper to
  surround.
- A testnet of up to 40 nodes works much the same under both tables: the
  filter is off. The number should still be in the parameter output from the
  first deployment, since adding a field later means deploying again. That
  deployment states 1, because no node knows profile 2 yet, and keeps it.
- The number is a change to the contracts' datum layout.

## Alternatives rejected

- **13 or 14 picks with the CIP's rows**: 14 picks at 128 buckets still
  give 34% a year at 30% silent.
- **No filter**: the best coverage, but any identity may then approach any
  node, and one chosen node becomes the cheap target.
- **256 buckets for the largest topics**: misses the target up to nearly
  18,000 members, whatever the budget.
- **The table as configuration**: one operator's change would split it from
  the network.
