# ADR 0073: Sizing profile 2: a yearly failure target, 12 picks and a wider link filter

**Status**: Proposed
**Date**: 2026-12-22
**Feature**: hardening ([plan](../hardening-plan.md)); replaces the CIP's Table 2 as `src/cip/table2.rs` builds it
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
   A deployment with another epoch length restates the second number.
2. **12 picks**, and an admission budget of **32**.
3. **A new bucket table**, with round row floors above the exact ones:

   | Active members | *B* |
   | ---: | ---: |
   | up to 49 | 1 (filter off) |
   | 50 – 99 | 2 |
   | 100 – 199 | 4 |
   | 200 – 399 | 8 |
   | 400 – 899 | 16 |
   | 900 – 1,999 | 32 |
   | 2,000 – 5,199 | 64 |
   | 5,200 – 20,000 | 128 |

   Above 20,000 the table is not validated and a deployment needs a new
   row. The node warns when a topic passes that size.
4. **Small topics are complete graphs up to 13 members**, the count at
   which 12 picks reach everyone.
5. **The table has a number.** Nodes with different tables refuse each
   other's links without saying why. The CIP's table is sizing profile 1,
   this one 2. The parameter output states the number when it is created
   and it never changes; a node that does not know it refuses the
   deployment (exit code 2, like the rules of ADR 0063).

## What the numbers rest on

`check_sizing_profile_2.py` evaluates 774 populations up to 20,000, every
one near a row's floor; all meet the target. With the CIP's correction for
refused admissions, a budget of 32 and every silent node dialling all it
may, the estimates are:

| Members | *B* | A year | Mean links |
| ---: | ---: | ---: | ---: |
| 400 | 16 | 0.93% | 20 |
| 900 | 32 | 0.76% | 22 |
| 2,000 | 64 | 0.97% | 23 |
| 2,877 | 64 | 0.40% | 28 |
| 5,200 | 128 | 0.98% | 27 |

These are model estimates, not simulations. The row floors sit close to the
target, and the law leaves out groups of two or more nodes cut off
together. The profile stays Proposed until the experiments driver has
measured each row's floor and the 2,877 point.

## Consequences

- At 2,877 nodes a node holds about 28 links where the CIP's profile gives
  about 18, and at most 44 where it was 34. Traffic grows with it.
- Halving *B* lets each hostile identity reach twice as many targets. An
  attack on one chosen node gets cheaper by about that factor. Stake-backed
  membership (ADR 0074) is what pays for this; the two belong together.
- A testnet of up to 40 nodes behaves the same under both tables: the
  filter is off. The number should still be in the parameter output from the
  first deployment, since adding a field later means deploying again.
- The number is a change to the contracts' datum layout.

## Alternatives rejected

- **13 or 14 picks with the CIP's rows**: 14 picks at 128 buckets still
  give 34% a year at 30% silent.
- **No filter**: the best coverage, but any identity may then approach any
  node, and one chosen node becomes the cheap target.
- **The table as configuration**: one operator's change would split it from
  the network.
