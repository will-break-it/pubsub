# ADR 0077: Paying operators by stake and observed service

**Status**: Proposed (rules 1 to 5); Experimental (rule 6)
**Date**: 2026-12-22
**Feature**: hardening ([plan](../hardening-plan.md)); needs ADR 0074; keeps ADR 0046's "no slashing"
**Source**: readiness review of 2026-12-22, "Paying operators"; the testnet proposal of 2026-12-14; `docs/incentive-model.md`

## Context

Nothing in the node or the contracts pays anyone. `docs/incentive-model.md`
leaves forwarding unpaid and pays for storage only.

The obvious scheme is unsafe. Forwarding leaves no proof, so a silent node
looks like an honest one. At 20 dollars a month for each node, a 100 ada
deposit would earn about 1,900 ada a year at the review's price. People
would register silent nodes, and silent nodes use up the margin that
delivery depends on. A payout for each node pays for the attack.

## Decision

1. **Pools are paid, not nodes.** Only core members (ADR 0074) are paid, one
   share for a pool, in proportion to active stake up to a cap of 5% of a
   topic's payout. Splitting a pool earns nothing more. What the cap cuts
   off stays in the fund.
2. **Each topic has a fund.** Publishers, the topic's owner or a grant pay
   into a script for the topic. An empty fund stops payment and never stops
   delivery.
3. **Paid by the ledger epoch, from public inputs.** Anyone can recompute
   the list of payouts from the snapshots, the stake and, later, the service
   reports. The list is published in full.
4. **Root, challenge, claim.** The list's Merkle root is posted to the
   fund. For three days anyone may contest it by posting another root with a
   bond. A contested root pays nobody until the parameter authority confirms
   one of the two; the script cannot recompute stake. Then each pool claims
   its share with a proof. A share not claimed after ten ledger epochs
   returns to the fund.
5. **No penalty.** Missing service means missing pay. Nothing is taken from
   a deposit.
6. **Observed service, in shadow first.** For each epoch a core node reports
   which of its linked core peers delivered. The filter and private picks
   decide who those peers are, so a node does not choose its witnesses. A
   pool counts as serving when more than half of the reports on it say so.
   Reports are published and compared, and **do not affect pay** until
   rule 6 has held up in an open attempt to cheat it.

## Known weaknesses of rule 6

- **Empty praise.** Reporting that everyone delivered costs nothing. A
  report should therefore carry a digest of what each peer sent, which
  others can compare. Whether that suffices is not known.
- **Spite and collusion.** With under a third hostile, a majority of about
  20 random witnesses is usually honest, but not always. A single epoch
  should not decide a payment.
- **It says nothing of speed**, and it is untested: we know of no network
  that runs it. [Nym](https://nym.com/docs/operators/tokenomics/mixnet-rewards)
  pays on measured performance, from its own monitoring service.

## In what order

1. **Testnet**: known operators are paid a fixed amount by agreement,
   outside the protocol. This is safe because each is known by name.
2. **Beside it**: rules 1 to 6 are computed off chain with worthless test
   ada, published every epoch, with a reward for whoever cheats them.
3. **Mainnet**: rules 1 to 5 with a contract, once ADR 0074 is live, the
   contract is audited and at least one payer has committed.

## Consequences

- Paying by stake pays for being there and not for work until rule 6 is
  switched on. The cost of that is bounded: a fake node earns nothing.
- Rule 4 leaves the parameter authority as the judge of a contested list.
  Since anyone can recompute it, a wrong decision is visible, but not
  prevented.
- No payer is confirmed. The review puts 20 dollars a month for 367
  operators at about 88,000 dollars a year.

## Alternatives rejected

- **An equal share for each node**: pays for fake nodes.
- **Proof of relay as in HOPR**: works on a path from sender to receiver,
  not on a broadcast.
- **Slashing for missed delivery**: needs a proof of not delivering, which
  does not exist.
