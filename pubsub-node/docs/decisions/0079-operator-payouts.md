# ADR 0079: Paying operators by stake and observed service

**Status**: Proposed (rules 1 to 5 and 7); Experimental (rule 6)
**Date**: 2026-12-22; rules 1, 2, 4, 6 and 7 changed or added the same day, after a review
**Feature**: hardening ([plan](../hardening-plan.md)); needs ADR 0076; keeps ADR 0046's "no slashing"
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

1. **Pools are paid, not nodes.** Only core members (ADR 0076) are paid, one
   share for a pool, in proportion to active stake. An operator, as ADR 0076
   groups pools, gets at most 5% of a topic's payout, however many pools
   that is. What the cap cuts off stays in the fund. Without ADR 0076 there
   is no core to pay, and payment stays an agreement with known operators.
2. **Each topic has a fund.** Publishers, the topic's owner or a grant pay
   into a script for the topic. The fund states what it pays for a ledger
   epoch, and pays no more than that whatever a list says. An empty fund
   stops payment and never stops delivery.
3. **Paid by the ledger epoch, from public inputs.** Anyone can recompute
   the list of payouts from the snapshots, the stake and, later, the service
   reports. The list is published in full.
4. **Root, challenge, claim.**
   - The list's Merkle root is posted to the fund with a bond of a tenth of
     the payout. For three days anyone may contest it by posting another
     root with the same bond, and more than one may.
   - A root that nobody contests pays after the three days. A contested one
     waits for the fund's *judges*, since the script cannot recompute stake.
     They have seven days to confirm one of the roots or reject them all.
     If they say nothing, nobody is paid for this ledger epoch and the bonds
     are returned.
   - Whoever posted a wrong root loses the bond to whoever posted the right
     one, or to the fund if all are rejected. Holding up a payout so costs a
     tenth of it, each time.
   - The judges are three of five keys that serve neither as parameter keys
     nor for admission (ADR 0078). A fund names them when it is set up; the
     deployment proposes a set.
   - Each entry of the list names the address it is paid to, that of the
     operator key in the node's entry. Anyone may hand in the proof, and the
     script pays to that address only.
   - A share not claimed after ten ledger epochs returns to the fund. The
     time a contest takes does not count.
5. **No penalty.** Missing service means missing pay. Nothing is taken from
   a deposit.
6. **Observed service, in shadow first.** For each epoch a core node reports
   which of its linked core peers delivered. A pool counts as serving when
   more than half of the reports on it say so. Reports are published and
   compared, and **do not affect pay** until this rule has held up in an
   open attempt to cheat it.
7. **No contract pays for stake alone.** Rules 1 to 5 pay a core node that
   forwards nothing as well as one that works, and idle nodes use up the
   margin of ADR 0075: with 30% of them the core is at its limit before
   anyone attacks. So the contract pays only once a check of service counts,
   by rule 6 or by a simpler one that has held up in the same test. Until
   then known operators are paid by agreement.

## Known weaknesses of rule 6

- **Chosen witnesses.** Picks are private, and a node may refuse a peer for
  lack of room. So it can link with accomplices only. A pool that forwards
  nothing and has six accomplices among the peers the filter allows it gets
  six good reports. This has to be solved before reports affect pay.
- **Empty praise.** Reporting that everyone delivered costs nothing. A
  report should therefore carry a digest of what each peer sent, which
  others can compare. Whether that suffices is not known.
- **Spite and collusion.** Even among witnesses drawn at random, with under
  a third of them hostile, a majority of about 20 is usually honest, but not
  always. A single epoch should not decide a payment.
- **It says nothing of speed**, and it is untested: we know of no network
  that runs it. [Nym](https://nym.com/docs/operators/tokenomics/mixnet-rewards)
  pays on measured performance, from its own monitoring service.

## In what order

1. **Testnet**: known operators are paid a fixed amount by agreement,
   outside the protocol. This is safe because each is known by name.
2. **Beside it**: rules 1 to 6 are computed off chain with worthless test
   ada, published every epoch, with a reward for whoever cheats them.
3. **Mainnet**: rules 1 to 5 with a contract, once ADR 0076 is live, a check
   of service counts (rule 7), the contract is audited and at least one
   payer has committed. Until then by agreement, as on the testnet.

## Consequences

- With fewer than 20 operators on a topic the cap always cuts something off,
  so a small topic pays out less than its fund states.
- An operator who hides that several pools are theirs is paid for each of
  them (ADR 0076 has the same limit).
- The judges decide a contested list. Since anyone can recompute it, a wrong
  decision is visible, but not prevented. Stolen judges' keys cost each fund
  that names them at most one ledger epoch's payout at a time, and the false
  list is public for three days before.
- No payer is confirmed. The review puts 20 dollars a month for 367
  operators at about 88,000 dollars a year.

## Alternatives rejected

- **An equal share for each node**: pays for fake nodes.
- **The parameter authority as the judge**, as first written: on mainnet it
  acts only after a public vote, which takes weeks while a new list is due
  every five days, and whoever stole its keys could direct the funds.
- **Proof of relay as in HOPR**: works on a path from sender to receiver,
  not on a broadcast.
- **Slashing for missed delivery**: needs a proof of not delivering, which
  does not exist.
