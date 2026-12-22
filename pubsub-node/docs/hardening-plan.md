# Hardening plan: what to decide, build and test, in order

**Status:** Proposed · **Date:** 2026-12-22, corrected the same day after a
review · **Basis:** the readiness review of 2026-12-22 and ADRs 0074 to 0079,
all Proposed.

## The decisions

| ADR | Decision | Needed before a testnet? | Size |
| --- | --- | --- | --- |
| [0074](decisions/0074-per-topic-flood-limits.md) | Limit each topic's traffic, keep a share for each listed publisher, send small alerts first | Before any open topic. A testnet with listed publishers only may start without it | Medium, node only |
| [0075](decisions/0075-sizing-profile-2-yearly-target.md) | Size for under 1% failure a year with 30% silent nodes: 12 picks, wider filter, larger admission budgets for large topics | No: up to 40 nodes the filter is off. The profile number should be in the first deployment's parameters | Small, plus simulations |
| [0076](decisions/0076-stake-backed-core-membership.md) | Stake pools carry the network, capped per operator; everyone else connects at the edge | No. Before mainnet or open admission | Large: node, contracts, CIP |
| [0077](decisions/0077-own-node-chain-source.md) | Read the chain from the operator's own node; until then poll every three minutes, from two indexers of which one may fail | The poll interval, the second indexer and the live Koios check: yes. The own-node reader: no | Small now, large later |
| [0078](decisions/0078-control-keys-and-admission-phase.md) | Separate keys for parameters and admission, outside signers, a fixed end to admission | The key sets: yes, admission signers cannot be changed later. The announced hand-over and the bounds: no | Small, mostly people |
| [0079](decisions/0079-operator-payouts.md) | Pay pools by stake, once a check of service counts; measure it in shadow first | No. Pay known operators by agreement first | Large |

Existing records these change: 0045, 0046, 0047, 0049, 0054, 0056, 0058 and
0063. ADR 0047's participation fee would not be built.

## Order

### Before a testnet

1. One version of the contracts: done, PR 6 is merged into PR 7.
2. The contracts deployed on preview and every action run once.
3. Any datum field wanted from the start: the sizing number (0075). The first
   deployment states 1, the CIP's table, since no node knows profile 2 yet,
   and keeps it; profile 2 comes with the next one. The bounds on the epoch
   length (0078, rule 6) would fit into the same change. The pool link (0076)
   and the announced hand-over (0078) may wait, since a testnet can be
   deployed again.
4. ADR 0077, rules 1 and 2, and the check against live Koios. The two rules
   need a little code: the age below which a session is not closed, and a
   cross-check that goes on when one indexer is silent.
5. ADR 0078, rules 1 to 3: two key sets, with outside admission signers.
6. Listed publishers only, or ADR 0074 built.
7. Post-quantum topics off until nodes check how a topic was created (ADR
   0069, feature 019, work package PQ04).

### While it runs

8. ADR 0074, if not merged yet. It touches the node only, and the attack it
   answers has been reproduced. PR 9 builds it.
9. ADR 0075: the table, and a simulation of each row's floor and top.
10. ADR 0077, the own-node reader, after its spike.
11. ADR 0076 computed and logged, not used. ADR 0079 in shadow.
12. Attack weeks: floods, silent nodes, false payout claims, an indexer
    outage.

### Before mainnet or real money

13. ADR 0076 in force, on a new deployment that includes the pool link, the
    announced hand-over and the bounds. If it is not built, a closed mainnet
    with outside signers (ADR 0078, rule 4).
14. ADR 0079's contract, once a check of service counts and somebody has
    committed to pay. Until then known operators are paid by agreement.
15. An outside audit of the contracts and the node.

## An operating rule that needs no record

A publisher of alerts hands the same signed message to at least five nodes
of different operators. It is signed once, so its sequence number is the
same everywhere. With 30% silent nodes, all five fail about once in 400
times.

`ctl messages` prints the signed message. The publisher sends it to the five
operators over a channel agreed beforehand, and each of them publishes it on
their own node with `ctl publish-signed`. Nobody gets access to another's
control interface: it answers on its own machine only, and whoever can use it
can also sign as that node and stop it. A way in that takes signed messages
and nothing else would make this quicker and is worth building.

## What is put to the owner

1. Who will run pubsub nodes: stake pools, or others too. ADR 0076 is worth
   building only if many pools will. Not needed for a testnet.
2. If it is not built: whether a closed mainnet, with outside signers as its
   security, is acceptable.
3. Dropping the participation fee of ADR 0047.
4. Who the outside signers of ADR 0078 are. A testnet needs two for
   admission.
