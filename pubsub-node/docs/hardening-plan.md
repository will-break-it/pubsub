# Hardening plan: what to decide, build and test, in order

**Status:** Proposed · **Date:** 2026-12-22 · **Basis:** the readiness
review of 2026-12-22 and ADRs 0072 to 0077, all Proposed.

## The decisions

| ADR | Decision | Needed before a testnet? | Size |
| --- | --- | --- | --- |
| [0072](decisions/0072-per-topic-flood-limits.md) | Limit each topic's traffic, keep a share for each listed publisher, send small alerts first | Before any open topic. A testnet with listed publishers only may start without it | Medium, node only |
| [0073](decisions/0073-sizing-profile-2-yearly-target.md) | Size for under 1% failure a year with 30% silent nodes: 12 picks, wider filter | No: up to 40 nodes the filter is off. The profile number should be in the first deployment's parameters | Small, plus simulations |
| [0074](decisions/0074-stake-backed-core-membership.md) | Stake pools carry the network, capped per operator; everyone else connects at the edge | No. Before mainnet or open admission | Large: node, contracts, CIP |
| [0075](decisions/0075-own-node-chain-source.md) | Read the chain from the operator's own node; poll indexers once a minute until then | The poll interval, a second indexer and the live Koios check: yes. The own-node reader: no | Small now, large later |
| [0076](decisions/0076-control-keys-and-admission-phase.md) | Separate keys for parameters and admission, an outside signer, a fixed end to admission | The key sets: yes, admission signers cannot be changed later. The announced hand-over: no | Small, mostly people |
| [0077](decisions/0077-operator-payouts.md) | Pay pools by stake; measure service in shadow before it affects pay | No. Pay known operators by agreement first | Large |

Existing records these change: 0045, 0046, 0047, 0054, 0056, 0058 and 0063.
ADR 0047's participation fee would not be built.

## Order

### Before a testnet

1. One version of the contracts. PRs 6 and 7 have diverged, and both use the
   numbers 0067 and 0068 for different records. The numbers here start at
   0072 to stay clear of both.
2. The contracts deployed on preview and every action run once.
3. Any datum field wanted from the start: the sizing number (0073). The pool
   link (0074) and the announced hand-over (0076) may wait, since a testnet
   can be deployed again.
4. ADR 0075, rules 1 and 2, and the check against live Koios.
5. ADR 0076, rules 1 to 3: two key sets, with an outside admission signer.
6. Listed publishers only, or ADR 0072 built.
7. Post-quantum topics off until nodes check how a topic was created (ADR
   0067 of feature 019, work package PQ04).

### While it runs

8. ADR 0072, if not built yet. It is the first code to write: it touches the
   node only, and the attack it answers has been reproduced.
9. ADR 0073: the table, and a simulation of each row's floor.
10. ADR 0075, the own-node reader, after its spike.
11. ADR 0074 computed and logged, not used. ADR 0077 in shadow.
12. Attack weeks: floods, silent nodes, false payout claims, an indexer
    outage.

### Before mainnet or real money

13. ADR 0074 in force, on a new deployment that includes the pool link and
    the announced hand-over.
14. ADR 0077, rules 1 to 5, once somebody has committed to pay.
15. An outside audit of the contracts and the node.

## An operating rule that needs no record

A publisher of alerts hands the same signed message to at least five nodes
of different operators. The commands exist: `ctl messages` prints a signed
message and `ctl publish-signed` publishes it on another node. The message
is signed once, so its sequence number is the same everywhere. With 30%
silent nodes, all five fail about once in 400 times.

## What is put to the owner

1. The stake floor of ADR 0074: 1 million ada is proposed. It decides which
   pools carry the network and which only listen.
2. Dropping the participation fee of ADR 0047.
3. Who the outside signers of ADR 0076 are.
