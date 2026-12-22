# ADR 0078: Control keys: separate roles, outside signers, and an end to admission

**Status**: Proposed
**Date**: 2026-12-22; rules 2 to 6 changed the same day, after a review
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0045
**Source**: readiness review of 2026-12-22; `contracts/validators/parameter.ak`; `contracts/lib/pubsub/layout.ak` (`parameters`); `contracts/lib/pubsub/types.ak` (`Admission`, `ParameterAction`)

## Context

A deployment has two standing powers.

- **The parameter authority** may announce a change of the epoch length
  with notice, and hand itself over. Every other field is fixed. A change of
  the epoch length has notice; a hand-over takes effect at once.
- **The admission signers** decide who may register while admission is
  closed. They are part of the registry's script hash. They cannot be
  changed: a lost or stolen key is answered only by a new deployment.

The testnet proposal gives both to the same two-of-three team keys. Two
stolen keys would then decide who is in the network. With ADR 0076 the
parameter authority also gains the membership policy.

## Decision

1. **Two roles, two sets of keys.** No key serves both.
2. **Testnet**: the parameter authority is a native multisig, three of five,
   with no organisation holding more than two keys. Admission is two of
   three, and the team holds only one of the three keys, so nobody is
   admitted without a signer from outside. (Three of three would do that
   with one outside signer, but a single lost key would then end admission
   for good.) If outside signers are not found in time, the testnet may
   start with team keys and says so in its announcement. It can hand the
   parameter authority over later. The admission keys stay as they are until
   it is deployed again, so the outside admission signers come first.
3. **Admission ends on a date.** `opens_at` is always a time, never
   `Never`, except on a deployment that is announced as closed. On an open
   mainnet it is at most twelve months after launch. No key can move it.
4. **Mainnet does not open on the deposit alone.** Because `opens_at` cannot
   be moved, what takes the place of admission has to be built and tried
   before mainnet is deployed. That is ADR 0076. If it is not built, mainnet
   is deployed as closed: three of five signers admit, each from another
   organisation. The signers are then the network's security, and the
   announcement says so. Opening it later takes a new deployment.
5. **A hand-over is announced, and a thief cannot undo it.** The authority
   names its successor, who signs as well, and the change takes effect after
   `min_notice`. Until then the authority can do nothing else. Cancelling a
   pending hand-over, or putting another in its place, takes a second
   credential with a higher threshold, four of the five keys. Whoever copied
   three keys cannot stop the holders from replacing them, and the holders
   can stop a hand-over that the thief announces. This changes the validator
   and the datum.
6. **Nobody can stop the network.** No role can pause a topic, remove a node
   or change a registry. This is how it is today, and stays. Two values
   could stop it all the same, and get bounds that the parameter output and
   the policy output state when they are created and nobody can change:
   - the **epoch length**: from six hours, the shortest that sizing profile
     2 allows (ADR 0075), to one ledger epoch. Today the validator takes any
     length from one slot up, and one-slot epochs would end all links.
   - the **stake floor** (ADR 0076, rule 7): a floor above every pool's
     stake would leave no core.
7. **Keys** are on hardware devices, each holder is named publicly, and the
   signers rehearse one change on preview before launch.
8. **For mainnet** the authority carries out only what a dRep Info action
   approved, as the testnet proposal describes. That is a promise in public
   and not enforced on chain. Contested payouts are not among its tasks:
   they have judges of their own (ADR 0079, rule 4), since a vote takes
   weeks.

## Consequences

- Once rules 5 and 6 are built, stealing three parameter keys gives at worst
  another epoch length or membership policy, within its bounds and after
  public notice. The holders replace the keys meanwhile, as long as they
  still have three to announce with, and four to cancel what the thief
  announced. Until then a thief can hand the authority over at once, and can
  stop the network after its notice.
- Within its bounds the stake floor can still push chosen pools out of the
  core.
- Stealing the admission keys lets an attacker register nodes until the
  opening date. The answer is a new deployment; the operator guide needs
  that procedure.
- More holders make changes slower. There is no emergency change by design.

## Alternatives rejected

- **An immutable parameter output**: right in the end, too early while the
  epoch length is still being measured.
- **Admission signers that can be replaced on chain**: another power to
  guard, for a phase that is meant to end.
- **One multisig for everything**: simpler, and one theft takes it all.
- **A hand-over the old authority may cancel alone**, as first written: a
  thief with the same keys would cancel every one the holders announce.
