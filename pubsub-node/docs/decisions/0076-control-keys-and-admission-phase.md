# ADR 0076: Control keys: separate roles, outside signers, and an end to admission

**Status**: Proposed
**Date**: 2026-12-22
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0045
**Source**: readiness review of 2026-12-22; `contracts/validators/parameter.ak`; `contracts/lib/pubsub/types.ak` (`Admission`, `ParameterAction`)

## Context

A deployment has two standing powers.

- **The parameter authority** may announce a change of the epoch length
  with notice, and hand itself over. Every other field is fixed. A change of
  the epoch length has notice; a hand-over takes effect at once.
- **The admission signers** decide who may register while admission is
  closed. They are part of the registry's script hash. They cannot be
  changed: a lost or stolen key is answered only by a new deployment.

The testnet proposal gives both to the same two-of-three team keys. Two
stolen keys would then decide who is in the network. With ADR 0074 the
parameter authority also gains the membership policy.

## Decision

1. **Two roles, two sets of keys.** No key serves both.
2. **Testnet**: the parameter authority is a native multisig, three of five,
   with no organisation holding more than two keys. Admission is two of
   three, with at least one signer from outside the team. If outside signers
   are not found in time, the testnet may start with team keys, says so in
   its announcement, and hands the parameter authority over later. The
   admission keys cannot be handed over, so the outside admission signer
   comes first.
3. **Admission ends on a date.** `opens_at` is always a time, never
   `Never`, except on a testnet that is announced as closed. On mainnet it
   is at most twelve months after launch. No key can move it.
4. **Mainnet does not open on the deposit alone.** ADR 0074 has to be live
   before `opens_at`.
5. **A hand-over is announced.** The authority names its successor, and the
   change takes effect after `min_notice`. Until then the old authority may
   cancel it. This changes the validator and the datum.
6. **Nobody can stop the network.** No role can pause a topic, remove a node
   or change a registry. This is how it is today, and stays.
7. **Keys** are on hardware devices, each holder is named publicly, and the
   signers rehearse one change on preview before launch.
8. **For mainnet** the authority carries out only what a dRep Info action
   approved, as the testnet proposal describes. That is a promise in public
   and not enforced on chain.

## Consequences

- Once rule 5 is built, stealing the parameter keys gives at worst a
  different epoch length, membership policy or successor, each after public
  notice. Until then a thief can hand the authority over at once.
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
