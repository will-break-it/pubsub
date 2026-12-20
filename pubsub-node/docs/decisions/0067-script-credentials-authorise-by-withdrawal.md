# ADR 0067: Script credentials authorise by a zero withdrawal only

**Status**: Accepted
**Date**: 2026-12-20
**Feature**: the on-chain contracts (`contracts/`), contract requirements
P3, N1 and T1; refines ADR 0045 (parameter authority)
**Source**: review of draft PR 6, finding 1; `contracts/lib/pubsub/authorisation.ak`

## Context

Three credentials in a deployment's datums authorise spends: the parameter
output's authority (P3, ADR 0045), a node entry's operator (N1) and a topic
entry's owner (T1, and the new owner of a hand-over). Each may be a key hash
or a script hash, as the CIP allows. A key authorises by signing: its hash is
among the transaction's required signers. A script has no signature. It
authorises only by running and succeeding, and a validator that wants that
has to point at something in the transaction that makes the ledger run it.

The ledger runs a script for three things a transaction can carry: a spent
input it locks, a token it mints or burns under its policy, and a withdrawal
from (or a certificate of) the reward account it is the stake credential of.
The first version of the contracts accepted the first and the third: a
script authorised if any spent input was at its address, or if the
transaction withdrew from its reward account.

The review found the spent input unsound as authority. What a script
checks when it is run for one of its own inputs is that input's spend: its
datum, its redeemer, its own rules. It does not know that the transaction
also spends a registry entry or the parameter output, and it was not asked
whether that may happen. So:

- **Any output at the script hands over the authority.** If the script ever
  lets anyone spend some output it locks, as a faucet, an order book, a
  "pay to anyone who presents X" script or simply a script whose spending
  rule is weaker than its owner thought, then whoever spends that output
  holds the authority over every entry or parameter output that names the
  script. The governing script's author would have to know, and prevent,
  every use the pubsub validators make of a spend at their address.
- **Self-reference.** The registries are scripts themselves. An entry whose
  operator or owner names a registry's own hash, or a parameter output whose
  authority names the parameter script, would be authorised by its own
  spend: the validator would run for the entry and find "a spent input at
  the script" in the very input it is deciding about.
- **Nothing ties the two spends.** Even an honest governing script that
  checks a redeemer cannot tell, from its own input's spend, which pubsub
  action it is approving; it would have to parse the whole transaction for
  that, which is exactly what the withdrawal pattern gives it a clean place
  to do.

## Decision

**A script credential authorises a transaction only if the transaction
withdraws from that script's reward account** (the "withdraw zero" pattern:
a withdrawal of 0 lovelace, which makes the ledger run the script as a
stake validator with the whole transaction as context). A spent input at the
script is not authority. A key credential authorises by being among the
required signers, as before.

- The script must be registered as a stake credential once (a stake
  registration certificate, with its deposit) before it can be withdrawn
  from; a zero withdrawal then costs nothing beyond the script's execution.
- Its withdraw handler sees the whole transaction and decides what it
  approves: which datum, which action, which new values. That is the one
  place a governing script's rules are written.

## Why not keys only

Restricting every credential to a key would make the validators simpler and
remove the question. It was rejected because it gives up governance by
anything other than one key:

- **Multisig and thresholds.** An m-of-n committee, a time-locked
  authority, a key that can be revoked by another: on Cardano these are
  native scripts or Plutus scripts, never a single key hash. The parameter
  authority of ADR 0045 is the one standing authority of a deployment; it
  is the credential most likely to need more than one key.
- **Topic owners.** An owner that is an organisation, or a DAO, or a
  contract that rotates publisher keys on a schedule, is a script.
- **Native scripts work as stake credentials.** A multisig native script can
  be registered as a stake credential and withdrawn from with zero, its
  signatures checked by the ledger, with no Plutus at all. So the withdrawal
  pattern costs simple governance nothing.

Node operators stay keys (requirements, section 3): the reader cannot see
a script's conditions met at registration, and the node registry's creation
guard (ADR 0068) checks a key's signature. The decision here is about what a
script credential means where the validators accept one.

## Consequences

- An entry or parameter output whose credential is a script cannot be spent
  until the script is registered as a stake credential. This is stated in
  `contracts/README.md` for whoever deploys a governing script.
- The authority of a deployment, a topic owner or a handed-over owner can be
  a native multisig or a Plutus script without any change to the pubsub
  validators.
- The governing script carries the whole burden of deciding what it
  approves. A withdraw handler that returns `True` for every transaction
  hands its authority to anyone; that is its author's choice, made in one
  visible place.

## Alternatives considered

- *Spent input or withdrawal* (the first version): rejected for the reasons
  under Context.
- *Spent input with a marker redeemer or datum*: the governing script would
  still decide from its own input's view, and every governing script would
  have to adopt a pubsub-specific convention.
- *Minting under the script's policy*: works, but needs a token to be minted
  and burnt (or kept) for every authorised action, and gives the script no
  better view than the withdrawal does.
- *Keys only*: rejected above.
