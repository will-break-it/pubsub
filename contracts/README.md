# On-chain contracts

Aiken validators for the three scripts of a CIP-0201 deployment: the
parameter output (with the one-shot token that marks it), the node registry
and the topic registry. They implement what
[`pubsub-node/docs/contract-requirements.md`](../pubsub-node/docs/contract-requirements.md)
asks of them, against the datum layouts the reference implementation reads.

## Status

Compiled and tested, not deployed. `aiken check` runs 111 tests: the CIP's
and the reference implementation's vectors (topic identifier, registration
proof, epoch schedule, claim epoch), the node's datum fixtures, and every
rule below against transactions built in the tests. No validator has run on
a ledger yet.

## Layout

| Path | What |
| --- | --- |
| `lib/pubsub/types.ak` | The datum layouts (section 2 of the requirements) and the redeemers. |
| `lib/pubsub/layout.ak` | The lengths, ranges and values section 2 states beyond the shape (C1). |
| `lib/pubsub/schedule.ak` | The epoch schedule, the claim epoch, and slots from a validity range. |
| `lib/pubsub/cip.ak` | The CIP's topic identifier derivation and registration proof. |
| `lib/pubsub/registry.ak` | Finding the parameter output, an entry's inputs and continuations. |
| `lib/pubsub/authorisation.ak` | When a credential authorises a transaction. |
| `lib/pubsub/testing.ak` | Builders for the tests; not used by a validator. |
| `validators/parameter.ak` | The parameter script: one-shot minting policy and spending validator. |
| `validators/node_registry.ak` | The node registry. |
| `validators/topic_registry.ak` | The topic registry. |

## What each validator enforces

**`parameter(seed, clock)`**, one script for the token and the output. Its
hash is the deployment's identifier, the token's policy and the output's
payment credential; the asset name is `pubsub/parameters`. A node is
configured with `parameter_token = "<hash>.7075627375622f706172616d6574657273"`.

- Mint: only in the transaction that spends `seed`, exactly one token, to
  one output at the script whose datum has the layout, names the ledger's
  epoch nonce as its beacon, and has a `min_notice` at least as long as the
  longest cutoff lead (`epoch_length − 1 + stabilisation_window +
  cutoff_margin`). Nothing is minted or burnt after that (P1).
- Spend: only the output with the token, only by the authority, never with
  none (P3); the token stays in the one continuing output (P1). The
  redeemer names the change and everything else stays (P2):
  `Announce`, `Move` (later only) and `Cancel` a length change with notice
  (P4); `Promote` from the change's epoch on, re-anchored so that no epoch
  moves (P5); `HandOver` the authority to a credential that agrees, or give
  it up.

**`node_registry(parameter, clock)`**, reading the parameter output as a
reference input. Every spend is by the operator (N1), spends one output per
node key, and writes at most one continuation with that key, which a node
can read (C1, C2).

- `UpdateNode`: identity, proof, registered epoch, deposit and state stay;
  the operator stays or is handed to a key that signs and that the node key
  has a proof for (N2); the deposit stays locked (N3); every newly listed
  topic has a live entry, by reference input or created beside it with the
  identifier the transaction derives (N6).
- `Retire`: an active entry becomes withdrawing with
  `claimable_from = max(e_wait + D, e_last + 1)`, computed for the last slot
  the transaction can be in (N4). Nothing else changes.
- `Claim`: a withdrawing entry is spent with no continuation, from the
  start of `claimable_from` on (N5).

**`topic_registry(parameter, clock)`**, likewise. Every spend is by the
owner (T1), one output per topic, at most one readable continuation.

- `UpdateTopic`: identifier, retention and state stay; the policy is the
  owner's to set; the owner may hand over to a credential that agrees (T2).
  The owner is not the key hash of a listed publisher, and no key is listed
  twice (T4, T7).
- `AnnounceEnd`, `CancelEnd`: with notice for every epoch they touch, and
  an end is never brought forward (T3).
- `RemoveTopic`: an ending entry, with no continuation, from the start of
  its end epoch on.

## Choices the requirements left open

- **Time.** A script sees its validity range in POSIX milliseconds, not
  slots. Every validator takes a `SlotClock` (`zero_time`, `zero_slot`,
  `slot_length`) and converts exactly, since a ledger interval reaches the
  script as whole slots. Pick a `zero_slot` in the Shelley era or later,
  where time is linear. A notice is measured from the last slot the
  transaction can be in, a start from the first, so a wide range only makes
  a transaction harder to accept.
- **The claim epoch** is the CIP's formula with "now" taken as that last
  slot, which is the latest the retirement can be. A builder states
  `claimable_from` for the upper bound it sets.
- **Script credentials** authorise by running: as a withdrawal from their
  reward account (the "withdraw zero" pattern) or as the lock of a spent
  input. The validators accept them as authority and owner; a node accepts
  no script operator (requirements, section 3), and a handed-over operator
  has to be a key.
- **What a validator cannot check.** Creating an entry runs no validator,
  so the reader's checks of section 3 (operator signature, proof, deposit,
  derived identifier, the earliest registration) stand alone until a
  creation guard exists (section 6). A topic given as a reference input to
  satisfy N6 is checked for its shape and state, not for having been
  derived; listing one that is not an entry gains a node nothing.
- **No participation fee.** The deposit is returned whole (ADR 0047's fee
  is not implemented; the reference node assumes deposit only).

## Building

```sh
aiken check   # compile and run the tests
aiken build   # write plutus.json, one entry per handler
```

Aiken v1.1.24 with stdlib v4.0.0. Aiken downloads the stdlib from the
GitHub API. Where that is blocked but `git clone` from github.com works
(the cloud sessions this was built in), run `scripts/stdlib-offline.sh`
once: it puts the pinned version into Aiken's package cache and Aiken then
builds offline.

The validators are parameterised. Apply the parameters before deploying,
with `aiken blueprint apply` or an off-chain library: first `parameter`
with the seed output reference and the clock, then the two registries with
the resulting hash and the same clock. The parameter datum names the two
registry hashes, which do not depend on it, so there is no cycle.

Preview's clock, for example, is `zero_time = 1666656000000`,
`zero_slot = 0`, `slot_length = 1000`; check the network's genesis before
relying on it.
