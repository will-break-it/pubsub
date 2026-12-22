# On-chain contracts

Aiken validators for the scripts of a CIP-0201 deployment: the parameter
output (with the one-shot token that marks it), the node registry and the
topic registry, each registry with its creation guard, and the SLH-DSA
verifier that post-quantum authorities name (feature 019,
`pubsub-node/specs/019-post-quantum-authority/`). They implement what
[`pubsub-node/docs/contract-requirements.md`](../pubsub-node/docs/contract-requirements.md)
asks of them, against the datum layouts the reference implementation reads.

## Status

Compiled and tested, not deployed. `aiken check` runs 215 tests: the
CIP's and the reference implementation's vectors (topic identifiers of
versions 1 and 2, registration proofs, epoch schedule, claim epoch), the
node's datum fixtures, and every rule below against transactions built in
the tests, with the deposit at an enterprise address and at a staked one.
The emulator suite (`emulator/`) runs the validators on a ledger emulator
with mainnet's limits, with real SLH-DSA signatures. No validator has run on
a public network yet.

## Layout

| Path | What |
| --- | --- |
| `lib/pubsub/types.ak` | The datum layouts (section 2 of the requirements) and the redeemers. |
| `lib/pubsub/layout.ak` | The lengths, ranges and values section 2 states beyond the shape (C1). |
| `lib/pubsub/schedule.ak` | The epoch schedule, the claim epoch, and slots from a validity range. |
| `lib/pubsub/cip.ak` | The CIP's topic identifier derivation (versions 1 and 2), registration proofs and authority events. |
| `lib/pubsub/registry.ak` | Finding the parameter output; entry tokens: an entry's inputs, its continuation, what a transaction mints. |
| `lib/pubsub/authorisation.ak` | When a credential or an authority authorises a transaction, and the admission rule. |
| `lib/slhdsa/fips.ak` | IOG's SLH-DSA-SHA2-128s verifier (vendored). |
| `lib/pubsub/testing.ak` | Builders for the tests; not used by a validator. |
| `validators/parameter.ak` | The parameter script: one-shot minting policy and spending validator. |
| `validators/node_registry.ak` | The node registry: creation guard and spending validator. |
| `validators/topic_registry.ak` | The topic registry: creation guard and spending validator. |
| `validators/slhdsa_verifier.ak` | The SLH-DSA verifier, run as a zero withdrawal. |
| `emulator/` | The emulator suite and the budget spike. |

## What each validator enforces

**`parameter(seed, clock)`**, one script for the token and the output. Its
hash is the deployment's identifier, the token's policy and the output's
payment credential; the asset name is `pubsub/parameters`. A node is
configured with `parameter_token = "<hash>.7075627375622f706172616d6574657273"`.

- Mint: only in the transaction that spends `seed`, exactly one token, to
  one output at the script whose datum has the layout, names the ledger's
  epoch nonce as its beacon, has a `cutoff_margin` of at least three
  quarters of the stability window (rounded up, at least 1), a
  `min_notice` at least as long as the longest cutoff lead
  (`epoch_length − 1 + stabilisation_window + cutoff_margin`), and an
  anchor whose cutoff is a slot of the beacon's chain: what a node checks
  when it starts. Nothing is minted or burnt after that (P1).
- Spend: only the output with the token, only by the authority, never with
  none (P3); the token stays in the one continuing output (P1). The
  redeemer names the change and everything else stays (P2):
  `Announce`, `Move` (later only) and `Cancel` a length change with notice
  (P4); `Promote` from the change's epoch on, re-anchored so that no epoch
  moves (P5); `HandOver` the authority to a credential that agrees, or give
  it up.

**`node_registry(parameter, clock, admission)`**, reading the parameter
output as a reference input. One script for the guard token and the
entries; the token's policy is the registry's hash and its name the node key.

- Mint (`Create`), the creation guard: one entry per transaction, admitted
  by `admission`, with a key operator that signs, the node key's proof for
  it, an active state, `seq` 0, the deposit locked, every listed topic live
  and holding its token, a datum a node reads, and the token alone in the
  entry's output. `Burn` only burns.
- Spend: by the operator (N1); with a post-quantum root, the root's
  verifier runs too. The transaction spends one registry output and writes
  at most one, which keeps the address, the lovelace and the token, holds
  nothing else and states `seq` plus one (C1, C2, FR-005). The validity
  range ends by the redeemer's `not_after`.
  - `UpdateNode`: identity, proof, registered epoch, deposit, state and
    root stay; the operator stays or is handed to a key that signs and that
    the node key has a proof for (N2); the deposit stays locked (N3), at
    whichever address the operator chooses; every
    newly listed topic has a live entry holding its token, by reference
    input or written beside it (N6).
  - `Retire`: an active entry becomes withdrawing with
    `claimable_from = max(e_wait + D, e_last + 1)`, computed for the last
    slot the transaction can be in (N4). Nothing else changes.
  - `Claim { refund }`: a withdrawing entry is spent with no continuation,
    from the start of `claimable_from` on; its token is burnt and its value
    paid to `refund` (N5).
  - `ReclaimNode { refund }`: an output at the registry without its token
    is no entry; the operator its datum names takes it back at once.
  - `RecoverRoot`: a post-quantum root that names a recovery key is
    replaced by an event the recovery key signs (node kind 5), with the
    node key's proof for the new root. A root without a recovery key cannot
    be replaced: losing it locks the deposit, so name one.
- Registration proofs are of version 2: `LP("pubsub/register/v2") ‖
  LP(deployment) ‖ LP(node id) ‖ LP(operator) ‖ LP(root key, or empty)`,
  the deployment being the parameter script's hash (ADR 0073). A proof
  cannot be replayed into another deployment or under another root.

**`topic_registry(parameter, clock)`**, likewise; the token's name is the
topic identifier.

- Mint (`Create`), the creation guard: one topic per transaction, its
  identifier derived from the first input (version 2 when the authority is
  post-quantum), `seq` 0, live, nothing proposed, a datum and policy a node
  reads, and the token alone in the entry's output.
- Spend: the authority agrees (T1): a key signs, a script runs, a
  post-quantum authority's verifier runs, and its co-signer, if any, signs.
  One registry input and at most one output, as for nodes; the identifier
  and retention stay. Each action is an event kind and changes only its
  fields:
  - `SetPolicy` (kind 1): the policy, ascending by key (T7), with a quorum
    above 1 only over SLH-DSA keys, and a key authority not the hash of a
    listed Ed25519 key (T4).
  - `MoveEnd` (kind 2): announce, move later or cancel the end with notice
    for every epoch it touches, never bringing it forward (T3).
  - `RemoveTopic { refund }` (kind 3): from the start of the end epoch, no
    continuation, the token burnt, the value paid to `refund`.
  - `ProposeHandOver` (kind 4), `AcceptHandOver` (kind 5): a hand-over in
    two steps; the proposed authority, and its co-signer if it has one,
    accepts before the proposal expires.
  - `Recover` (kind 6): a post-quantum authority with a recovery key
    replaces itself at once; a new co-signer signs too.
- Every post-quantum authority the validators write (at creation, in a
  proposal, by recovery) names a recovery key other than its signing key,
  so a lost signing key never freezes a topic and its value.
  - `ReclaimTopic { refund }` (kind 7): an output at the registry without
    its token is no entry; the authority its datum names takes it back.
- Nothing is locked by accident (ADR 0068): an output whose datum is
  missing or is no registration, and that holds no token of the registry,
  may be spent by anyone. An entry's token keeps everyone else off it.

**`slhdsa_verifier(parameter, topic_registry, node_registry)`**, a
withdraw-zero script whose redeemer is the signature. It finds the
transaction's one registry input, reads its spend redeemer, rebuilds the
event (DESIGN, "Event") from the entry and its continuation, picks the key
the kind calls for and verifies the signature. Its stake credential may be
registered by anyone and deregistered by no one.

## Who may register a node

`Admission` is a parameter of the node registry, so the choice is made once
per deployment and is part of its hash:

- `OpenAdmission`: anyone.
- `Admitters { signers, required, opens_at }`: `required` of `signers` (key
  hashes, each counted once) sign the registration; with
  `opens_at: OpensAt(t)`, anyone may register once the validity range starts
  at or after POSIX time `t`; with `Never` it stays permissioned.

Which of these a deployment uses is not decided here.

## Post-quantum authority and budget

A post-quantum authority's every change is an event signed with SLH-DSA;
the registry checks the change and that the named verifier ran, the
verifier checks the signature over the event the registry input and its
continuation describe. The creating transaction carries the inception
event in metadata for nodes; no script verifies it.

On the emulator with mainnet limits and a 95th-percentile signature, a
set-policy transaction with 16 publishers uses about 62% of the memory
limit and 64 publishers about 78%.

`emulator/preview.mjs` runs every action on chain, on preview or, to
rehearse, on Lucid's ledger emulator: deployment, the parameter schedule's
announce, move, cancel and promotion, every topic and node event kind,
both reclaim paths and the sweep, in about 45 transactions over two
phases (the second waits out the notice, about 37 hours on preview). The record is
`pubsub-node/specs/019-post-quantum-authority/analysis.md`.

## Choices the requirements left open

- **Time.** A script sees its validity range in POSIX milliseconds, not
  slots. Every validator takes a `SlotClock` (`zero_time`, `zero_slot`,
  `slot_length`) and converts exactly, since a ledger interval reaches the
  script as whole slots. Pick a `zero_slot` in the Shelley era or later,
  where time is linear. A notice is measured from the upper bound of the
  validity range, a start from its first slot, so a wide range only makes a
  transaction harder to accept.
- **The claim epoch** is the CIP's formula with "now" taken as that last
  slot, which is the latest the retirement can be. A builder states
  `claimable_from` for the upper bound it sets.
- **Script credentials** authorise only by a withdrawal from their reward
  account (the "withdraw zero" pattern), which needs the script registered
  as a stake credential first. A spent input at the script is no authority:
  the script would judge only its own input's spend, and any output it lets
  someone spend would hand over the authority (ADR 0067). A native multisig
  script works this way with no Plutus. The validators accept scripts as
  the parameter authority and a topic's authority; a node accepts no script
  operator (requirements, section 3), and a handed-over operator has to be
  a key.
- **Creation.** The creation guards check at creation what the reader
  checks (section 3), and a node on a deployment with a parameter token
  counts only entries holding their token (section 6). A topic listed for
  N6 has to hold its token, so it was created through the guard.
- **The deposit's address.** The staking part of an entry's address is not
  read: the deposit may be staked, and an update may move it between an
  enterprise and a base address (ADR 0046, addendum).
- **What a validator cannot check.** Which of two registrations of one key
  came first: the reader takes the earlier (section 3).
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
the resulting hash and the same clock (the node registry also with its
admission rule), then the verifier with the parameter hash and both registry
hashes. Register the verifier's stake credential before its first use. The
parameter datum names the two
registry hashes, which do not depend on it, so there is no cycle.

A registration or a topic creation mints the entry's token with the
registry script as the minting script (its hash is the policy id; the
redeemer is not read), so the transaction carries the script, or a
reference to it, for the mint as well as for any spend.

Preview's clock, for example, is `zero_time = 1666656000000`,
`zero_slot = 0`, `slot_length = 1000`; check the network's genesis before
relying on it.

## Emulator suite

```sh
aiken build
cd emulator && npm ci && node suite.mjs   # writes results/results.json
```

It runs every validator on the Scalus ledger emulator (phase 1 and phase 2)
with preview's slot clock and mainnet's execution limits: acceptance cases,
the refusals spec 019 lists (hostile wrapper, second registry output,
expired event, wrong key, missing co-signer and more) and the budget spike.
`SPIKE_ONLY=1` runs only the budget measurements, `SKIP_SPIKE=1` skips them.
Signing needs Python 3.

## Third-party code

`lib/slhdsa/fips.ak`, `emulator/slhdsa.py` and `emulator/plutus-encoding.mjs`
are vendored from IOG's cardano-pq-explorations
(`experiments/hash-sigs-plutus/`, commit 87cfed6, Apache License 2.0). The
verifier has had no independent review yet (spec 019, PQ09.1).
