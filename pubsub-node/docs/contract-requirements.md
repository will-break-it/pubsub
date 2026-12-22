# What the reference implementation asks of the contracts

This document is for whoever writes and deploys the three scripts of a
deployment: the parameter script, the node registry and the topic
registry. It states

1. the datum layouts the reference implementation reads,
2. what its chain reader checks itself, at the creation of an output,
3. what the validators have to enforce, because the reader relies on it,
4. what a transaction has to look like to be read as what it means to be.

It is a proposal. The CIP gives the registry schemas as plain CBOR and
leaves the datum shapes and the validators to the contracts. The Aiken
validators in `contracts/` implement it (C1, C2, P1 to P5, N1 to N6, T1 to
T4, T7, and the creation guards of section 6) and are tested against the
node's datum fixtures and the CIP's vectors; none has run on a ledger yet.
`contracts/README.md` states the choices this document leaves open: how a
validity range becomes slots, the asset name of the token, and how a script
credential authorises (by a zero withdrawal only, ADR 0067). Where a
requirement comes from the CIP the section is named; the rest follows from
how the reader works (ADR 0054).

It was written with the reader and completed with the rest of the node's
documentation; `docs/cip-feedback.md` carries the points of it that the
CIP should settle.

## 1. The reader's view of the chain

The reader is given confirmed transactions: for each, its position, its
ordinary spending inputs, its outputs, and the key hashes it lists as
required signers. It follows three payment credentials:

- the **parameter script**, which the node is configured with. Its hash
  is the deployment's identifier in every signature and digest of the
  protocol;
- the **node registry** and the **topic registry**, which it reads from
  the parameter output.

An output belongs to a script by its payment credential alone. The
staking part of an address is not read: a node's deposit may sit at an
enterprise address or a staked one (ADR 0046, addendum).

The reader never sees a validator run. It sees only what the ledger
accepted. Two consequences shape everything below.

- **Creating an output runs no validator.** Anyone can pay to a script
  address with any datum. What makes a new output an entry is therefore
  checked by the reader (section 3). Minting does run a policy: each
  registry mints an entry token only for an output that passes the
  checks of section 3, and on a Cardano network the reader takes no
  output without its token for an entry (section 6).
- **Spending an output runs its validator.** What may happen to an entry
  once it exists is therefore the validator's to enforce (section 4), and
  the reader takes it as enforced.

## 2. Datum layouts

Datums are inline. An output with a datum hash, or with no datum, is read
as nothing.

`C i [..]` is constructor `i` with those fields, `B n` a byte string of
exactly `n` bytes, `I` an integer in `0 ..= 2^64 − 1`:

```text
Credential        = C0 [B28]  (verification key)  |  C1 [B28]  (script)

Parameters        = C0 [ C0 [ node_registry: B28, topic_registry: B28 ]
                       , t_epoch: I            ; slots, at least 1
                       , anchor_epoch: I
                       , anchor_slot: I
                       , C0 []  |  C1 [ t_epoch: I, effective_from: I ]   ; pending change:
                                               ; t_epoch at least 1, effective_from after anchor_epoch
                       , C0 []  |  C1 [ Credential ]                      ; authority: none | this one
                       , cutoff_margin: I      ; slots, at least 1
                       , min_notice: I         ; slots
                       , deposit: I            ; lovelace
                       , withdrawal_delay: I   ; epochs, at least 1
                       , C0 [ seed: Bytes, lead: I ]
                         | C1 [ zero_epoch: I, zero_slot: I, epoch_length: I, stabilisation_window: I ]
                                               ; beacon; epoch_length at least 1
                       ]

Endpoint          = C0 [ C0 [name: Bytes] | C1 [B4] | C2 [B16] , port: I ]
                    ; name: 1 to 255 bytes of ASCII letters, digits, '-' and '.'; port 1 to 65535

PqKey             = C0 [ alg_id: I, key: Bytes ]
                    ; in an authority or root: alg_id 4 (SLH-DSA-SHA2-128s), key B32

PqRoot            = C0 []  |  C1 [ root: PqKey, verifier: B28 ]                  ; none | root key

NodeRegistration  = C0 [ node_id: B32, operator: Credential, topics: List<B32>   ; at least one
                       , endpoints: List<Endpoint>, deposit: I, registered_epoch: I
                       , C0 []  |  C1 [ claimable_from: I ]                      ; active | withdrawing
                       , proof: B64
                       , pq_root: PqRoot
                       , seq: I ]              ; 0 at creation, +1 on every update

PublisherEntry    = C0 [ alg_id: I, key: Bytes ]
                    ; alg_id 0 Ed25519 (32-byte key), 4 SLH-DSA-SHA2-128s (32-byte key)

Authority         = C0 [ B28 ]                 ; verification key hash
                  | C1 [ B28 ]                 ; script hash
                  | C2 [ signing: PqKey
                       , C0 [] | C1 [ recovery: PqKey ]
                       , C0 [] | C1 [ cosigner: B28 ]                            ; Ed25519 key hash
                       , verifier: B28 ]       ; the SLH-DSA verifier script

TopicRegistration = C0 [ topic_id: B32, authority: Authority
                       , C0 []  |  C1 [ List<PublisherEntry>, quorum: I ]        ; open | restricted
                       , retention: I          ; epochs, at least 1
                       , C0 []  |  C1 [ ends_at: I ]                             ; live | ending
                       , C0 []  |  C1 [ to: Authority, expires: I ]              ; pending hand-over
                       , seq: I ]              ; 0 at creation, +1 on every update
```

A topic with a post-quantum authority (`C2`) has a version 2 identifier:
the version 1 preimage followed by `blake2b_256(serialiseData(authority))`,
under the tag `pubsub/topic/v2`. Every other authority keeps version 1.
A quorum above 1 needs every publisher entry to be SLH-DSA, and at most
as many as there are entries.

These are the layouts the contracts in `contracts/` write. The node
decodes all of them. It does not yet verify the signed events behind a
post-quantum entry (spec 019, PQ04.4). For changes it relies on the
registry validators and the verifier script. For creation nothing checks
the inception event yet: anyone can create a topic that names another
party's post-quantum authority, and until PQ04.4 such a topic is counted.

Every epoch in a datum is a dissemination epoch, except in the second
beacon alternative, whose fields describe ledger epochs.

The reader accepts Plutus Data with constructor tags 121 to 127, 1280 to
1400 and 102, definite or indefinite arrays and byte strings, and
integers in any of their encodings, nested at most 16 deep. It holds a
datum to its layout field by field: the constructor, the number of
fields, every length, every range, and the values marked above. **A datum
that fails any of these is read as nothing**, with one exception: a
malformed endpoint is left out, and of the well-formed ones the first
eight are kept.

That makes the layout a requirement on every continuing output
(section 4, C1): an update that writes a datum the reader cannot decode
ends the entry as far as every node is concerned.

The first beacon alternative is for a devnet. A node on a Cardano network
refuses a deployment that names it.

A restricted topic's publisher list is the one place where a well-formed
datum may hold what a node cannot use. Each entry names its key's
signature scheme by `alg_id`: 4 is the identifier CIP-0206 gives
SLH-DSA-SHA2-128s, and 0 is this implementation's for Ed25519 (CIP-0206
reserves 0 and assigns Ed25519 none). An entry with an `alg_id` the node
does not know, or with a key of another length than its scheme's, is
skipped, and the rest of the list stands: the publisher it would have
named is not authorised. A list entry that is not of the
`PublisherEntry` shape (a bare key, as the list held before) makes the
datum malformed, like any other field. The same key bytes in two entries
are rule T7 below.

## 3. What the reader checks at creation

These hold for every output the reader takes for an entry. A contract
does not have to enforce them for the reader's sake. The creation guards
(section 6) enforce them on chain as well, and on a deployment whose
parameter output holds a token the reader also requires an entry's token.

| An output is… | only if |
| --- | --- |
| the parameter output | it is at the parameter script, its datum decodes, and it holds exactly one of the deployment's token. There is exactly one such output. |
| a node entry | it is at the node registry and its datum decodes; with entry tokens (section 6), it holds one token of the node registry's policy, named `node_id`, and no other of that policy; the operator is a verification key hash listed among the required signers of the transaction that registered it (or that last changed the operator); the registration stated the active state; the output holds at least `Parameters.deposit` lovelace and its datum states at least that; `proof` is the node identity key's signature binding the key to the operator (CIP, "Identity and keys"); and no earlier valid registration of the same `node_id` is still unspent. |
| a topic entry | it is at the topic registry and its datum decodes; with entry tokens, it holds one token of the topic registry's policy, named `topic_id`, and no other of that policy; `topic_id` is the identifier the CIP derives from the first ordinary spending input of the transaction that created it (CIP, "Topic identifier derivation"); and no earlier such output with the same `topic_id` is still unspent. |

"Earlier" is by the position of the registering transaction in the
chain, then by output index. An output that continues an entry (section
4) stands where the entry was registered, so an update never loses an
entry its place.

The deposit and the proof are checked on every output, also on one that
continues an entry. The operator's signature, the active state and the
identifier's derivation are checked where a lineage starts; a
continuation inherits the answer.

**A registration is active.** An entry becomes withdrawing by retirement,
which spends it (N4). A registration runs no validator, so a datum that
is written as withdrawing states a `claimable_from` that nothing
computed. The reader takes such an output for no entry, and what
continues it for none either.

**A topic output that is not derived is nothing.** An output at the topic
registry whose `topic_id` its transaction does not derive, and which
continues no output of that topic, is read like an output with no datum.
A transaction that spends it spends nothing of the registry as far as the
reader is concerned.

Two limits of this version:

- **A script cannot be an operator.** From indexer data a reader cannot
  tell whether a script's conditions were met at registration. A node
  registration whose operator is a script credential is no entry. The CIP
  allows one ("Identity and keys"); this is open with the owner.
- **Outputs created before the parameter output are not read.** A
  deployment creates its parameter output first, or in the same
  transaction as its first entries.

## 4. What the validators have to enforce

The reader does none of the following. Where a validator does not
either, the consequence is given.

### All three scripts

- **C1. A continuing output keeps to the layout.** Every output a
  transaction creates at the script it spends from carries an inline
  datum that satisfies section 2. *Otherwise the entry disappears for
  every node. A topic is then left with no entry and no policy.*
- **C2. One continuing output for one spent output.** A transaction that
  spends an entry and continues it creates exactly one output at the
  registry with that `node_id` or `topic_id`, and does not spend two
  outputs with one identifier. The validators count by the entry token:
  one output receives it, and one spent output holds it, whatever the
  datum of any other. *The reader stays deterministic without
  this: of several continuing outputs the one with the lowest output
  reference is the entry. An output that continues several node outputs
  with one key stands where the earliest registered of those that passed
  every check of section 3 stood, with that one's standing; if none
  passed, where the earliest of them all stood. A copy of a registration
  that someone paid to the registry, and that is no entry, therefore
  costs the entry nothing when the two are spent together. A topic has
  several outputs only if a transaction created several, and an output
  that continues them stands where the earliest stood.*

### The parameter script

- **P1. One parameter output** (CIP, "The parameter output"). A one-shot
  minting policy mints exactly one token. The validator requires the
  token to remain in the single continuing output at the parameter
  script. The node is configured with the policy and the asset name
  beside the script hash. *Without a token the reader takes any output at
  the script whose datum decodes for a parameter output, and a second one
  stops every node. That is acceptable on a devnet only.*
- **P2. Fixed fields.** No redeemer changes the registry pair, the
  beacon, `cutoff_margin`, `min_notice`, `deposit` or
  `withdrawal_delay`. *A node that has read one value for these refuses a
  parameter output that states another, for as long as it stands: it
  derives no epoch and opens no links.*
- **P3. Authority.** Only the authority credential spends the output.
  With no authority the output is never spent.
- **P4. Announced changes** (CIP, "The parameter output", the three rules on changes). A pending
  change is announced, moved later or cancelled only with notice: the
  transaction's upper validity bound lies at least `min_notice` slots
  before the start of the epoch the change applies from (for a move, of
  both the old and the new epoch). A pending change is never brought
  forward.
- **P5. Promotion moves no epoch.** When a pending change is promoted,
  the new datum has `anchor_epoch = effective_from`, `anchor_slot` = the
  start of that epoch under the old datum, `t_epoch` = the pending
  length, and no pending change. Promotion is allowed only from the start
  of that epoch on. *The reader computes every epoch's slots from the one
  output it reads. A re-anchoring that moves an epoch moves it for every
  node, at once, in the middle of whatever epoch is running.*

A node is to refuse, when it starts, a deployment whose `min_notice` is
less than the longest lead of a registration cutoff under the
deployment's beacon and margin. The parameter script's minting policy
refuses the same deployments, and those whose `cutoff_margin` is below
its floor or whose anchor epoch's cutoff would fall before the beacon's
first slot, so a token is never minted for a deployment no node runs. With that, "with notice" in P4, T3
and N4 implies "before the registration cutoff" as the CIP asks, without
a validator computing a cutoff.

### The node registry

- **N1. Only the operator spends an entry** (CIP, "Lifecycle and the
  registration cutoff", steps 2 to 4). For a key operator the transaction is signed by that key.
  *The reader inherits the operator's authorisation across a
  continuation. If anyone could spend an entry, anyone could rewrite its
  topics and endpoints, or end it.*
- **N2. An update preserves the identity and the state.** `node_id`,
  `proof`, `registered_epoch` and `deposit` are unchanged, and so is
  `operator` unless the update changes it, in which case the new operator
  signs as well and `proof` is the node key's proof for the new operator.
  The state is unchanged: an active entry stays active, since it becomes
  withdrawing only by retirement (N4), and a withdrawing entry stays
  withdrawing with the `claimable_from` it has. *The reader checks the
  proof and the new operator's signature again on such an output; it does
  not check that the old operator agreed. It reads no `claimable_from`:
  an update that could set or lower it would let the deposit be claimed
  before the withdrawal delay has passed (N5).*
- **N3. The deposit stays locked** (CIP, step 1 "Registration", rule 3). The
  continuing output holds at least `datum.deposit` lovelace, and
  `datum.deposit` is at least `Parameters.deposit`, read from the
  parameter output as a reference input. *The reader checks both amounts
  on every output and drops an entry that falls short.*
- **N4. Retirement** (CIP, step 3 "Retirement", step 4 "Claim"). Retiring
  sets the state to withdrawing with `claimable_from` computed as the CIP
  states it, from `Parameters.withdrawal_delay` and, with `min_notice`,
  the last epoch whose snapshot may still include the node as active. A
  withdrawing entry does not become active again, and nothing that
  continues it changes its `claimable_from` (N2). *The reader holds a
  registration to the active state (section 3) and reads no
  `claimable_from`. For an entry that retires, that the epoch is the
  CIP's, when it retires and for as long as its output stands, is the
  validator's alone.*
- **N5. The claim.** The output of a withdrawing entry is spent without a
  continuation only by the operator and only in a transaction whose lower
  validity bound is at or after the start of epoch `claimable_from`. *The
  deposit is the whole of the protocol's Sybil resistance (CIP, "The
  node registry"). The reader counts an identity for as long as its output
  stands and takes no interest in when it may be claimed; that the
  deposit cannot be recovered early is the validator's alone.*
- **N6. Listed topics exist** (CIP, step 1 "Registration", rule 2; step 2
  "Update", rule 2). Every topic a registration newly lists has a live entry, given
  as a reference input or created by the same transaction: an output that
  holds the topic's entry token. *The reader
  keeps a node's topics as listed. A topic with no entry has no members
  and no links, so a node listing one gains nothing.*

### The topic registry

- **T1. Only the authority spends an entry** (CIP, "The topic registry",
  step 2 "Changing the publication policy"). The CIP's owner is the
  entry's `authority`: a key signs, a script runs, and a post-quantum
  authority's verifier runs, with its co-signer if it has one. *The reader inherits a topic's standing across a
  continuation. If anyone could spend a topic's entry, anyone could set
  its policy.*
- **T2. An update preserves the topic.** `topic_id` and `retention` are
  unchanged and `seq` grows by one. The authority changes only by a
  hand-over the authority proposes and the new one accepts, or by a
  post-quantum authority's recovery. Removing
  the last publisher leaves the policy restricted, with an empty list.
- **T3. The end is announced with notice** (CIP, step 3 "Ending the
  topic", rules 2 and 5). `ends_at` is set, moved later or cleared only
  with notice: the transaction's upper validity bound lies at least
  `min_notice` slots before the start of the epoch the end takes effect
  in (for a move, of both the old and the new epoch). `ends_at` is never
  brought forward.
- **T4. The owner is not a publisher** (CIP, step 2 "Changing the
  publication policy", rule 1). A key authority is not the key hash of a
  listed Ed25519 publisher key. *The reader does not check this.*
- **T7. A key is listed once.** No two entries of a publisher list hold
  the same key bytes, under the same scheme or different ones. *The reader
  does not rely on it: of two entries with the same key bytes, the first in
  list order that the node can use names the publisher and its scheme, and
  the later ones are skipped.*
- **No validator proves possession of a publisher key.** The list is the
  authority's statement. A validator does not check an SLH-DSA publisher
  key (the verifier script checks only the authority's own events), and the CIP
  asks no proof of possession for Ed25519 either. A key nobody holds
  authorises nobody; a key someone else holds lets them publish.

## 5. What a transaction has to look like

For those who build transactions, by hand or in a tool.

- **Datums are inline.**
- **An entry holds its token.** A registration or a topic creation mints
  one token of the registry's policy, named by the identity key or the
  topic identifier, into the entry's output; every continuation keeps
  it; the claim or the removal burns it. An output at a registry
  without a token is no entry and its operator or owner takes it back
  with `ReclaimNode` or `ReclaimTopic`.
- **The deposit may be staked.** An entry's output may be at the
  registry's enterprise address or at a base address with any staking
  credential, and an update may move it.
- **A script credential authorises by a zero withdrawal** from its reward
  account (ADR 0067), which needs the script registered as a stake
  credential. A spent input at the script is not authority.
- **A node registration lists the operator's key hash as a required
  signer.** A signature alone is not enough: the reader reads the
  transaction's required-signers field, which the ledger holds every
  listed key to. A registration without it is no entry, and stays none
  when updated; it has to be retired and registered again, or its
  operator changed.
- **A node registration locks the deposit**: at least `Parameters.deposit`
  lovelace in the output and at least that in `datum.deposit`.
- **A node registration is active.** One written as withdrawing is no
  entry, and stays none when updated.
- **An output under your node key that is not your entry is spent on its
  own**, not in the transaction that updates the entry (C2).
- **A node key whose earlier operator is no longer trusted is replaced,
  not registered again.** The proof in a registration is public, names no
  deployment and does not expire. Whoever holds an operator key that a
  node key once signed a proof for can register that node key again, with
  that proof, their own signature and the deposit, whenever the key has
  no entry: after its entry was claimed, or in another deployment. The
  earliest registration is the entry, so the key's holder cannot displace
  it. Handing an entry to a new operator does not withdraw the proofs
  given to earlier ones.
- **`proof`** is the Ed25519 signature by the node identity key over the
  CIP's registration preimage for `node_id` and the operator's 28-byte
  hash.
- **A topic's identifier** is derived from the transaction's first
  ordinary spending input: the smallest by transaction identifier, then
  by output index, whatever order the transaction lists its inputs in.
  A transaction creates one topic.
- **An update spends the entry's output and creates its continuation in
  the same transaction**, with the same `node_id` or `topic_id`.
- **The parameter output comes first.**

## 6. Creation guards

Each registry script is also the minting policy of its entries' tokens
(ADR 0068): one token per entry, under the registry's script hash, named
by the node identity key or the topic identifier.

- **The node registry mints** a token only to the one output that holds
  it, at the registry, with an inline datum for that key that has the
  layout, is active, names a key operator that signs, carries the node
  key's proof for that operator, and locks the deposit; every topic it
  lists holds its own token (N6). Of two registrations of one key the
  earlier is the entry, as before.
- **The topic registry mints** at most one token per transaction, named
  by the identifier the transaction's first input derives, to the one
  output that holds it, live, with the layout and an owner that is no
  listed publisher (CIP, "The topic registry", step 1).
- **The token follows the entry**: updates, retirement and the end's
  announcement keep it in the one continuation and mint none of its
  name; the claim and the removal burn it.
- **The reader requires it** on every deployment whose parameter output
  is marked by a token, which the configuration requires on a Cardano
  network. A node output without its token is no entry and hands nothing
  on; a topic output without it is not read. The reader's own checks of
  section 3 stay beside the token. A devnet has no tokens.

A script operator stays out: the guard, like the reader, checks a key's
signature (section 7).

## 7. Open points

- The creation guard checks the version 1 registration proof, which names
  neither the deployment nor the node's post-quantum root. Spec 019
  (ADR 0073, FR-009) asks for a version 2 proof that names both; the guard
  and the reader move to it together (PQ04). Until then, whoever holds a
  node's operator key can register the node again under another root.

- Script credentials as operators (section 3).
- A registration proof that names the deployment, or a way for a node key
  to revoke an operator (section 5, the last point). Either needs a
  change to the CIP's registration preimage.
- The parameter datum's fields beyond the CIP's schema (`anchor_epoch`,
  `anchor_slot`, `cutoff_margin`, `min_notice`, `deposit`,
  `withdrawal_delay`, `beacon`) are this implementation's proposal for
  what the CIP leaves open ("Epoch-schedule status", "The randomness
  beacon", "The node registry").
- The endpoint host as a tagged alternative (name, IPv4, IPv6): Plutus
  Data does not tell text from bytes.
- `alg_id` 0 for Ed25519 in the publisher list. CIP-0206 reserves 0 and
  assigns Ed25519 no identifier; this implementation takes 0 for it in
  this list only and never writes an Ed25519 key as a CIP-0206 object.
