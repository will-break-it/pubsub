# Area A — Encodings, keys and the protocol profile

Design for ADRs 0049, 0050 and 0051 of `pubsub-node`. Scope: Ed25519 keys and key
files; a `cip` module holding the CIP's exact bytes; and how the pure core is
parameterised so that the existing prototype behaviour and the CIP behaviour run
on one `NodeState`/`apply`.

Conventions in this document:

- "CIP l.N" is line N of `/home/user/pubsub/docs/cip/README.md`.
- Paths without a prefix are relative to `/home/user/pubsub/pubsub-node`.
- "Epoch" is the dissemination epoch. "Ledger epoch" is Cardano's.
- `LP(x)` is a four-byte big-endian length followed by the bytes (CIP l.800).
  `‖` is concatenation. Integers are big-endian and fixed width (CIP l.802).
- Every hex vector marked **[computed]** was produced twice for this design, by a
  Python script (`hashlib`, `cryptography`) and by a scratch Rust crate using the
  exact crates and calls named below (ed25519-dalek 2.2.0, minicbor 0.25.1,
  bech32 0.11.1, blake2 0.10.6, sha2 0.10). Both agreed. The two CIP-published
  vectors (message hash, topic id) were reproduced by both.

---

## 1. What exists today (read, not assumed)

| Fact | Where |
| --- | --- |
| One length-prefix primitive, `push_len_prefixed`, u32 big-endian | `src/message.rs:18-22` |
| Message preimage has no domain tag; topic is the UTF-8 of a string; payload is `0x00 ‖ n_be8` for `Ping(n)` | `src/message.rs:219-240` |
| Handshake preimage is `LP(emitter) ‖ action ‖ LP(topic) ‖ kind`; no tag, no epoch, no recipient | `src/message.rs:336-350` |
| Message hash is SHA-256 of the message preimage, signature excluded | `src/crypto/mod.rs:148-152` |
| `PublicKey`, `Signature` are unconstrained `Vec<u8>`; `Signer`/`Verifier` are object-safe traits over byte slices | `src/crypto/mod.rs:37, 101, 221-238` |
| Mock keys: public = private ‖ `"_public"`; generated private is 32 random bytes, so a generated public key is 39 bytes; signature = SHA-256(private ‖ msg) | `src/crypto/mock.rs:21, 28-32, 81-87, 145-149` |
| `PeerId` wraps `PublicKey`; `FromStr` derives a mock key from an alias; `Display` prints the alias or hex; `Serialize` goes through `Display` | `src/peer.rs:37, 54-65, 67-79, 81-88` |
| `TopicId(String)`, non-empty, no NUL | `src/topic.rs:29-55` |
| Gate: four prototype tags; preimage `LP(tag) ‖ nonce_le8 ‖ LP(topic) ‖ LP(req) ‖ LP(cand)`; digest reduced **little-endian**; the symmetric variant sorts the pair | `src/strategies/edge.rs:27-43, 126-141, 144-174` |
| Pick draw seed: `SHA-256(LP(domain) ‖ LP(seed) ‖ LP(self) ‖ nonce_le8 ‖ LP(topic))` | `src/strategies/connection/selection.rs:157-169` |
| Bucket count, pick count and cap are fed configuration, never derived | `src/strategies/config.rs` (`SelectionParams`, `AcceptanceParams`), `docs/cip-correspondence.md:11` |
| Acceptance order inside the seam: membership → already held → gate → cap | `src/strategies/acceptance/mod.rs:135-153`, `src/strategies/acceptance/unified.rs:131-194` |
| Symmetric handshake: self-emitter and signature first, then readiness, then a crossing short-circuit **ahead of** membership and gate, then the seam | `src/state/handlers/mod.rs:34-75, 84-97`, `src/state/handlers/symmetric.rs:83-117` |
| The transport frame sender is never compared with the signed emitter | `src/state/handlers/mod.rs:27-33`, `specs/IMPLEMENTATION_NOTES.md` N-013 |
| Message check order: link gate → subscribed → registered → authorised → signature → dedup; a signature failure severs the admitting link | `src/state.rs:878-908, 946-972, 1038-1120` |
| Openness is inferred from an empty publisher set; an open topic accepts any key | `src/topic_registry/topic_entry.rs:22-44` |
| Epoch is a bare `u64` nonce; `Event::Epoch { nonce }` folds it and clears the admissions budget | `src/state.rs:89, 584-589`, `src/event.rs:74-77` |
| `seen` is an unbounded `HashSet<MessageHash>`; there is no per-triple state | `src/state.rs:131` |

### 1.1 The experiments invariant, stated exactly

The experiments framework drives `NodeState` and `apply` directly
(`src/experiments/driver.rs`). Its contract is ADR 0036: the artifacts are
"byte-reproducible from (sweep description, master seed, tool commit) at any
worker count and across process restarts" (`docs/decisions/0036-experiment-output-contract.md:15-17`).
The procedure used for every earlier refactor is recorded in
`specs/017-unified-selection/quickstart.md:161-164`: "`runs.jsonl`/`aggregates.json`
must byte-diff identical … manifests differ in tool commit and config text only".

**Invariant EXP.** For every sweep description under `configs/experiments/` and
every commit of this plan, `run_sweep(description, out, tool_commit, options)`
(`src/experiments/sweep.rs:379-384`) writes `runs.jsonl` and `aggregates.json`
byte-identical to those written by the commit this plan starts from, and writes
a byte-identical `manifest.json` whenever the same `tool_commit` string is
passed. (The binary takes that string from `git rev-parse HEAD`,
`src/bin/experiments.rs:43-53`, so across commits the manifest differs in that
one field and nothing else.)

What enforces it in the tree today: only self-consistency — a sweep written
twice is identical (`tests/experiments_framework.rs:163`), worker-count
independence (`:257`), and a golden serialisation of one record's schema
(`:712`). Nothing in the tree pins values across commits. `CLAUDE.md` names a
recorded baseline generation (`0764da3`) and a procedure file
`notes/experiments-baselines/README.md`, but **no `notes/` directory exists in
this checkout**, so the recorded artifacts cannot be diffed here. Section 6
therefore adds an in-tree pin as the first commit, before any source change.

Channels through which a core change could alter experiment output (each one is
addressed in section 4.1):

1. the prototype message preimage and `MessageHash::of` — the hash is the
   within-wave sort key (`src/experiments/driver.rs:350, 464, 659`);
2. the prototype handshake preimage and mock signature — the control sort key
   (`driver.rs:672-678`);
3. the four prototype gate predicates and the pick-draw seed
   (`edge.rs`, `selection.rs`);
4. `PeerId` ordering (population is a `BTreeMap<PeerId, _>`,
   `src/experiments/population.rs:490-520`) and `PeerId` `Display`, which is
   serialised into run and detail rows (`src/experiments/metrics.rs:113, 179`);
5. `TopicId` ordering (`LinkKey` is topic-first, `src/connection_state.rs`);
6. the order of checks and of state writes in the handshake and message
   handlers, including the admissions budget (`symmetric.rs:83-117`).

---

## 2. Decisions

Each decision gives the alternatives rejected, the reason, and the CIP rule.

| ADR | Title | Decisions |
| --- | --- | --- |
| 0049 | Ed25519 identity keys, strict verification, key files and display | D5, D6, D14 |
| 0050 | The `cip` encodings module and the `pubsub/link/v3` handshake preimage | D7, D8, D9 |
| 0051 | Protocol profiles: one core, prototype and CIP | D1, D2, D3, D4, D10, D11, D12, D13 |

### D1. One core, two profiles, selected by a `Copy` enum (ADR 0051)

**Decision.** Add `pub enum Profile { Prototype, Cip(CipProfile) }`, stored in
`NodeState` and exposed to the strategy seams through `NodeView`. Every byte
construction and every profile-dependent rule in the core goes through it.
`Prototype` delegates to the functions that exist today, unchanged.
`NodeState::new` and `Node::new` keep their signatures and mean `Prototype`.

**Alternatives rejected.**

- *Replace the prototype encodings with the CIP's.* Violates binding
  constraint 2: the mock preimages, the gate tags and the little-endian
  reduction feed the experiment sort keys and the realised topologies, so
  every recorded result would change.
- *A generic core, `NodeState<P: ProfileTypes>` with associated topic, key and
  randomness types.* This is the type-theoretically cleaner route (a named
  topic could not reach a CIP encoder at all). Rejected because it rewrites the
  signature of every strategy trait (`Arc<dyn ConnectionStrategy>` would need a
  type parameter), `NodeView`, `LinkKey`, both registries, `Event`, `Message`
  and the whole experiments module — about 14k lines — for a property section
  3.2 obtains at the edges instead. The risk to invariant EXP of touching every
  line of the driver outweighs the gain.
- *A trait object, `Arc<dyn Encoding>`.* Two profiles are known and no third is
  on the roadmap (the constitution asks that forward-compatible interfaces be
  justified by a roadmap consumer). The gate is evaluated once per candidate
  per topic; an enum match is free and exhaustive, a virtual call per gate is
  not.

**CIP rule.** "Implementations must construct those bytes identically:
otherwise they can disagree about permitted links or topic identifiers, or
reject each other's signatures." (CIP l.798.)

### D2. Topic identifier: one type, two representations

**Decision.** `TopicId` becomes a newtype over a private enum
`Repr { Name(String), Id([u8; 32]) }`. `FromStr`, `TryFrom<String>` and
`Deserialize` keep producing `Name` with today's validation. `TopicId::from_id`
produces `Id`. Encoders read `as_bytes()` (UTF-8 of a name, the 32 bytes of an
identifier). `as_str()` is removed; `name() -> Option<&str>` and
`id() -> Option<&[u8; 32]>` replace it. `Display` prints a name as today and an
identifier as 64 lowercase hex characters. Derived `Ord` places every `Name`
before every `Id` and orders names exactly as `String` does.

**Alternatives rejected.** Hex-encoding the 32 bytes into the existing `String`
(the CIP encoder would have to parse a string back into bytes on every gate
evaluation, and a malformed string becomes a runtime error deep in the core);
opaque `Vec<u8>` for both (loses the name/identifier distinction that the CIP
encoders need to refuse a named topic); the generic core (D1).

**CIP rule.** "*T* is the raw 32-byte topic identifier" (CIP l.257);
`topic_id = bytes .size 32 ; BLAKE2b-256 of the Creation preimage` (CIP l.1611).

### D3. Epoch randomness is a byte string; the epoch has an explicit index

**Decision.** New `EpochIndex(u64)`, `EpochRandomness` (1 to 64 bytes, stored
inline, `Copy`) and `EpochContext { index, randomness }`. `NodeState.epoch_nonce: u64`
becomes `NodeState.epoch: EpochContext`. The prototype's `u64` nonce `n` is the
randomness `n.to_le_bytes()` (`EpochRandomness::from_nonce`). The prototype
encoders write the randomness bytes raw, exactly where they write
`nonce.to_le_bytes()` today, so their output is unchanged. The CIP encoders
write `LP(η)`. `Event::Epoch { nonce: u64 }` is kept with today's meaning.

**Alternatives rejected.** An enum `Nonce(u64) | Eta(bytes)` (creates a
mismatched state — a nonce in a CIP node — that every gate call would have to
handle); keeping `epoch_nonce: u64` beside a second CIP field (two fields for
one concept); hashing η down to a `u64` (the CIP hashes η itself).

**CIP rule.** "Each epoch has one randomness value *η*<sub>e</sub>, a byte
string" (CIP l.665); "*e* is the eight-byte epoch index" (CIP l.390);
`P = LP(d) ‖ LP(η) ‖ LP(T) ‖ LP(a) ‖ LP(b)` (CIP l.255).

### D4. Payload is opaque bytes in the CIP profile

**Decision.** Add `MessagePayload::Opaque(Arc<[u8]>)` beside `Ping(u64)` (the
enum is already `#[non_exhaustive]`, `src/message.rs:65-70`). The prototype
encoder gives it payload tag `0x01` (so `Ping`'s bytes are untouched). The CIP
encoder writes `LP(bytes)`. `Arc<[u8]>` because fan-out clones the message once
per link (`src/state.rs:926-929`).

**Alternatives rejected.** Replacing `Ping` (changes experiment bytes); a
second message struct for the CIP profile (duplicates `PlainMessage` and every
handler that reads it).

**CIP rule.** `payload : bytes ; opaque to the protocol` (CIP l.433).

### D5. Ed25519 with strict, pinned verification criteria (ADR 0049)

**Decision.** `Ed25519Signer` and `Ed25519Verifier` implement the existing
`Signer`/`Verifier` traits with `ed25519-dalek` 2. A public key is accepted iff
it is 32 bytes, decompresses to a curve point, re-compresses to the same 32
bytes (canonical encoding), and is not of small order. A signature is accepted
iff it is 64 bytes and `VerifyingKey::verify_strict` accepts it (canonical `S`,
`R` not of small order, cofactorless equation with byte comparison of `R`).

**Alternatives rejected.** `verify` (permissive: accepts small-order keys and
leaves room for two implementations to disagree on crafted signatures —
unacceptable here because a node that rejects a signature another node accepted
*severs the link it arrived on*, `src/state.rs:1093-1112`); ZIP-215 semantics
(`verify_strict` is closer to what the ledger's own Ed25519 check does, which
matters for the registration proof — see gap G9); the `ring` crate (not on the
confirmed-to-build list).

**CIP rule.** "A node identity is an Ed25519 public key, and wherever it enters
a preimage it is consumed raw" (CIP l.807); "Identity is the raw Ed25519 public
key … A hash of the key is not a substitute." (CIP l.527.)

### D6. Key files are Bech32 text with distinct prefixes; display is Bech32 `pubsub`

**Decision.** A secret key file holds one line, the Bech32 (BIP-173) encoding of
the 32-byte Ed25519 seed under the prefix `pubsub_sk`, created with mode `0600`
and never overwritten. Loading refuses a file readable by group or other. The
public key is shown and exchanged as Bech32 under `pubsub`. `PeerId`'s
`Display` keeps its alias rule first, then prints a 32-byte key as
`pubsub1…`, then falls back to hex.

**Alternatives rejected.** Raw 32-byte binary (no checksum, no way to tell a
secret from a public key by eye); hex (same); the cardano-cli text envelope (a
JSON-plus-CBOR wrapper for a key that never signs a transaction; adds a JSON
dependency to the default build); an encrypted keystore (out of version 1, see
section 9).

**CIP rule.** "A node identity is displayed as Bech32 under the human-readable
prefix `pubsub`. The encoding is for display and interchange only: every
preimage in this proposal consumes the raw key bytes" (CIP l.542).

### D7. The `cip` module is pure byte construction with no core types

**Decision.** `src/cip/` contains only functions from fixed-size arrays and
slices to bytes, plus Table 2. It imports nothing from `state`, `message`,
`peer` or `topic`. The adapter from core types to these functions lives in
`src/profile.rs`. This makes every function a conformance target that can be
tested against vectors with no node, and lets a second implementation compare
function by function.

**Alternatives rejected.** Methods on `PlainMessage`/`PlainConnection` (mixes
the two profiles' bytes in one `impl` and invites a silent edit to the
prototype bytes); a separate crate (premature; area E owns crate layout).

**CIP rule.** The four bullets of "Canonical encoding and domain separation"
(CIP l.800-803).

### D8. The gate, Table 2 and the small-topic rule are code, not configuration

**Decision.** In the CIP profile the bucket count is
`cip::table2::bucket_count(N_T)`, where `N_T` is the size of the topic's
membership set in the epoch snapshot **including the evaluating node**. The
gate is the sorted-pair SHA-256 construction under `pubsub/gate/relay/v1` with
a big-endian reduction. Where Table 2 gives `B = 1`, the effective admissions
budget is `max(C, N_T − 1)`, and where additionally `N_T − 1 ≤ 10` the node
picks every peer. `k` and `C` stay configured values.

**Alternatives rejected.** Keeping `B` as an operator flag (two nodes with
different flags "disagree about which links are legal, and refuse each other",
CIP l.277); reading `B` from chain (the CIP leaves that open, l.279).

**CIP rules.** "Each node MUST use *N*<sub>T</sub>, counting active entries at
the epoch's snapshot as defined above, to look up *B* locally, and all nodes on
that topic MUST use the same table and value." (CIP l.279.) "The two keys MUST
be sorted by their raw bytes before they enter *P* … `trunc`<sub>64</sub> takes
the first eight bytes of the digest as a big-endian unsigned integer." (CIP
l.257.) "Where the gate is off a deployment should set the serving cap to
*C* ≥ *N*<sub>T</sub> − 1, and on the order of ten participants should raise
the pick count until the topology is complete" (CIP l.367).

### D9. The link handshake signs `pubsub/link/v3`, which adds recipient and deployment

**Decision.** The reference implementation signs and verifies

```
LP("pubsub/link/v3") ‖ LP(deployment) ‖ LP(id) ‖ LP(recipient) ‖ action ‖ LP(T) ‖ e
```

and never signs or accepts the CIP's `v2` draft. Recipient and deployment are
**not transmitted**: the verifier supplies its own identity key and its own
configured deployment, so a message addressed to another node or made for
another deployment fails verification by construction. In addition, in the CIP
profile the core requires the frame sender (authenticated by the transport
session, area C) to equal the signed emitter, which closes the remaining replay
(same recipient, same deployment, same epoch) by a third party.

Exactly how it differs from the CIP text (CIP l.388):

| | CIP draft `v2` | Reference implementation `v3` |
| --- | --- | --- |
| Tag | `pubsub/link/v2` (14 bytes) | `pubsub/link/v3` (14 bytes) |
| Field 2 | — | `LP(deployment)`: the 28-byte script hash of the parameter output |
| Field 3 | `LP(id)` emitter key, 32 bytes | same |
| Field 4 | — | `LP(recipient)`: the addressee's identity key, 32 bytes |
| Field 5 | `action`, one byte, **values not given** | `action`: `0x00` Request, `0x01` Accepted, `0x02` Terminated, `0x03` Rejected |
| Field 6 | `LP(T)` | same |
| Field 7 | `e`, eight bytes | same, big-endian |
| Length | 99 bytes | 167 bytes |

The suffix is incremented because the CIP requires it: "Any change to what a
preimage covers, or to how it is encoded, MUST increment that suffix." (CIP
l.817.)

**Alternatives rejected.** Signing `v2` and relying on the transport session
alone (the CIP says the draft "MUST NOT be used as a deployment handshake",
l.382, and a signed handshake that is not self-contained is useless as later
evidence, N-036); transmitting recipient and deployment as fields (adds two
values that can only ever be compared with what the receiver already knows);
adding a per-message nonce (the only replays left after the three bindings are
by the emitter itself, which can always sign afresh).

**CIP rule.** "It authenticates the emitter, topic and epoch, but does not bind
the message to its intended recipient or deployment." (CIP l.382.) "A
transport-independent handshake must also authenticate the recipient and
deployment bindings described above; taking the emitter from signed bytes alone
is insufficient." (CIP l.392.) Deployment identity: "A node is configured with
the script hash of the parameter output itself: one value … that settles which
deployment the process has joined." (CIP l.641.)

### D10. The CIP handshake is its own message variant, `Message::Link`

**Decision.** The CIP profile's control messages travel as a new variant
`Message::Link(LinkMessage)` carrying emitter, action (with topic), epoch index
and signature. The prototype's three connection variants are untouched. A CIP
node drops the three prototype variants; a prototype node drops `Link`. The CIP
profile requires symmetric edges and no publisher seam (validated at
construction).

**Alternatives rejected.** Adding `epoch: Option<EpochIndex>` to
`PlainConnection` (an optional field whose presence depends on a profile held
elsewhere; 12 struct literals to edit; the prototype's `HandshakeKind` byte has
no CIP counterpart).

**CIP rule.** "Each topic uses bidirectional links … No separate relay tier or
publication-seeding link is required." (CIP l.315.) "The current draft signs
every handshake message with the emitter's node identity key" (CIP l.386).

### D11. Request checks run in the CIP's numbered order in the CIP profile

**Decision.** `handlers/link.rs` evaluates: (1) sender equals emitter, emitter
is not self, signature; (2) epoch index equals own; readiness; then the
existing acceptance seam, whose internal order is already (3) membership,
(4) already held, (5) gate, (6) cap; the crossing exemption is applied **inside
step 6** rather than ahead of step 3. Failures at 1, 2, 3, 5 are silent; a
failure at 6 that is not a crossing replies `Rejected`. Checks 1 and 2 also
apply to `Accepted`, `Rejected` and `Terminated`. A `Rejected` peer is
remembered for the epoch and not re-dialled.

**Alternatives rejected.** Reusing `symmetric::handle_request` as is (it
short-circuits a crossing ahead of membership and gate,
`symmetric.rs:87-92`, which the correspondence document already lists as a
departure, `docs/cip-correspondence.md:27`).

**CIP rule.** The six numbered checks and "A failure at 1, 2, 3 or 5 is dropped
without reply … A failure at 6 is answered with **Rejected**" (CIP l.398-405);
"A dialler that is rejected does not retry that peer within the epoch" (CIP
l.407).

### D12. Message checks: topic, authorisation at the snapshot, revocation at the tip, signature

**Decision.** The receive path in both profiles is: link gate and subscription
(implementation precondition, silent) → (1) topic registered → (2) authorised
by the snapshot policy → (3) not revoked at the confirmed tip → (4) signature →
duplicate suppression → (CIP only) the two-per-triple cap → record and forward.
Publication policy becomes an explicit `PublicationPolicy { Open,
Restricted(set) }`. An open topic authorises any key in the prototype profile
and only keys of registered nodes in the CIP profile. Revocation is one
predicate evaluated twice: a key is accepted iff it is authorised by the
snapshot policy **and** by the confirmed-tip policy, when a tip policy is
known. The tip policy arrives as `Event::TipPolicy`.

**Alternatives rejected.** A per-key revocation list (an open-to-restricted
switch revokes every registered node not on the new list; the list would be the
whole registry); checking revocation only in the shell (the order is normative
and belongs in `apply`).

**CIP rules.** The four numbered checks (CIP l.448-451) and "Authorisation is
read at the epoch's snapshot and revocation at the chain tip" (CIP l.453).
"**Open:** … The publisher key MUST match a node identity key recorded in the
node registry at the epoch's agreed snapshot. … **Restricted:** only the listed
publisher keys may publish. An empty list authorises nobody." (CIP l.566-567.)
"Removing a key from a restricted list, or changing the policy so that a
previously authorised key is no longer permitted, is a **revocation**. It takes
effect at the chain tip, once it is deep enough that a rollback will not
restore it" (CIP l.589).

### D13. The equivocation cap sits after duplicate suppression, CIP profile only

**Decision.** After the content-hash duplicate check and before recording, the
CIP profile consults a per-triple store (owned by area D): the first content
for a triple is accepted, a second distinct content is accepted and flagged as
a conflict, any further distinct content is dropped without entering the
duplicate cache. The prototype profile skips this step, so its state and cost
are unchanged.

**CIP rule.** "a node MUST NOT forward more than two messages with distinct
signed content for one triple, the pair being proof enough, and MUST drop
further ones" (CIP l.461).

### D14. Private selection randomness is derived from the identity secret and the epoch index

**Decision.** In the CIP profile the pick draw seed for topic `T` in epoch `e`
is `SHA-256(LP("pubsub-node/selection/v1") ‖ LP(secret) ‖ LP(self) ‖ e_be8 ‖ LP(T))`
with `secret = SHA-256(LP("pubsub-node/selection-secret/v1") ‖ LP(ed25519_seed))`.
It does not read η. It is stable across a restart within an epoch, so a
restarted node re-dials the same peers (which repair idempotently, check 4)
instead of spending fresh admissions on other peers.

**Alternatives rejected.** The operator flag `--selection-seed <u64>` (low
entropy, N-037); fresh OS randomness per process (a restart mid-epoch would
select a second set of peers).

**CIP rule.** "The randomness used for this pick MUST be private to the node,
unpredictable to others, and independent of other nodes' selection randomness.
It is not derived from *η*<sub>e</sub>." (CIP l.311.)

---

## 3. Exact Rust

### 3.1 Module and file layout

```
src/
  epoch.rs                    NEW  EpochIndex, EpochRandomness, EpochContext
  profile.rs                  NEW  Profile, CipProfile, DeploymentId, core-type adapters
  topic.rs                    CHG  TopicId gains the 32-byte representation
  message.rs                  CHG  MessagePayload::Opaque; Message::Link, LinkMessage, PlainLink
  peer.rs                     CHG  Ed25519/Bech32 constructors; Display rule 2
  event.rs                    CHG  Event::TipPolicy
  state.rs                    CHG  profile, epoch, registered_nodes, tip_policies, refused_dials
  state/handlers/link.rs      NEW  the CIP handshake handler
  state/handlers/mod.rs       CHG  reply builders go through NodeState::control_message
  strategies/edge.rs          CHG  EdgeDraw, edge_holds; internal nonce parameter becomes bytes
  strategies/rules.rs         NEW  BucketRule, PickRule, CapRule
  strategies/view.rs          CHG  epoch, profile, population()
  strategies/connection/selection.rs   CHG  rules, profile-aware draw seed
  strategies/acceptance/unified.rs     CHG  rules, edge_holds
  strategies/config.rs        CHG  NodeStrategies::cip, CipStrategyParams
  topic_registry/topic_entry.rs        CHG  PublicationPolicy, OpenRule
  crypto/ed25519.rs           NEW  Ed25519Signer, Ed25519Verifier, parse_public_key
  crypto/keyfile.rs           NEW  secret and public key files
  cip/mod.rs                  NEW  re-exports; module documentation = the byte tables of 3.5
  cip/lp.rs                   NEW  lp, lp_into
  cip/tags.rs                 NEW  the registry of domain tags
  cip/message.rs              NEW  preimage, hash, CBOR
  cip/gate.rs                 NEW  the hash-baseline gate
  cip/table2.rs               NEW  bucket table and small-topic rule
  cip/link.rs                 NEW  the v3 handshake preimage (and the v2 draft, test only)
  cip/topic_id.rs             NEW  topic identifier derivation
  cip/registration.rs         NEW  registration proof
  cip/bech32.rs               NEW  display form
tests/
  experiments_pin.rs          NEW  invariant EXP (feature `experiments`)
  cip_vectors.rs              NEW  every pinned vector through the public API
  cip_profile_core.rs         NEW  CIP-profile nodes over the in-memory network
```

`Cargo.toml` `[dependencies]` gains: `ed25519-dalek = "2"` (default features
`std`, `fast`, `zeroize`; `SigningKey` is `ZeroizeOnDrop` — confirmed),
`blake2 = "0.10"`, `minicbor = { version = "0.25", features = ["std"] }`,
`bech32 = "0.11"`, `hex = "0.4"`. All five are unconditional: the `cip` module
is always compiled so `cargo test` covers it without a feature flag (area E may
overrule; nothing here depends on the answer).

### 3.2 Shared core types

```rust
// src/epoch.rs
/// Index of a dissemination epoch (CIP `epoch_no`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EpochIndex(u64);

impl EpochIndex {
    pub const ZERO: Self = Self(0);
    #[must_use] pub const fn new(index: u64) -> Self;
    #[must_use] pub const fn get(self) -> u64;
    /// The eight big-endian bytes the link preimage and the pick seed consume.
    #[must_use] pub const fn to_be_bytes(self) -> [u8; 8];
    #[must_use] pub const fn checked_next(self) -> Option<Self>;
}
impl core::fmt::Display for EpochIndex { /* decimal */ }

/// The epoch randomness η: a byte string of 1..=64 bytes, stored inline.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct EpochRandomness { len: u8, bytes: [u8; EpochRandomness::MAX_LEN] } // tail zero-padded

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum EpochRandomnessError {
    #[error("epoch randomness must not be empty")]
    Empty,
    #[error("epoch randomness is {got} bytes; at most {max} are supported")]
    TooLong { got: usize, max: usize },
}

impl EpochRandomness {
    pub const MAX_LEN: usize = 64;
    /// The prototype profile's nonce: its eight little-endian bytes.
    #[must_use] pub fn from_nonce(nonce: u64) -> Self;
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EpochRandomnessError>;
    #[must_use] pub fn as_bytes(&self) -> &[u8];
    /// `Some(n)` iff the value is exactly eight bytes (the prototype form).
    #[must_use] pub fn as_nonce(&self) -> Option<u64>;
}
impl core::fmt::Debug for EpochRandomness { /* lowercase hex */ }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochContext { pub index: EpochIndex, pub randomness: EpochRandomness }

impl EpochContext {
    /// Index 0 with `EpochRandomness::from_nonce(nonce)`.
    #[must_use] pub fn prototype(nonce: u64) -> Self;
}
```

```rust
// src/topic.rs
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TopicId(Repr);

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum Repr { Name(String), Id([u8; 32]) }   // declaration order is the Ord order

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TopicIdError {
    #[error("topic id must not be empty")] Empty,                       // unchanged
    #[error("topic id must not contain a NUL byte")] ContainsNul,       // unchanged
    #[error("a topic identifier is 32 bytes; got {got}")] WrongIdLength { got: usize },
    #[error("a topic identifier is 64 hexadecimal characters")] InvalidHex,
}

impl TopicId {
    pub const ID_LEN: usize = 32;
    #[must_use] pub fn from_id(id: [u8; 32]) -> Self;
    pub fn from_id_slice(id: &[u8]) -> Result<Self, TopicIdError>;
    pub fn from_id_hex(hex: &str) -> Result<Self, TopicIdError>;       // lowercase or uppercase
    #[must_use] pub fn name(&self) -> Option<&str>;
    #[must_use] pub fn id(&self) -> Option<&[u8; 32]>;
    /// UTF-8 of a name; the 32 bytes of an identifier. What every encoder reads.
    #[must_use] pub fn as_bytes(&self) -> &[u8];
}
// FromStr, TryFrom<String>, Deserialize: unchanged, always produce Repr::Name.
// Display: Name -> the string (unchanged); Id -> 64 lowercase hex characters.
```

```rust
// src/message.rs (additions)
pub enum MessagePayload {
    Ping(u64),
    /// Application bytes, opaque to the protocol.
    Opaque(std::sync::Arc<[u8]>),
}
impl MessagePayload {
    /// The opaque byte string a CIP-profile preimage length-prefixes:
    /// `Opaque(b)` -> `b`; `Ping(n)` -> `0x00 ‖ n_be8` (nine bytes).
    #[must_use] pub fn opaque_bytes(&self) -> std::borrow::Cow<'_, [u8]>;
}
```

```rust
// src/profile.rs
/// Identifies a deployment: the script hash of its parameter output (CIP l.641).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeploymentId([u8; 28]);
impl DeploymentId {
    pub const LEN: usize = 28;
    #[must_use] pub const fn from_script_hash(hash: [u8; 28]) -> Self;
    pub fn from_hex(hex: &str) -> Result<Self, DeploymentIdError>;
    #[must_use] pub const fn as_bytes(&self) -> &[u8; 28];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CipProfile { pub deployment: DeploymentId }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Mock-compatible encodings; the experiments' profile.
    Prototype,
    /// The CIP's encodings and rules.
    Cip(CipProfile),
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum ProfileError {
    #[error("the CIP profile requires symmetric relay links")] RequiresSymmetricLinks,
    #[error("the CIP profile has no publisher links")] PublisherLinksUnsupported,
    #[error("the node identity is not a valid Ed25519 public key")] IdentityNotEd25519,
}

impl Profile {
    /// The bytes a publisher signs and the message hash is taken over.
    /// Prototype: `plain.signed_bytes()`, always `Some`.
    /// Cip: `cip::message::preimage`; `None` if the topic is not a 32-byte
    /// identifier or the publisher key is not 32 bytes.
    pub(crate) fn message_preimage(&self, plain: &PlainMessage) -> Option<Vec<u8>>;

    /// SHA-256 of the preimage, in both profiles.
    #[must_use] pub(crate) fn hash_preimage(preimage: &[u8]) -> MessageHash;

    /// `message_preimage` then `hash_preimage`.
    #[must_use] pub fn message_hash(&self, plain: &PlainMessage) -> Option<MessageHash>;

    /// Sign `plain` with `signer` under this profile. `None` as for `message_preimage`,
    /// or if `signer.public_key()` differs from `plain.publisher_id`.
    #[must_use] pub fn sign_message(&self, signer: &dyn Signer, plain: PlainMessage)
        -> Option<SignedMessage>;
}
```

### 3.3 Keys

```rust
// src/crypto/ed25519.rs
pub const PUBLIC_KEY_LEN: usize = 32;
pub const SEED_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Ed25519KeyError {
    #[error("an Ed25519 public key is 32 bytes; got {got}")] WrongLength { got: usize },
    #[error("the bytes do not encode a curve point")] NotOnCurve,
    #[error("the public key encoding is not canonical")] NonCanonical,
    #[error("the public key has small order")] SmallOrder,
}

/// Edge parser: the only way untrusted bytes become an identity or publisher key
/// in the CIP profile (registry datums, wire frames, key files, CLI arguments).
/// Implementation: `VerifyingKey::from_bytes` (NotOnCurve); then
/// `vk.to_edwards().compress().to_bytes() == *bytes` (NonCanonical); then
/// `!vk.is_weak()` (SmallOrder).
pub fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, Ed25519KeyError>;

/// Signs with an Ed25519 key held in memory; the seed is zeroised on drop.
pub struct Ed25519Signer { key: ed25519_dalek::SigningKey }

impl Ed25519Signer {
    /// A fresh key from the operating system's generator (`rand::rngs::OsRng`).
    #[must_use] pub fn generate() -> Self;
    #[must_use] pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self;
    #[must_use] pub fn public_key_bytes(&self) -> [u8; PUBLIC_KEY_LEN];
    /// SHA-256(LP("pubsub-node/selection-secret/v1") ‖ LP(seed)) — D14.
    #[must_use] pub fn selection_secret(&self) -> [u8; 32];
    pub(crate) fn seed(&self) -> [u8; SEED_LEN];           // key-file writer only
}
impl core::fmt::Debug for Ed25519Signer { /* "Ed25519Signer([REDACTED])" */ }
impl Signer for Ed25519Signer {
    fn public_key(&self) -> PublicKey;            // the 32 raw bytes
    fn sign(&self, msg: &[u8]) -> Signature;      // the 64 raw bytes, RFC 8032 deterministic
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Ed25519Verifier;
impl Verifier for Ed25519Verifier {
    /// `Err(VerifyError::Invalid)` unless: `parse_public_key(key)` succeeds,
    /// `sig` is 64 bytes, and `verify_strict(msg, sig)` succeeds.
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError>;
}
```

```rust
// src/crypto/keyfile.rs   (shell-side: performs file I/O; never called from `apply`)
pub const SECRET_HRP: &str = "pubsub_sk";

#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error("cannot access key file {path}: {source}")]
    Io { path: std::path::PathBuf, #[source] source: std::io::Error },
    #[error("key file {path} already exists; refusing to overwrite it")]
    Exists { path: std::path::PathBuf },
    #[error("key file {path} is readable by group or other (mode {mode:o}); restrict it to 0600")]
    Permissions { path: std::path::PathBuf, mode: u32 },
    #[error("key file {path} is not a valid key: {source}")]
    Encoding { path: std::path::PathBuf, #[source] source: crate::cip::bech32::Bech32Error },
}

/// Writes `pubsub_sk1…\n`. Uses `OpenOptions::create_new(true)` and, on Unix,
/// `.mode(0o600)`.
pub fn write_new_secret(path: &Path, signer: &Ed25519Signer) -> Result<(), KeyFileError>;
/// On Unix refuses a file whose mode has any of `0o077` set. Accepts one
/// trailing `\n` or `\r\n`. Bech32 (not Bech32m), prefix `pubsub_sk`, 32-byte payload.
pub fn read_secret(path: &Path) -> Result<Ed25519Signer, KeyFileError>;
/// Writes `pubsub1…\n` (mode 0644).
pub fn write_public(path: &Path, key: &PublicKey) -> Result<(), KeyFileError>;
pub fn read_public(path: &Path) -> Result<PublicKey, KeyFileError>;
```

```rust
// src/peer.rs (additions)
impl PeerId {
    /// Parse-at-the-edge constructor for the CIP profile.
    pub fn from_ed25519(bytes: &[u8]) -> Result<Self, Ed25519KeyError>;
    pub fn from_bech32(text: &str) -> Result<Self, crate::cip::bech32::Bech32Error>;
    #[must_use] pub fn ed25519_bytes(&self) -> Option<&[u8; 32]>;   // Some iff the key is 32 bytes
}
// Display, in this order:
//   1. (unchanged) if the key ends in b"_public" and the prefix is UTF-8: the alias
//   2. (new) if the key is exactly 32 bytes: Bech32 under "pubsub"
//   3. (unchanged) lowercase hex
```

`PublicKey` gains `#[must_use] pub fn ed25519_bytes(&self) -> Option<&[u8; 32]>`
and `#[must_use] pub fn to_bech32(&self) -> Option<String>`. Its `Display`
stays hex.

### 3.4 The `cip` module

```rust
// src/cip/lp.rs
/// LP(x): four-byte big-endian length, then the bytes. Panics only if `x` is
/// longer than u32::MAX bytes, which no caller can reach (all inputs are bounded).
pub fn lp_into(out: &mut Vec<u8>, x: &[u8]);

// src/cip/tags.rs — the registry of domain tags. No tag may be added elsewhere.
pub const MESSAGE_V1:  &[u8] = b"pubsub/message/v1";     // 17 bytes, CIP l.440
pub const GATE_RELAY_V1: &[u8] = b"pubsub/gate/relay/v1"; // 20 bytes, CIP l.261
pub const LINK_V3:     &[u8] = b"pubsub/link/v3";         // 14 bytes, D9
pub const REGISTER_V1: &[u8] = b"pubsub/register/v1";     // 18 bytes, CIP l.534
pub const TOPIC_V1:    &[u8] = b"pubsub/topic/v1";        // 15 bytes, CIP l.619
pub const SESSION_V1:  &[u8] = b"pubsub/session/v1";      // reserved for area C
#[cfg(test)] pub const LINK_V2_DRAFT: &[u8] = b"pubsub/link/v2"; // CIP draft; never signed
// Implementation-private tags (not protocol; never leave the node):
pub(crate) const SELECTION_SECRET_V1: &[u8] = b"pubsub-node/selection-secret/v1";
pub(crate) const SELECTION_DRAW_V1:   &[u8] = b"pubsub-node/selection/v1";
```

```rust
// src/cip/message.rs
pub const MAX_PAYLOAD_LEN: usize = 65_536;       // reference-implementation limit, gap G10
pub const MAX_ENCODED_LEN: usize = 65_728;       // 1 + 3*34 + 9 + 9 + (5 + 65_536) + 66
pub const ZERO_PARENT: [u8; 32] = [0; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageFields<'a> {
    pub topic: &'a [u8; 32],
    pub publisher: &'a [u8; 32],
    pub parent: &'a [u8; 32],          // ZERO_PARENT if first
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub payload: &'a [u8],
}

#[must_use] pub fn preimage(fields: &MessageFields<'_>) -> Vec<u8>;       // 145 + payload bytes
#[must_use] pub fn hash(fields: &MessageFields<'_>) -> [u8; 32];          // SHA-256(preimage)
#[must_use] pub fn encode_cbor(fields: &MessageFields<'_>, signature: &[u8; 64]) -> Vec<u8>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedMessage {
    pub topic: [u8; 32], pub publisher: [u8; 32], pub parent: [u8; 32],
    pub sequence: u64, pub timestamp_ms: u64, pub payload: Vec<u8>, pub signature: [u8; 64],
}
impl DecodedMessage { #[must_use] pub fn fields(&self) -> MessageFields<'_>; }

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum MessageDecodeError {
    #[error("not a well-formed message encoding")] Malformed,
    #[error("payload is {got} bytes; the limit is {max}")] PayloadTooLarge { got: usize, max: usize },
    #[error("the encoding is not in deterministic form")] NotDeterministic,
}
pub fn decode_cbor(bytes: &[u8]) -> Result<DecodedMessage, MessageDecodeError>;
```

`decode_cbor` rules, in order: input longer than `MAX_ENCODED_LEN` → `Malformed`;
`Decoder::array()` must return `Some(7)` (an indefinite-length array returns
`None` → `Malformed`); three `bytes()` of exactly 32; two `u64()`; `bytes()` of
at most `MAX_PAYLOAD_LEN`; `bytes()` of exactly 64; `Decoder::position()` must
equal the input length; finally `encode_cbor(decoded) == bytes`, else
`NotDeterministic`. The last comparison is needed because minicbor accepts
non-shortest integers (confirmed: `19 00 2a` decodes as 42) and it rejects
every other non-canonical form in one step. It does **not** check that the
publisher bytes are a curve point: the authorisation check rejects unknown
keys and the verifier rejects invalid ones.

```rust
// src/cip/gate.rs
/// P = LP(tag) ‖ LP(eta) ‖ LP(topic) ‖ LP(min(a,b)) ‖ LP(max(a,b)); 136 + eta bytes.
#[must_use] pub fn preimage(tag: &[u8], eta: &[u8], topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> Vec<u8>;
/// trunc64(SHA-256(P)): the first eight digest bytes as a big-endian u64, under GATE_RELAY_V1.
#[must_use] pub fn draw(eta: &[u8], topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> u64;
/// `buckets <= 1` -> true; otherwise `draw % buckets == 0`.
#[must_use] pub fn holds(eta: &[u8], topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32], buckets: u64) -> bool;
```

```rust
// src/cip/table2.rs   (CIP Table 2, l.286-297)
/// (largest N_T in the band, B). Above the last band B is 512.
pub const BANDS: [(usize, usize); 9] = [
    (40, 1), (80, 2), (160, 4), (320, 8), (640, 16),
    (1_293, 32), (2_703, 64), (5_666, 128), (11_880, 256),
];
pub const TOP_BUCKET_COUNT: usize = 512;
pub const CANDIDATE_PICK_COUNT: usize = 10;
/// With the gate off, a topic with at most this many peers is made complete.
pub const SMALL_TOPIC_COMPLETE_PEERS: usize = 10;

/// `n_t` counts every active snapshot entry listing the topic, the evaluating
/// node included. `n_t <= 40` (including 0 and 1, which have no row) -> 1.
#[must_use] pub const fn bucket_count(n_t: usize) -> usize;
/// Gate off and `n_t - 1 <= SMALL_TOPIC_COMPLETE_PEERS` -> `n_t - 1` (all peers); else `k`.
#[must_use] pub const fn effective_pick_count(k: usize, n_t: usize) -> usize;
/// Gate off -> `max(c, n_t - 1)`; else `c`.
#[must_use] pub const fn effective_cap(c: usize, n_t: usize) -> usize;
```

```rust
// src/cip/link.rs
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Action { Request = 0x00, Accepted = 0x01, Terminated = 0x02, Rejected = 0x03 }
impl Action { pub const fn from_byte(byte: u8) -> Option<Self>; pub const fn byte(self) -> u8; }

/// The 167 bytes of D9.
#[must_use]
pub fn preimage_v3(
    deployment: &[u8; 28], emitter: &[u8; 32], recipient: &[u8; 32],
    action: Action, topic: &[u8; 32], epoch: u64,
) -> Vec<u8>;

/// The CIP's incomplete draft (99 bytes). Test-only: pins how v3 differs.
#[cfg(test)]
pub(crate) fn preimage_v2_draft(emitter: &[u8; 32], action: Action, topic: &[u8; 32], epoch: u64) -> Vec<u8>;
```

```rust
// src/cip/topic_id.rs
/// An ordinary spending input. Field order is the CIP's sort order (l.617).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OutputRef { pub tx_id: [u8; 32], pub index: u32 }

/// BLAKE2b-256(LP("pubsub/topic/v1") ‖ tx_id ‖ uint32be(index)); a 55-byte preimage.
#[must_use] pub fn derive(seed: &OutputRef) -> [u8; 32];
/// Selects the smallest input in the CIP order; `None` for an empty slice.
#[must_use] pub fn derive_from_inputs(inputs: &[OutputRef]) -> Option<[u8; 32]>;

// src/cip/registration.rs
/// LP("pubsub/register/v1") ‖ LP(id) ‖ LP(op); 90 bytes. `operator` is the raw
/// 28-byte credential hash (gap G15).
#[must_use] pub fn proof_preimage(node_id: &[u8; 32], operator: &[u8; 28]) -> Vec<u8>;
/// `None` if the signer's key is not 32 bytes.
#[must_use] pub fn sign_proof(signer: &dyn Signer, operator: &[u8; 28]) -> Option<[u8; 64]>;
#[must_use] pub fn verify_proof(verifier: &dyn Verifier, node_id: &[u8; 32], operator: &[u8; 28], proof: &[u8]) -> bool;

// src/cip/bech32.rs
pub const NODE_HRP: &str = "pubsub";
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Bech32Error {
    #[error("not a valid Bech32 string")] Invalid,
    #[error("expected prefix '{expected}', found '{found}'")] WrongPrefix { expected: &'static str, found: String },
    #[error("expected {expected} bytes of data, found {found}")] WrongLength { expected: usize, found: usize },
    #[error(transparent)] Key(#[from] crate::crypto::ed25519::Ed25519KeyError),
}
#[must_use] pub fn encode(hrp: &'static str, data: &[u8]) -> String;      // bech32::encode::<Bech32>
/// Uses `CheckedHrpstring::new::<Bech32>` so a Bech32m string is rejected (confirmed).
pub fn decode(expected_hrp: &'static str, text: &str) -> Result<Vec<u8>, Bech32Error>;
#[must_use] pub fn encode_public_key(key: &[u8; 32]) -> String;
pub fn decode_public_key(text: &str) -> Result<[u8; 32], Bech32Error>;
```

### 3.5 Byte layouts and vectors

All lengths in bytes.

**Message preimage** (CIP l.440). Total `145 + |payload|`.

| Offset | Size | Content |
| ---: | ---: | --- |
| 0 | 4 | `00 00 00 11` |
| 4 | 17 | `pubsub/message/v1` |
| 21 | 4 | `00 00 00 20` |
| 25 | 32 | topic |
| 57 | 4 | `00 00 00 20` |
| 61 | 32 | publisher key |
| 93 | 32 | parent hash (zero if first) |
| 125 | 8 | sequence, big-endian |
| 133 | 8 | timestamp in milliseconds, big-endian |
| 141 | 4 | payload length, big-endian |
| 145 | n | payload |

Message hash = SHA-256 of these bytes (CIP l.444).

**Message CBOR** (CIP l.427-435), deterministic form: `87` (array of 7);
`58 20` + topic; `58 20` + publisher; `58 20` + parent; sequence and timestamp
as shortest-form unsigned integers; payload as a definite-length byte string;
`58 40` + signature.

Pinned vectors for the CIP's field values (`docs/cip/message-encoding-vector.md`):

- preimage: the seven lines of that file, 150 bytes — reproduced.
- hash `4f2a4f658e6a08030a0cdaa5232e581d7948383257c7ab049e4e6932ac35906c` — reproduced.
- The vector's publisher key `d75a9801…511a` is the public key of RFC 8032
  test 1 (seed `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`),
  so a signature can be pinned. **[computed]** signature:
  `aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309`
- **[computed]** CBOR, 186 bytes:
  `875820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a5820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f182a1b0000018bcfe5687b4568656c6c6f5840aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309`

**Gate preimage** (CIP l.255). Total `136 + |η|`.

| Size | Content |
| ---: | --- |
| 4 + 20 | `00 00 00 14` `pubsub/gate/relay/v1` |
| 4 + η | LP(η) |
| 4 + 32 | LP(T) |
| 4 + 32 | LP(smaller key by raw bytes) |
| 4 + 32 | LP(larger key by raw bytes) |

`draw` = digest bytes 0..8 as big-endian `u64`; the pair passes iff
`draw mod B = 0`.

**[computed]** vector: η = `a0 a1 … bf` (32 bytes), T = `00 01 … 1f`,
a = RFC 8032 test 1 key (`d75a…511a`), b = RFC 8032 test 2 key
(`3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c`). Sorted,
b comes first. Preimage (168 bytes):
`000000147075627375622f676174652f72656c61792f763100000020a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`.
Digest `675ba3a2260c7f2a139c6ec94b1e0b1c97a0753c2c70ebeecb86e78f6798eef1`;
`draw = 0x675ba3a2260c7f2a`. Passes for B = 1 and 2; fails for 4 through 512.
A second vector that passes at every Table 2 value: same T, a, b with
η = 31 zero bytes then `36`; digest
`a57b5c23f5bcb600f3c99c0b6184f9e50bfbe6ee5f2a47c1e8fc6985db5a0e2d`
(`draw = 0xa57b5c23f5bcb600`, low nine bits zero).

**Link preimage v3** (D9). Total 167.

| Offset | Size | Content |
| ---: | ---: | --- |
| 0 | 4 + 14 | `00 00 00 0e` `pubsub/link/v3` |
| 18 | 4 + 28 | `00 00 00 1c` deployment |
| 50 | 4 + 32 | `00 00 00 20` emitter key |
| 86 | 4 + 32 | `00 00 00 20` recipient key |
| 122 | 1 | action |
| 123 | 4 + 32 | `00 00 00 20` topic |
| 159 | 8 | epoch index, big-endian |

**[computed]** vector: deployment = `c0 c1 … db`, emitter = test 1 key,
recipient = test 2 key, action = `00`, T = `00 … 1f`, e = 7:
`0000000e7075627375622f6c696e6b2f76330000001cc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c0000000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000000000007`;
signature by the test 1 key:
`a5f868aaa85405ee9f1f48a5bdcc263bc2b9568c89793a8c66f9fb848100aac25ac99af8d69a736c03631db1afc6e67a3278fc9c5f3aa492c979b16ff35bf60a`.

**Registration proof preimage** (CIP l.534). Total 90:
`00 00 00 12` `pubsub/register/v1` ‖ `00 00 00 20` id ‖ `00 00 00 1c` op.
**[computed]** vector: id = test 1 key, op = `e0 e1 … fb`:
`000000127075627375622f72656769737465722f763100000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0000001ce0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb`;
signature
`ceabc60d953f93a083c4ee2a7c2ac79d365c273dbac6e23df88da8017315920eaef7108d60678f12eaf6b94942148cab8b3dca6e6cbd09f7feedde01d35d1006`.

**Topic identifier** (CIP l.619): BLAKE2b with a 32-byte digest over
`00 00 00 0f` `pubsub/topic/v1` ‖ tx_id (32) ‖ index (4, big-endian). The CIP's
vector (tx_id = 31 zero bytes then `01`, index 0) gives
`852f36c8c08fd0013031bbb81b7bd5ac397393cd784556adf54c506cad41d37a` — reproduced.

**Bech32** **[computed]**: test 1 public key →
`pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7`
(65 characters); test 1 seed under `pubsub_sk` →
`pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt74`.

**Prototype payload tag for `Opaque`**: `0x01 ‖ bytes` inside the existing
length-prefixed payload field of `PlainMessage::signed_bytes`.

**CIP-profile pick seed** (private, D14):
`SHA-256(LP("pubsub-node/selection/v1") ‖ LP(secret) ‖ LP(self key) ‖ e_be8 ‖ LP(T))`.

### 3.6 New `Message`, `Event` and state

```rust
// src/message.rs
pub enum Message {
    Dissemination(SignedMessage),
    RelayConnection(ConnectionMessage),
    PublisherConnection(ConnectionMessage),
    SymmetricConnection(ConnectionMessage),
    /// The CIP profile's signed link-handshake message.
    Link(LinkMessage),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkMessage { pub plain: PlainLink, pub signature: Signature }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlainLink {
    pub emitter: PeerId,
    pub action: ConnectionAction,      // carries the topic, as today
    pub epoch: EpochIndex,
}
impl PlainLink {
    /// `cip::link::preimage_v3`. `None` unless emitter and recipient are 32-byte
    /// keys and the topic is a 32-byte identifier.
    #[must_use]
    pub fn signed_bytes(&self, deployment: &DeploymentId, recipient: &PeerId) -> Option<Vec<u8>>;
}
```

`Message::connection_parts` (`message.rs:118-125`) returns `None` for `Link`.

```rust
// src/event.rs
pub enum Event {
    /* existing variants unchanged, including Epoch { nonce: u64 } */
    /// The publication policy of `topic` at the confirmed chain tip, when it
    /// differs from the epoch snapshot's; `None` withdraws a previous report.
    TipPolicy { topic: TopicId, policy: Option<PublicationPolicy> },
}
```

No new `Effect` variant is needed by this area.

```rust
// src/topic_registry/topic_entry.rs
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicationPolicy {
    Open,
    /// An empty set authorises nobody.
    Restricted(BTreeSet<PublicKey>),
}
#[derive(Clone, Copy, Debug)]
pub enum OpenRule<'a> {
    /// Prototype: an open topic accepts any key.
    AnyKey,
    /// CIP: an open topic accepts the identity keys of registered nodes.
    RegisteredNodes(&'a BTreeSet<PublicKey>),
}
impl PublicationPolicy {
    #[must_use] pub fn authorises(&self, key: &PublicKey, open: OpenRule<'_>) -> bool;
}
pub(crate) struct TopicEntry { policy: PublicationPolicy }
impl TopicEntry {
    pub(crate) fn from_policy(policy: PublicationPolicy) -> Self;
    pub(crate) fn policy(&self) -> &PublicationPolicy;
    // Existing API kept with existing behaviour (empty set <=> Open):
    pub(crate) fn from_publishers(publishers: BTreeSet<PublicKey>) -> Self;
    pub(crate) fn is_open(&self) -> bool;
    pub(crate) fn apply_publishers_diff(&mut self, added: BTreeSet<PublicKey>, removed: &BTreeSet<PublicKey>);
}
```

`NodeState` (`src/state.rs:51-145`) field changes:

```rust
epoch: EpochContext,                                   // replaces epoch_nonce: u64
profile: Profile,                                      // Prototype from `new`
registered_nodes: Arc<BTreeSet<PublicKey>>,            // identity keys of the snapshot; empty in Prototype
tip_policies: BTreeMap<TopicId, PublicationPolicy>,    // revocation hook; empty unless TipPolicy arrives
refused_dials: BTreeSet<(TopicId, PeerId)>,            // peers that replied Rejected this epoch (CIP only)
```

```rust
impl NodeState {
    /// Select the profile. For `Cip`: requires `symmetric_edges`, no publisher
    /// strategies, and a 32-byte `self_id`.
    pub(crate) fn with_profile(self, profile: Profile) -> Result<Self, ProfileError>;

    /// A signed control message for `to`. Prototype: today's `signed_connection`
    /// under `kind`. Cip: a `Message::Link` at `self.epoch.index`, signed over the
    /// v3 preimage with `to` as recipient; `kind` is ignored. `None` only if a
    /// CIP preimage cannot be built (non-32-byte key or named topic).
    fn control_message(&self, to: &PeerId, kind: HandshakeKind, action: ConnectionAction) -> Option<Message>;

    /// Hook for area B's snapshot installation.
    pub(crate) fn set_registered_nodes(&mut self, nodes: Arc<BTreeSet<PublicKey>>);
    /// Hook for area B's epoch transition: forgets refusals and tip policies.
    pub(crate) fn clear_epoch_scoped_hooks(&mut self);
}
```

```rust
// src/strategies/view.rs
pub struct NodeView<'a> {
    /* subscriptions, self_id, candidates, upstream, downstream, admitted_counts: unchanged */
    pub epoch: EpochContext,           // replaces `pub epoch_nonce: u64`
    pub(crate) profile: Profile,
}
impl<'a> NodeView<'a> {
    /// N_T: the size of the stored membership set, this node included (ADR 0038).
    #[must_use] pub fn population(&self, topic: &TopicId) -> usize;
}
```

```rust
// src/strategies/edge.rs
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EdgeDraw { Relay, Publisher, SymmetricPair, SymmetricOrdered }
impl EdgeDraw {
    pub(crate) const fn select(kind: LinkKind, symmetric: bool, ordered: bool) -> Self;
}
/// The one gate entry point for both seams.
/// Prototype: the existing predicate for `draw` over `epoch.randomness.as_bytes()`.
/// Cip: `draw` must be `SymmetricPair`, the topic a 32-byte identifier and both
/// keys 32 bytes, else `false`; then `cip::gate::holds`.
pub(crate) fn edge_holds(
    profile: Profile, draw: EdgeDraw, epoch: &EpochContext,
    topic: &TopicId, requester: &PeerId, candidate: &PeerId, buckets: usize,
) -> bool;
// The public `is_valid_edge`, `is_valid_edge_publisher`, `is_valid_edge_sym`,
// `is_valid_edge_sym_ordered` keep their `nonce: u64` signatures and call the
// private body with `&nonce.to_le_bytes()`.
```

```rust
// src/strategies/rules.rs
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BucketRule { Fixed(Option<usize>), CipTable2 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PickRule { Fixed(Option<usize>), CipSmallTopic { k: usize } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapRule { Fixed(Option<usize>), CipSmallTopic { c: usize } }
impl BucketRule { pub(crate) fn resolve(self, population: usize) -> Option<usize>; }
impl PickRule   { pub(crate) fn resolve(self, population: usize) -> Option<usize>; }
impl CapRule    { pub(crate) fn resolve(self, population: usize) -> Option<usize>; }
// Fixed(x).resolve(_) == x. CipTable2 -> Some(table2::bucket_count(n)).
// CipSmallTopic{k} -> Some(table2::effective_pick_count(k, n)); {c} -> Some(table2::effective_cap(c, n)).

// Selection:          with_bucket_rule(BucketRule), with_pick_rule(PickRule)
// UnifiedAcceptance:  with_bucket_rule(BucketRule), with_cap_rule(CapRule)
// The existing with_bucket_count / with_pick_count / with_gate / with_accept_cap
// set the Fixed variants. SelectionParams and AcceptanceParams are unchanged.

// src/strategies/config.rs
#[derive(Clone, Debug)]
pub struct CipStrategyParams {
    pub self_id: PeerId,
    pub pick_count: usize,             // k, configured (CIP l.281); must be >= 1
    pub admission_budget: usize,       // C, configured
    pub selection_secret: [u8; 32],    // Ed25519Signer::selection_secret()
}
impl NodeStrategies {
    /// The CIP profile's seams: symmetric relay selection and acceptance with
    /// Table 2 buckets and the small-topic rule; no publisher seam.
    pub fn cip(params: CipStrategyParams) -> Result<Self, StrategyConfigError>;
}
```

`Node` (`src/node.rs:128`): `Node::new` is unchanged and delegates to a new
`Node::new_with_profile(profile: Profile, /* the same nine parameters */)`,
which calls `NodeState::new(..).with_profile(profile)` and maps `ProfileError`
into a new `NodeError::Profile(ProfileError)` variant.

### 3.7 Control flow in the CIP profile

Handshake (`src/state/handlers/link.rs`; drop causes are log tags, never a test surface):

```
handle(state, from, LinkMessage { plain, signature }):
  Profile::Cip(cip) = state.profile            else drop "link_vocabulary_disabled"
  1a plain.emitter == from                     else drop "emitter_not_sender"
  1b plain.emitter != state.self_id            else drop "self_emitter"
  1c verify(plain.emitter, plain.signed_bytes(&cip.deployment, &state.self_id), signature)
                                               else drop "invalid_signature"
  2  plain.epoch == state.epoch.index          else drop "epoch_mismatch"
  match plain.action:
    Request{topic}    -> request(state, plain.emitter, topic)
    Accepted{topic}   -> symmetric::handle_accepted(state, &emitter, &topic)      (unchanged logic)
    Terminated{topic} -> remove_terminated(state, &emitter, &topic, LinkKind::Relay)
    Rejected{topic}   -> if drop_rejected_dial(upstream, key) { refused_dials.insert((topic, emitter)) }
                         else log "unsolicited_reject"

request(state, emitter, topic):
  gate_synced(state, ..)                       else drop "not_synced"   (readiness; area B adds degraded mode)
  crossing  = upstream[key] == AwaitingAccept
  admission = acceptance_strategy.admit(&emitter, &topic, &view)   // 3 membership, 4 held, 5 gate, 6 cap
  match (admission, crossing):
    (RejectMembership | RejectIllegitimate, _) -> silent drop                       // 3, 5
    (Accept, false)            -> first insertion into downstream spends one admission;
                                  insert both halves Active; reply Accepted          // 4 (no spend) or 6
    (Accept, true)
    | (RejectOverCapacity, true) -> insert both halves Active; reply Accepted; spend nothing   // 6, crossing
    (RejectOverCapacity, false)  -> reply Rejected                                   // 6
```

In the same snapshot a crossing implies the node itself found the pair
member-valid and gate-valid when it dialled, so applying 3 and 5 to a crossing
changes no outcome; it only makes the order the CIP's.

`handle_message_received` (`state.rs:855-868`) gains
`Message::Link(link) => handlers::link::handle(state, from, link)`. In the CIP
profile the three prototype connection variants are dropped
(`"prototype_vocabulary_disabled"`) before their handlers run; in the prototype
profile nothing changes for them.

`handle_heartbeat` (`state.rs:487-558`): requests are built with
`control_message`; in the CIP profile a `(topic, peer)` in `refused_dials` is
skipped.

Message path (`validate_dissemination`, `state.rs:878-908`, used by both
receive and publish):

```
0  (receive only) an Active upstream link from `from` on the topic     else "not_connected"
0' topic in subscriptions                                             else "topic_not_subscribed"
1  entry = registered_topics[topic]                                   else "topic_not_registered"
2  entry.policy().authorises(key, open_rule)                          else "publisher_not_authorized"
3  tip_policies.get(topic).map_or(true, |tip| tip.authorises(key, open_rule))
                                                                      else "publisher_revoked"
4  preimage = profile.message_preimage(plain)                         else "malformed_for_profile"
   verifier.verify(key, preimage, signature)                          else "invalid_signature" (+ sever, receive only)
5  hash = Profile::hash_preimage(preimage); hash in seen              -> "duplicate"
6  (CIP only) triple verdict (area D): Excess                         -> "equivocation_excess"
7  seen.insert(hash); record; fan out
```

`open_rule` is `AnyKey` for `Prototype` and
`RegisteredNodes(&state.registered_nodes)` for `Cip`. Step 3 is vacuous while
`tip_policies` is empty, which it always is in the prototype profile. The
preimage is built once and used for both the signature and the hash (today it
is built twice, `state.rs:1080` and `crypto/mod.rs:150`; the value is the
same).

---

## 4. Changes to existing files

| File | Item | Change |
| --- | --- | --- |
| `Cargo.toml` | `[dependencies]` | add the five crates of 3.1 |
| `src/lib.rs` | modules, re-exports | `pub mod cip; mod epoch; mod profile;` re-export `EpochIndex`, `EpochRandomness`, `EpochContext`, `Profile`, `CipProfile`, `DeploymentId`, `ProfileError`, `LinkMessage`, `PlainLink`, `PublicationPolicy`, `OpenRule`, `BucketRule`, `PickRule`, `CapRule`, `CipStrategyParams`, `crypto::ed25519::*`, `crypto::keyfile` |
| `src/topic.rs` | `TopicId`, `TopicIdError` | two representations; `as_str` removed; `name`, `id`, `as_bytes`, `from_id*` added |
| `src/message.rs` | `PlainMessage::signed_bytes` (l.219-240) | `self.topic.as_str().as_bytes()` → `self.topic.as_bytes()`; new `Opaque` arm writing `0x01 ‖ bytes` |
| `src/message.rs` | `PlainConnection::signed_bytes` (l.336-350) | `topic.as_str().as_bytes()` → `topic.as_bytes()` |
| `src/message.rs` | `MessagePayload`, `Message`, new `LinkMessage`, `PlainLink` | as 3.2, 3.6 |
| `src/crypto/mod.rs` | module list; `PublicKey` | `pub mod ed25519; pub mod keyfile;` two accessors on `PublicKey`. `MessageHash::of` unchanged |
| `src/peer.rs` | `PeerId` | constructors of 3.3; `Display` rule 2 |
| `src/event.rs` | `Event` | `TipPolicy` |
| `src/strategies/edge.rs` | `is_valid_edge_in` (l.144-174) | parameter `nonce: u64` → `randomness: &[u8]`; l.165 `extend_from_slice(randomness)`; l.166 `topic.as_bytes()`; add `EdgeDraw`, `edge_holds` |
| `src/strategies/connection/selection.rs` | `topic_seed` (l.157-169), `gate_admits` (l.173-190), `expected_links` (l.194-232), fields | rules replace the two `Option<usize>` fields; `gate_admits` calls `edge_holds`; `topic_seed` takes `(Profile, &EpochContext, &TopicId)` and keeps today's bytes for `Prototype` |
| `src/strategies/acceptance/unified.rs` | `admit` (l.131-194), fields | rules; the four-way predicate selection becomes one `edge_holds` call |
| `src/strategies/view.rs` | `NodeView` | `epoch`, `profile`, `population` |
| `src/strategies/test_support.rs` | `view*` builders (l.73-140) | build `EpochContext::prototype(nonce)` and `Profile::Prototype` |
| `src/strategies/config.rs` | `NodeStrategies` | `cip`, `CipStrategyParams` |
| `src/topic_registry/topic_entry.rs` | `TopicEntry` | explicit policy; `is_publisher_authorized(key)` becomes `policy().authorises(key, rule)` at its one call site (`state.rs:903`) |
| `src/state.rs` | `NodeState` fields, `new` (l.155-185), `view` (l.189-199) | as 3.6; `new` sets `epoch: EpochContext::prototype(genesis)`, `profile: Prototype` |
| `src/state.rs` | `epoch_nonce()` accessor (l.399-401, feature `experiments`) | returns `self.epoch.randomness.as_nonce()`; `src/experiments/population.rs:241` unwraps with `expect` (prototype by construction) |
| `src/state.rs` | `apply` (l.454-465) | arm for `TipPolicy` |
| `src/state.rs` | `handle_epoch` (l.584-589) | `state.epoch.randomness = EpochRandomness::from_nonce(nonce)`; budget clear unchanged; index untouched |
| `src/state.rs` | `signed_connection` (l.594-606), `handle_heartbeat`, `handle_shutdown` (l.617-651) | callers use `control_message` |
| `src/state.rs` | `validate_dissemination`, `record_and_fanout`, `handle_publish`, `handle_dissemination` | as 3.7; `record_and_fanout` receives the hash |
| `src/state/handlers/mod.rs` | `accepted_reply`, `reject_over_capacity` | use `control_message`; `pub(super) mod link;` |
| `src/state/handlers/symmetric.rs` | `handle_accepted`, `handle_rejected` | visibility `pub(super)` for reuse by `link.rs` |
| `src/node.rs` | `Node::new` (l.128) | delegates to `new_with_profile` |
| `src/error.rs` | `NodeError` | `Profile(ProfileError)` |
| tests | `src/topic.rs:104`, `src/state/tests/mod.rs:101, 242`, `src/state/tests/apply_basics.rs:200`, `src/topic_registry/in_memory.rs:404` | `as_str()` → `name()` or plain `Ord` |
| `docs/cip-correspondence.md`, `docs/architecture-overview.md`, `specs/IMPLEMENTATION_NOTES.md` | prose | profile paragraph; rows for steps 2 and 3; N-004, N-009, N-013, N-016, N-037 marked resolved for the CIP profile |

### 4.1 Why the prototype profile's bytes and experiment results are unaffected

Argued per channel of section 1.1.

1. **Message preimage and hash.** `PlainMessage::signed_bytes` and
   `MessageHash::of` remain the functions the driver calls
   (`driver.rs:350, 406, 464`). The only edits inside `signed_bytes` are
   `as_str().as_bytes()` → `as_bytes()`, which returns the same slice for a
   named topic, and a new match arm that no experiment constructs. The core
   calls `Profile::Prototype.message_preimage`, defined as `signed_bytes()`.
2. **Handshake preimage and signature.** `PlainConnection::signed_bytes` gets
   the same one-token edit. `control_message` in `Prototype` is today's
   `signed_connection` body. The mock signer is untouched.
3. **Gates and pick draw.** The private gate body writes
   `randomness.as_bytes()` where it wrote `nonce.to_le_bytes()`;
   `EpochRandomness::from_nonce(n).as_bytes() == n.to_le_bytes()` by
   definition. The public `u64` wrappers pass those same eight bytes. The
   little-endian reduction (l.172-173) and the four tags are not edited.
   `topic_seed` likewise. `BucketRule::Fixed(x).resolve(_) == x`, so the
   branches in `expected_links` and `admit` see the same `Option<usize>`.
4. **`PeerId` order and display.** `PublicKey`'s `Ord` is untouched. The new
   `Display` rule applies only to keys of exactly 32 bytes that fail the alias
   rule, which is evaluated first as today. A generated mock key is 39 bytes
   (`mock.rs:81-87` plus the seven-byte suffix). An alias key of 32 bytes (a
   25-byte alias) still matches the alias rule first.
5. **`TopicId` order.** Derived `Ord` on `Repr::Name(String)` is `String`'s
   order; no experiment constructs an `Id`.
6. **Order of checks and writes.** Prototype nodes never receive `Link` and
   never take the `Cip` branches. `tip_policies` and `refused_dials` stay
   empty; `OpenRule::AnyKey` reproduces `is_open() || contains`. The
   equivocation step is CIP-only. No random draw is added to any path.

All experiment populations are built through `NodeState::new` and
`NodeStrategies::new` (`src/experiments/population.rs:330-370`), which are
`Prototype` with `Fixed` rules by construction. The argument is backed by the
pin test of section 6, commit 1, which is written against the unmodified tree.

---

## 5. Test plan

### 5.1 Property tests (proptest)

| # | Property |
| --- | --- |
| P1 | `lp_into` then a reference parser returns the input; concatenations of `LP` fields with different field boundaries are different byte strings |
| P2 | Message CBOR: `decode_cbor(encode_cbor(f, s)) == (f, s)` for all fields with payload ≤ limit |
| P3 | Message CBOR strictness: any single-byte mutation of a valid encoding either fails to decode or decodes to a value whose re-encoding is that mutated input (no two encodings of one value are accepted) |
| P4 | Message preimage injectivity: two `MessageFields` that differ in any field give different preimages |
| P5 | Signature binding (real Ed25519): a signature over `preimage(f)` verifies for `f` and fails for `f` with any one field changed |
| P6 | Message hash ignores the signature: same fields, different signature bytes → same hash (CIP l.444) |
| P7 | Gate symmetry: `holds(η, T, a, b, B) == holds(η, T, b, a, B)` for all inputs |
| P8 | Gate degenerate case: `holds(.., 1)` and `holds(.., 0)` are true |
| P9 | Gate nesting for powers of two: passing at `2B` implies passing at `B` |
| P10 | Gate mask equivalence: for `B = 2^m`, `holds` ⇔ the low `m` bits of `draw` are zero (CIP l.303) |
| P11 | Table 2: `bucket_count` is monotone, a power of two, and at every boundary `n` in the table `bucket_count(n)` and `bucket_count(n+1)` are the two adjacent values |
| P12 | Small-topic rule: gate off ⇒ `effective_cap(c, n) ≥ n − 1`; `effective_pick_count(k, n) ≥ min(k, n − 1)` |
| P13 | Link preimage: two argument tuples that differ in deployment, emitter, recipient, action, topic or epoch give different preimages; a signature made for recipient `r` fails for `r' ≠ r`, and likewise for deployment and epoch |
| P14 | Domain separation: for arbitrary field values, no message, link, registration or gate preimage is a prefix-equal match of another kind (first `LP(tag)` differs) |
| P15 | Bech32: `decode(encode(k)) == k`; a string with the wrong prefix or a single changed character is rejected |
| P16 | `TopicId`: `from_id_hex(format!("{t}")) == t` for identifiers; every name sorts before every identifier; `as_bytes` of a name equals its UTF-8 |
| P17 | `EpochRandomness::from_nonce(n).as_bytes() == n.to_le_bytes()` and `as_nonce() == Some(n)` |
| P18 | Topic identifier: `derive_from_inputs` is invariant under permutation of the inputs and equals `derive` of the minimum |
| P19 | CIP-profile state machine (pure, `apply` only, real keys): for arbitrary interleavings of valid Requests from distinct gate-passing members, admissions granted never exceed `effective_cap`, crossings always complete, and degree ≤ `k + C` (CIP l.330) |
| P20 | CIP-profile publication policy: for arbitrary snapshot and tip policies, a message is accepted iff the key is authorised by both; `Restricted(∅)` accepts nothing |
| P21 | Prototype equivalence: for arbitrary nonces, named topics, aliases and bucket counts, `edge_holds(Prototype, draw, &EpochContext::prototype(n), ..)` equals the corresponding public `is_valid_edge*` function |

### 5.2 Pinned vectors

- The CIP's message vector (preimage lines, length 150, hash).
- The CIP's topic identifier vector.
- The **[computed]** vectors of 3.5: message signature and CBOR; two gate
  vectors with pass/fail at each Table 2 value; link v3 preimage and
  signature; registration proof preimage and signature; two Bech32 strings.
- RFC 8032 section 7.1 tests 1 to 3 through `Ed25519Signer`/`Ed25519Verifier`.
- Strictness cases: the identity point (`01 00 … 00`) → `SmallOrder`; the
  non-canonical encoding `ee ff … ff 7f` → `NonCanonical` (confirmed that
  `ed25519-dalek` otherwise accepts it); a 31-byte key; a 63-byte signature; a
  signature with `S` replaced by `S + L`.
- Table 2: every boundary pair (40/41, 80/81, …, 11 880/11 881).
  `docs/experiments/check_cip_bucket_table.py` in this crate checks the same
  table against the sizing rule and is the independent reference.
- CBOR rejections: `19 00 2a` for the sequence (non-shortest), an
  indefinite-length array `9f … ff`, trailing bytes, an 8-element array, a
  33-byte topic.
- **Prototype golden bytes** (new, written before any refactor): literal hex
  of `PlainMessage::signed_bytes` and `MessageHash::of` for one fixed message;
  the truth value of each of the four prototype gates for a fixed tuple at a
  non-zero nonce over eight bucket counts; `Selection::topic_seed` output for
  both seams. `signed_bytes_layout_is_stable` (`message.rs:375-390`) already
  pins the handshake.
- **Experiments pin** (`tests/experiments_pin.rs`): SHA-256 of `manifest.json`,
  `runs.jsonl` and `aggregates.json` for six small sweeps with
  `tool_commit = "pin"`: the shipped `m2-smoke`, `m3-smoke`, `m5-smoke`; and
  three inline sweeps of 120 nodes covering the symmetric handshake with
  `bucket_count` and `accept_cap` set, `symmetric_ordered`, and churn with
  per-node detail (keys as documented in `configs/experiments/README.md:57-67`).

### 5.3 Integration tests

- `tests/cip_vectors.rs`: every vector through the public API only.
- `tests/cip_profile_core.rs` (in-memory network, Ed25519 keys, CIP profile,
  events injected by the test in place of areas B and C): three nodes form
  links; a publish is delivered and forwarded; a Request carrying another
  epoch index is ignored; a Request signed for a different recipient, or for a
  different deployment, is ignored; a Request whose frame sender is not the
  emitter is ignored; a 41-member topic (B = 2) refuses a gate-failing pair
  silently and replies `Rejected` once the budget is spent; a rejected dialler
  does not re-dial on the next heartbeat; an open topic refuses a publisher
  that is not a registered node; a restricted topic with an empty list refuses
  everyone; a `TipPolicy` removing a key stops acceptance of its messages
  including an older sequence number; a prototype-vocabulary message sent to a
  CIP node has no effect, and the reverse.
- Key files: write, read back, refuse to overwrite, refuse mode 0644 (Unix
  only, `#[cfg(unix)]`), refuse a public key where a secret is expected.
- All 375 existing tests continue to pass unmodified except the five
  `as_str()` call sites listed in section 4.

### 5.4 What cannot be tested in this environment

- **Interoperability with a second implementation.** None exists; the vectors
  are the substitute.
- **Agreement with the on-chain verifier.** The registration proof must also
  verify under the Plutus Ed25519 builtin, and the topic identifier must equal
  what the Aiken validator derives. Aiken cannot be compiled here, so both are
  pinned off-chain only and listed as contract requirements for area E.
- **Agreement of `verify_strict` with other Ed25519 libraries on adversarial
  signatures** beyond the cases listed in 5.2.
- **The recorded experiment baselines** (`0764da3`): the artifacts are not in
  this checkout. The pin test establishes "unchanged from the starting commit",
  which is the same statement provided the starting commit reproduces the
  recorded generation.
- **Minimum supported Rust version.** `Cargo.toml` declares 1.75; the toolchain
  here is 1.97. Whether the five new crates build on 1.75 was not checked.

---

## 6. Commit plan

Every commit compiles, passes `cargo test --all-features`, and is clean under
`cargo clippy --all-targets --all-features -- -D warnings`. Tests are written
first inside each commit that carries protocol behaviour.

1. **Pin the prototype.** `tests/experiments_pin.rs` and the prototype
   golden-byte unit tests of 5.2. No source change. This is the reference
   against which every later commit is judged.
2. **ADR 0051 (profiles) and epoch types.** `src/epoch.rs`;
   `NodeState.epoch`; `NodeView.epoch`; the gate body and `topic_seed` take
   bytes. P17.
3. **`TopicId` identifier form and `MessagePayload::Opaque`.** P16; the five
   test call sites.
4. **ADR 0050 and the `cip` module.** Dependencies; `lp`, `tags`, `message`,
   `gate`, `table2`, `link`, `topic_id`, `registration`, `bech32`; vectors and
   P1–P4, P6–P15, P18. Nothing in the core calls it yet.
5. **ADR 0049 and Ed25519.** `crypto::ed25519`, `crypto::keyfile`, `PeerId`
   constructors and display rule; RFC 8032 and strictness vectors; P5, P13
   with real signatures; key-file tests.
6. **`Profile` in the core.** `src/profile.rs`; `NodeState.profile`,
   `with_profile`; `NodeView.profile`; `edge_holds`; message preimage and hash
   through the profile; `Node::new_with_profile`. Prototype behaviour
   identical (pin test). P21.
7. **Strategy rules.** `rules.rs`; `NodeStrategies::cip`; `population`; the
   CIP pick seed. P11, P12 at the seam level.
8. **The CIP handshake.** `Message::Link`, `PlainLink`, `handlers/link.rs`,
   `control_message`, `refused_dials`. State-machine tests for each numbered
   check and P19.
9. **Publication policy and the revocation hook.** `PublicationPolicy`,
   `OpenRule`, `registered_nodes`, `Event::TipPolicy`; message-order tests and
   P20.
10. **Equivocation cap hook.** The call site of 3.7 step 6. If area D's store
    has not landed, this commit ships a minimal unbounded
    `BTreeMap<(TopicId, PublicKey, u64), [Option<MessageHash>; 2]>` behind the
    interface of section 7, which area D then replaces.
11. **`tests/cip_profile_core.rs` and documentation.** Correspondence
    document, architecture overview, implementation notes.

---

## 7. Assumed from other areas

**From area B (epochs and chain).**

```rust
// The epoch transition installs index, randomness and the snapshot, in one event.
Event::EpochStarted { index: EpochIndex, randomness: EpochRandomness, snapshot: Arc<EpochSnapshot> }

pub struct EpochSnapshot {
    /// Identity keys of every node entry the open-topic rule accepts (gap G13).
    pub nodes: Arc<BTreeSet<PublicKey>>,
    /// Per live topic: the active entries listing it, the reading node included.
    pub members: BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    pub topics: BTreeMap<TopicId, TopicSnapshotEntry>,
}
pub struct TopicSnapshotEntry { pub policy: PublicationPolicy, pub retention: u64 }
```

- B's handler for `EpochStarted` sets `state.epoch`, replaces `candidates`
  with `snapshot.members` (so `NodeView::population` is `N_T` and is fixed for
  the epoch), installs `TopicEntry::from_policy`, calls
  `set_registered_nodes(snapshot.nodes)` and `clear_epoch_scoped_hooks()`, and
  clears `admitted_counts`.
- In the CIP profile `Synced` is not folded before the first `EpochStarted`
  (the node must not participate on a placeholder epoch; CIP l.645).
- B's shell produces `Event::TipPolicy { topic, policy }` once a policy change
  is at confirmation depth, and `policy: None` when the tip again equals the
  snapshot.
- The beacon yields `EpochRandomness::from_bytes(&bytes)` (1..=64 bytes; the
  ledger epoch nonce is 32).
- Every key and topic identifier B decodes from a datum goes through
  `crypto::ed25519::parse_public_key` and `TopicId::from_id_slice`; an entry
  that fails is skipped.
- B verifies each registration with
  `cip::registration::verify_proof(&Ed25519Verifier, &node_id, &operator_hash, &proof)`.
- `DeploymentId::from_script_hash` receives the configured parameter-output
  script hash.

**From area C (transport and wire).**

- `Event::MessageReceived { from, message }`: `from` is the identity key the
  peer proved in the session handshake, and that handshake is bound to the same
  `DeploymentId`. Check 1a of 3.7 relies on this.
- The wire codec carries exactly `Message::Dissemination` and `Message::Link`
  from this area (plus area D's). The three prototype connection variants have
  no wire form. The dissemination body is `cip::message::encode_cbor` /
  `decode_cbor`; the frame cap is at least `cip::message::MAX_ENCODED_LEN`.
- Proposed CDDL for the link message, for C to adopt or amend:
  `link = [ emitter : node_key, action : 0..3, topic : topic_id, epoch : uint .size 8, signature : bytes .size 64 ]`.
  Recipient and deployment are not carried.
- C's codec constructs `PeerId` with `PeerId::from_ed25519` and `TopicId` with
  `TopicId::from_id_slice`, and rejects the frame on error.
- The tag `pubsub/session/v1` is reserved in `cip::tags` for C's session
  signature. C must not sign a session transcript under any tag listed there
  for another purpose.

**From area D (recovery).**

```rust
pub(crate) enum TripleVerdict { First, Conflict { other: MessageHash }, Excess }
impl NodeState {
    /// Called after the duplicate check, CIP profile only. `Excess` means two
    /// distinct contents are already held for the triple.
    fn admit_triple(&mut self, topic: &TopicId, publisher: &PublicKey, sequence: u64, hash: MessageHash)
        -> TripleVerdict;
}
```

- D's stores key messages by `Profile::message_hash`, never `MessageHash::of`.
- D owns bounding `seen`; this area only changes `insert` into
  `contains` + `insert` on the CIP path.

**From area E (runtime).**

- E builds a CIP node as: `keyfile::read_secret` → `Ed25519Signer`;
  `NodeStrategies::cip(CipStrategyParams { self_id, pick_count, admission_budget, selection_secret })`;
  `Node::new_with_profile(Profile::Cip(CipProfile { deployment }), ..)` with
  `Arc::new(Ed25519Verifier)`.
- E's commands call `Ed25519Signer::generate`, `keyfile::write_new_secret`,
  `write_public`, and `cip::registration::sign_proof`.
- E's local publish interface produces `MessagePayload::Opaque` and signs with
  `Profile::sign_message`.
- Contract requirements this area depends on: (a) the registration proof is
  stored where a reader can fetch it — a `proof : bytes .size 64` field in the
  node datum is assumed; (b) the validator checks it over the 90-byte preimage
  of 3.5 with `operator` as the raw 28-byte hash; (c) the parameter validator
  is parameterised by its one-shot input so that the script hash is unique per
  deployment and per network; (d) the topic validator's derivation reproduces
  the vector of CIP l.623-633.

---

## 8. CIP gaps

Each item: what the CIP says or omits, and the resolution chosen here.

- **G1. Link preimage has no recipient or deployment** (acknowledged, CIP
  l.382). Resolved by `pubsub/link/v3` (D9), with both values implicit rather
  than transmitted. The CIP should adopt a completed preimage and reserve the
  version; until it does, the reference implementation cannot interoperate on
  the handshake with an implementation of the `v2` draft, by design.
- **G2. `action` byte values are not given** (CIP l.390 says only "one byte").
  Chosen: Request 0, Accepted 1, Terminated 2, Rejected 3.
- **G3. Checks for Accepted, Rejected and Terminated are not specified.** The
  numbered order (CIP l.396) is for a Request. Chosen: signature and epoch
  checks apply to every action; an Accepted or Rejected that answers no pending
  dial and a Terminated for a link not held are ignored.
- **G4. No CDDL for the handshake message.** The message CDDL exists (l.427);
  the handshake has none, so which fields travel is undefined. Proposal in
  section 7.
- **G5. What identifies a deployment in bytes.** The CIP says "the script hash
  of the parameter output" (l.641) but two networks running the same
  unparameterised validator share that hash. Chosen: the 28-byte script hash,
  with the requirement that the validator be parameterised by a one-shot
  input. The CIP should state this, or add the network identifier to the
  binding.
- **G6. η has no stated length or encoding** (l.665, "a byte string"). `LP(η)`
  is well defined for any length, but each beacon source must fix its exact
  bytes or two nodes hash different strings. Chosen: 1 to 64 bytes, empty
  rejected.
- **G7. Table 2 has no row for N_T < 2 and does not say whether N_T includes
  the evaluating node.** The text (l.235) defines N_T as all active entries
  listing T, which includes it; chosen accordingly, with B = 1 below 2. A node
  counting "other peers" instead would pick the wrong band at each boundary
  and be refused, so the CIP should say it in the table caption.
- **G8. The small-topic rule is advice, not a rule** (l.367: "should set …
  *C* ≥ *N*<sub>T</sub> − 1", "on the order of ten participants should raise
  the pick count"). Chosen: applied automatically — gate off ⇒ budget
  `max(C, N_T − 1)`; gate off and at most ten peers ⇒ pick all. Neither is
  checked by peers, so the choice is interoperable, but the CIP should give a
  threshold.
- **G9. Ed25519 verification criteria are not pinned.** RFC 8032 permits both
  the cofactored and cofactorless equation and is silent on small-order and
  non-canonical inputs. Two conforming nodes can therefore disagree on a
  crafted signature; here a disagreement stops forwarding and (in this
  implementation) severs a link. The criteria should also match the ledger's
  builtin, since the registration proof is verified on chain. Chosen: D5.
- **G10. Message CDDL and encoding form.** `uint .size 8` does not say whether
  non-shortest integers or indefinite lengths are acceptable; no payload limit
  exists (l.831 leaves it open); the relation between `sequence = 0` and a zero
  parent is not stated. Chosen: deterministic encoding required on decode;
  payload ≤ 65 536 bytes; any parent/sequence combination with a valid
  signature is a valid message and inconsistencies are left to the chain check
  of the recovery rules.
- **G11. The message test vector has no signature and no CBOR.** Its publisher
  key is RFC 8032's test 1 key, so both can be given. Section 3.5 supplies
  them; the CIP could adopt them.
- **G12. Nothing says whether a message from a peer with no current link on
  the topic is processed, nor what happens to a peer that forwards an invalid
  signature.** Chosen: such a message is dropped before check 1; an invalid
  signature that passed checks 1 to 3 severs the link it arrived on (existing
  behaviour, `state.rs:1093-1112`).
- **G13. Open-topic authorisation: active entries only, or withdrawing too?**
  "matches a node identity key in the node registry at that snapshot" (l.449)
  does not say. The predicate here takes whatever set area B supplies;
  recommended: active entries only, matching topology membership (l.235).
- **G14. Does re-adding a revoked key within the same epoch restore
  acceptance at the tip, or only at the next snapshot?** Grants wait for a
  snapshot (l.588) but the snapshot already authorises this key. Chosen: the
  stateless rule "authorised at the snapshot and at the confirmed tip", so
  acceptance resumes once the re-addition is confirmed.
- **G15. Registration proof: where it is carried, and what `op` is in bytes.**
  The node datum (l.1562-1569) has no field for the signature, and
  `credential = $hash28` (l.1612) drops the key-hash/script-hash distinction
  that the authorisation rule (l.538) needs and that the Aiken `Credential`
  type carries. Chosen: `op` is the raw 28-byte hash; the proof is a datum
  field (contract requirement). The CIP should either say "28 bytes, no
  discriminator" or add one byte.
- **G16. Display forms.** Only the node identity has one (l.542). Publisher
  keys, topic identifiers and secret keys have none. Chosen: `pubsub` for any
  Ed25519 public key in this protocol, hex for topic identifiers,
  `pubsub_sk` for secret seeds (implementation-private).
- **G17. No registry of domain tags.** Tags are introduced where used. The
  gate tag says "relay" although there is one link role. Proposal: the list in
  `cip::tags` as a table in the CIP.
- **G18. "Not derived from η" for the pick randomness** (l.311) leaves open
  whether picks must be stable within an epoch across a restart. The no-retry
  rule (l.407) and the per-epoch budget suggest they should be. Chosen: D14.
- **G19. Whether a dropped third equivocating message enters the duplicate
  cache** (l.461). Chosen: it does not, so it costs a triple lookup on every
  arrival rather than occupying the cache.

---

## 9. Risks, and what is left out of version 1

**Risks.**

- **Edge discipline carries the type safety.** A named topic or a non-32-byte
  key can exist as a Rust value in a CIP node. Mitigations: every edge
  constructor (`from_ed25519`, `from_id_slice`, `parse_public_key`) is the only
  path from bytes; every CIP adapter returns `Option` and the core drops on
  `None`; no path panics. A named topic cannot pass check 1 because the
  registry holds only identifiers.
- **Handshake interoperability is on a tag the CIP has not adopted** (`v3`).
  If the CIP completes the preimage differently, one function and one vector
  change.
- **`verify_strict` versus other verifiers** (G9). A divergence would appear
  only on deliberately malformed signatures.
- **The selection secret is derived from the identity seed.** Disclosure of
  the seed discloses past and future picks. The derivation is one-way, so the
  reverse does not hold.
- **`PeerId` display keeps the alias rule first.** A 32-byte Ed25519 key whose
  last seven bytes spell `_public` and whose first 25 are UTF-8 would print as
  text. Finding one needs about 2^56 key generations for the suffix alone, and
  the effect is confined to log output.
- **The experiments pin compares against the starting commit**, not against
  the recorded generation, which is absent from this checkout (5.4).
- **Verification cost.** One Ed25519 verification and one point decompression
  per handshake message and per first-seen message; no batching and no cache
  of parsed keys.

**Left out of version 1.**

- Encrypted or hardware-held keys; key rotation (the identity is the key).
- The private (VRF) gate; any gate tag other than `pubsub/gate/relay/v1`.
- A wire form for the prototype profile; mixed-profile networks.
- The `v2` draft handshake, other than as a test-only vector.
- Separate display prefixes for publisher keys and topic identifiers.
- Batch signature verification and a verified-signature cache.
- Collecting gate-failing requests as evidence (N-036); the request is still
  dropped silently.
- A payload limit negotiated or read from chain; the 65 536-byte constant is a
  placeholder for the deployment profile's value.
