# Appendix F: publisher signature schemes and frozen-snapshot mode

Added on 2026-12-09, after packages WP01 to WP21, WP31, WP32 and WP37 had landed. It extends
`DESIGN.md` with two things the owner asked for on that day: post-quantum publisher signatures, and
a way for a node to keep running when the chain cannot be read. Both go **beside** version 1.
Nothing here changes a byte that CIP-0201 defines, and the invariants of DESIGN 1 hold: the
prototype profile and the experiments pin are untouched, and a deployment whose topics list only
Ed25519 publishers behaves exactly as before.

Neither thing is in CIP-0201 as merged. Each needs a CIP change of its own, which is a separate
pull request and not part of this feature; `docs/cip-feedback.md` (WP39) carries what such a change
would have to say. Until then both are extensions of the reference implementation, and the
documents say so wherever they describe them.

The background and the choice of scheme are in the assessment the owner read ("Post-quantum
assessment for pubsub", 2026-12-09). What the owner decided:

- One signature per message. No hybrid and no dual signatures.
- A publisher key carries a scheme tag: Ed25519 as today, or SLH-DSA-SHA2-128s (FIPS 205).
- Node identity, the link handshake and the session handshake stay on Ed25519 and X25519.
  Post-quantum node authentication is a later extension and is not designed here.
- Frozen-snapshot mode is built as an opt-in policy. The default stays `Hold`.

## F.1 Signature schemes

### F.1.1 The scheme tag

```rust
// src/crypto/scheme.rs
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub enum SignatureScheme {
    Ed25519,
    SlhDsaSha2_128s,
}
impl SignatureScheme {
    pub const fn alg_id(self) -> u16;            // 0x0000 Ed25519 (ours), 0x0004 SLH-DSA-SHA2-128s
    pub fn from_alg_id(id: u16) -> Option<Self>; // anything else: None
    pub const fn public_key_len(self) -> usize;  // 32, 32
    pub const fn signature_len(self) -> usize;   // 64, 7_856
    pub const fn message_version(self) -> u8;    // 1, 2
}
```

The identifier of the SLH-DSA parameter set is the one CIP-0206 assigns (`algId`, an unsigned
16-bit integer; `0x0004` in the text the assessment read). CIP-0206 assigns none to Ed25519, so
`0x0000` is this implementation's own and is recorded as CIP feedback. The package that adds the
type reads CIP-0206 on the CIPs repository's master at that time, records the commit it read in
ADR 0065, and takes the identifier and the envelope from there; if the text differs from this
appendix, CIP-0206 wins and the difference goes into `deviations.md`.

Both schemes have a 32-byte public key. Key bytes alone therefore do not say which scheme they
belong to; the tag always travels with them or comes from the registry.

### F.1.2 Where the tag comes from

- **Restricted topic.** The topic's publisher list states the scheme of each key (F.2). A message
  is verified under the scheme the list gives its key.
- **Open topic.** Version 1 messages only, so Ed25519 only. A version 2 message on an open topic is
  dropped. Reason: on an open topic nothing commits a key to a scheme, and the stream identity
  (topic, publisher key) would be shared by two different keys with the same 32 bytes. Alert and
  governance topics, which are what the scheme is for, are restricted. Lifting this needs the
  scheme in the stream identity and is left out of this version (decision F-D2).
- **One scheme per key and list.** The same 32 key bytes appear at most once in a topic's list,
  whatever the scheme. The reader keeps the first occurrence in list order and ignores later ones
  (reader rule T7, F.2). So within a topic, (topic, key bytes) still identifies one stream and one
  scheme, and no map in the store or the tracker changes its key.

### F.1.3 Verification and signing

`Signer` and `Verifier` (ADR 0009) are already over variable-length keys and signatures and stay
as they are. What is added:

```rust
// src/crypto/scheme.rs
/// Verifies under the scheme given; holds one verifier per scheme that was built in.
pub struct SchemeVerifiers { /* ed25519: Ed25519Verifier, slh_dsa: Option<Arc<dyn Verifier>> */ }
impl SchemeVerifiers {
    pub fn verify(&self, scheme: SignatureScheme, key: &PublicKey, msg: &[u8], sig: &Signature)
        -> Result<(), SchemeVerifyError>;       // Invalid | NotBuilt(scheme)
}
```

The SLH-DSA verifier and signer live in `src/crypto/slh_dsa.rs` behind the cargo feature
`pq-signatures`, which is not a default feature. The crate is chosen when the package is built:
the pure-Rust crates were unaudited and below version 1.0 when the assessment looked, so the
package looks again, records the crate, its version and its audit state in ADR 0065, and the
implementation must pass the NIST known-answer vectors for SLH-DSA-SHA2-128s (key generation,
signing in its deterministic variant, verification), vendored under `tests/vectors/slh-dsa/`.
Signing uses the deterministic variant unless FIPS 205 or CIP-0206 says otherwise for the message
context; the context string is empty unless CIP-0206 defines one. Both choices are recorded.

A node built without the feature still parses scheme tags, publisher lists and version 2 messages.
It cannot verify an SLH-DSA signature, so it drops such a message with the cause `SchemeNotBuilt`,
does not relay it, and does not treat the sender as misbehaving. `run` logs once per topic that a
listed publisher uses a scheme this build cannot verify. CI's all-features run covers the feature.

Cost: verification is about 0.9 ms against about 50 µs for Ed25519, and a signature is 7,856
bytes. Every check the message path makes before it verifies (DESIGN 8.1: topic, authorisation,
size, duplicate fast path, per-peer rate) therefore matters more for these streams. The package
that wires verification states, for each drop cause, whether it is reached before or after the
verifier, and shows by test that an unlisted key and an oversized message never reach it.

## F.2 The registry: a scheme per publisher key

The datum layouts are not final and no deployment exists, so the publisher list changes in place
instead of growing a second field. In the topic datum, the restricted policy holds a list of
entries, each a constructor with two fields:

```
Restricted = Constr 1 [ [ PublisherEntry, ... ] ]
PublisherEntry = Constr 0 [ alg_id : Int, key : Bytes ]
```

- `alg_id` is F.1.1's identifier. `key` has the length the scheme states (32 for both today).
- An entry with an unknown `alg_id`, or a key of the wrong length, is skipped; the rest of the list
  stands. Skipping fails closed: that publisher is not authorised. (A whole-datum refusal would let
  one entry a node cannot read silence a topic for that node only.)
- **Reader rule T7**: the same key bytes twice in one list, under any schemes: the first entry in
  list order is the publisher, later ones are skipped.
- The bare 32-byte form of today is no longer read. The devnet tooling and every fixture write the
  new form. One form only, so the contract requirement is one sentence.

What follows from it:

- `TopicRecord` and `PublicationPolicy::Restricted` carry the scheme with each key
  (`BTreeMap<PublicKey, SignatureScheme>` in place of the set, or the equivalent the package finds
  smallest). The prototype profile's policy type is not touched if it is a different type; if it is
  the same type, the prototype path always states Ed25519 and the experiments pin shows nothing
  moved.
- The snapshot digest covers the scheme of each publisher. The digest's domain tag gets a new
  version so that an old and a new digest can never be equal; recorded digests of snapshot tests
  are recorded again. The experiments pin digests are not snapshot digests and are not edited.
- `docs/contract-requirements.md` gains the entry layout, rule T7, and the note that a validator
  cannot check a post-quantum key or signature until the CIP-0206 builtins are available on the
  network, so the list is the owner's statement and nothing proves possession.
- The Koios reader and the devnet chain decode datums through the same `datum.rs`, so they follow
  without their own change beyond fixtures.

## F.3 Message version 2

Signature input, `147 + |payload|` bytes:

| Offset | Size | Content |
| ---: | ---: | --- |
| 0 | 4 + 17 | `LP("pubsub/message/v2")` |
| 21 | 4 + 32 | `LP(topic)` |
| 57 | 2 | `alg_id`, big-endian |
| 59 | 4 + n | `LP(publisher key)`, n as the scheme states |
| … | 32 | parent hash, 32 zero bytes for the first message |
| … | 8 | sequence, big-endian |
| … | 8 | timestamp in milliseconds, big-endian |
| … | 4 + m | `LP(payload)` |

- The message hash is the SHA-256 of these bytes, as in version 1.
- The version follows from the scheme: an Ed25519 publisher's messages are version 1, exactly as
  today, and an SLH-DSA publisher's are version 2. A stream never mixes versions, so the parent
  chain needs no rule for it. A version 2 message that states Ed25519 is not valid and is dropped
  as malformed; so there is exactly one valid encoding of any message.
- CBOR form, deterministic: an array of **eight** items: topic, `alg_id` (unsigned), publisher
  key, parent hash, sequence, timestamp, payload, signature. The signature is a byte string of
  exactly the scheme's length. The decoder tells the versions apart by the array head (`87` or
  `88`) and refuses anything else. Strict decoding by re-encoding, as for version 1.
- `MAX_PAYLOAD_LEN` is unchanged. The largest encoded message becomes that of version 2
  (`MAX_ENCODED_LEN_V2`); every bound derived from `MAX_ENCODED_LEN` (the wire frame's compile-time
  check, the store's and the tracker's byte budgets, recovery page budgets, the persistence record
  size) is reviewed and stated in the larger value. The frame payload limit of 1 MiB already holds
  it.
- In memory, `DecodedMessage` and the core's message type hold the signature as bytes of the
  scheme's length and the scheme itself. Version 1 call sites keep their `[u8; 64]` forms where a
  conversion at the edge is smaller than a change of type.

Message path (DESIGN 8.1) in order, with what is new in bold: topic known and subscribed;
**version and scheme allowed for the topic (F.1.2)**; publisher authorised; **the scheme the
message states equals the scheme the list states for the key, else drop as `SchemeMismatch`, which
is a misbehaviour of the sender like a bad signature only after the signature has been checked
under the listed scheme — before that it is a plain drop**; size; duplicate fast path; signature
under the listed scheme; chain and store.

The wire codec (ADR 0055) carries a message as its CBOR, so `Publish` and the recovery bodies need
no new kind; their size checks take the version 2 bound.

## F.4 Keys, files and the commands

- Key files (ADR 0050) get a `scheme` field; a file without it is Ed25519, so existing files keep
  working. The secret of an SLH-DSA key is the FIPS 205 private key (64 bytes for this set).
- Text form: a tagged key is written as the CIP-0206 envelope (version, `algId`, kind, body) in
  hex; an Ed25519 key keeps its `pubsub1…` Bech32 form. Parsing accepts both.
- `key generate --scheme slh-dsa-sha2-128s`, `key show`, and the devnet tooling's `topic
  set-publishers` take tagged keys.
- Local publication (DESIGN 8.4): signing takes between a tenth of a second and a few seconds, so
  it never runs on the core's task. The shell signs on a blocking thread and hands the core the
  signed message; sequence and parent are reserved before signing and a second publication on the
  same stream waits for the first, so the chain stays linear. A publication that is still signing
  at shutdown is dropped and reported to its caller.

## F.5 Frozen-snapshot mode

### F.5.1 What it is

A third `DegradedPolicy`:

```rust
pub enum DegradedPolicy { Hold, Stop, Freeze }
```

Today (DESIGN 9.5) a node whose epoch ended with nothing prepared holds the ended epoch's topology
for a bounded time and then stops. With `Freeze`, at the point where it would stop it instead
installs a **frozen epoch**: the registry snapshot of the last epoch installed from the chain, and
randomness derived from the last randomness the chain gave. It goes on installing frozen epochs at
every boundary until the chain gives inputs again.

- **Snapshot.** Unchanged: same nodes, topics, policies, publisher keys, schedule and digest. No
  joins, no leaves. Tip narrowing has no tip to read, so revocations wait; narrowings already
  applied in the last chain epoch are carried (they only narrow).
- **Index and slots.** The schedule of the snapshot is extended: frozen epoch `e + j` has the
  slots the schedule assigns to index `e + j`. A node that freezes late installs the index its
  clock is in, so two nodes with the same last snapshot are in the same frozen epoch at the same
  time whatever moment each began.
- **Randomness.** `eta(i) = H(LP("pubsub/frozen-eta/v1") ‖ deployment ‖ eta(i − 1) ‖ be64(i))`,
  starting from the randomness of the last chain epoch, with the hash and the output form the
  deterministic beacon uses (ADR 0053). Every node computes it from values it already holds.
- **Leaving it.** Chain inputs replace a frozen epoch as soon as they are prepared and their first
  slot has come, including inputs for the index the node is in. This is an exception to the rule
  that inputs for an index not above the installed one are dropped (DESIGN 9.2); it applies only
  while the installed epoch is frozen.

The default policy stays `Hold`. `Freeze` is chosen in configuration and the documents state that
it carries a parameter value forward, which CIP-0201 forbids, so it is outside the CIP until a
change to it says otherwise.

### F.5.2 The pinned checkpoint

A halt needs no agreement. A chain that still answers but cannot be trusted does: someone has to
name the last good state. An operator can pin it:

```toml
[degraded]
policy = "freeze"
pinned_epoch = 412                 # optional; with it:
pinned_snapshot = "<64 hex>"       # the digest of that epoch's snapshot
```

With a pin, the node installs nothing from the chain for an index above `pinned_epoch` and runs
frozen from the pinned snapshot from its start-up. It needs the snapshot itself, by digest: from
its own state directory (F.5.3), or from a file another operator exported (`ctl snapshot export`,
`run --import-snapshot <file>`), which is accepted only if its digest, recomputed, is the pinned
one. A pin whose snapshot cannot be found is a start-up error, not a silent hold. Removing the pin
and restarting returns the node to the chain.

Who names the checkpoint in a real incident is a question for governance and stays open (F-D4).

### F.5.3 Persistence

A node that restarts while the chain is away has no snapshot unless it kept one. The shell writes
the inputs of each epoch installed from the chain (index, slots, randomness, snapshot) to
`<state>/epochs/<index>-<digest>.cbor`, atomically, keeps the last four, and at start-up loads the
newest whose digest verifies. Loaded inputs are used only by `Freeze`; under `Hold` and `Stop` a
restarted node waits for the chain as today.

### F.5.4 What an operator and an application see

`EpochStatus` gains `frozen: Option<FrozenStatus { since_epoch, snapshot_digest, pinned }>`; the
status view and `ctl status` show it. Applications get one notification when the node enters
frozen mode and one when it leaves.

### F.5.5 What is accepted, and what is not shown

- Future topologies are predictable for as long as the freeze lasts: anyone can compute who will
  be poorly connected in which epoch. Nobody can choose it by registering, because nobody can
  register. The case of an attacker who can choose the moment the chain stops is not analysed
  (F-D5); the documents say so.
- Two nodes whose last chain epoch differs (one read the last boundary, one did not) are in
  different frozen worlds and do not link. That is the situation `Hold` already has, and it ends
  when either the chain returns or the operators pin the same checkpoint.
- A node that freezes because only its own chain source is down is cut off from nodes that still
  follow the chain, until its source returns. `Freeze` begins only where `Hold` would have ended,
  so a short outage never reaches it.
- Nodes return to the chain at different moments. For that time some are frozen and some are not;
  links between the two groups fail the gate and are retried at the next boundary.

## F.6 Decisions for the owner

| No. | Question | What this appendix assumes |
| --- | --- | --- |
| F-D1 | The identifier for Ed25519 in the tag, which CIP-0206 does not assign | `0x0000`, ours; CIP feedback |
| F-D2 | SLH-DSA publishers on open topics | Not in this version; restricted topics only |
| F-D3 | Whether `pq-signatures` becomes a default feature | No, until the crate is audited or 1.0 |
| F-D4 | Who names a checkpoint after a compromise | The operator's configuration; nothing in the protocol |
| F-D5 | Analysis of derived randomness against a chosen stopping moment | Not done; stated as a limit |
| F-D6 | In-band revocation of a publisher key while frozen | Not built |

## F.7 ADRs

| No. | Title | Decision |
| --- | --- | --- |
| 0065 | Publisher signature schemes and message version 2 | A publisher key has a scheme, stated per key in a restricted topic's list. Ed25519 publishers send version 1 messages unchanged; SLH-DSA-SHA2-128s publishers send version 2 messages under `pubsub/message/v2` with the scheme in the signed bytes. One signature per message. SLH-DSA sits behind the `pq-signatures` feature and is checked against the NIST vectors. Node identity and sessions are unchanged. |
| 0066 | Frozen-snapshot mode | `DegradedPolicy::Freeze` keeps the last chain snapshot and ratchets the randomness by hashing when the chain cannot be read, with an optional pinned checkpoint and persisted epoch inputs. Opt-in, and outside CIP-0201. |
