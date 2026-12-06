# Deviations from the design — 018-cip-reference-node

Corrections to `design/DESIGN.md`, `design/PLAN.md` and the area documents
made by packages that have no ADR of their own (`tasks.md`, "Every
package"). One section per package, in the plan's order. Each entry says what
the design has, what was built instead, and why; a correction is the smallest
sound one. Packages with an ADR record theirs there.

## WP02 — Epoch context types and the state's epoch field

Starting commit `6b0af46`. The bytes of the prototype profile are unchanged;
the entries below are about files, visibility and signatures.

### W02-1 — the seams reach the gate through four crate-internal functions

- **Design**: the gate body takes the randomness as bytes; the public
  `is_valid_edge*` functions keep their `u64` signatures and call it with the
  nonce's little-endian bytes (DESIGN 4.9, appendix A 3.6 and 4). The seams
  reach the body through `edge_holds`, which WP06 adds.
- **Tree**: once the view carries an `EpochContext` and not a nonce, the two
  seams (`Selection::gate_admits`, `UnifiedAcceptance::admit`) can no longer
  call the `u64` functions, and `edge_holds` does not exist until WP06.
- **Built**: each of the four predicates has a crate-internal form over the
  randomness bytes in `src/strategies/edge.rs` (`relay_edge_at`,
  `publisher_edge_at`, `sym_edge_at`, `sym_ordered_edge_at`). The `u64`
  function is that form at `nonce.to_le_bytes()`; the seams call it with
  `view.epoch.randomness.as_bytes()`. The alternative, reading
  `as_nonce()` in the seams, would have put a case with no nonce into every
  gate call, which decision D3 of appendix A rejects.
- **For WP06**: the prototype arm of `edge_holds` is a dispatch over these
  four functions; the seams' own four-way selection then goes away.

### W02-2 — `is_valid_edge_sym_ordered` is compiled for tests only

- **Design**: lists it with the public predicates that keep their `u64`
  signatures (appendix A 3.6).
- **Tree**: the crate never exported it. `src/lib.rs` re-exports
  `is_valid_edge`, `is_valid_edge_publisher` and `is_valid_edge_sym`; the
  ordered predicate is an experiments-only comparison arm (ADR 0043). With
  the seams on the byte form (W02-1) it has no caller outside tests, and an
  unused function fails the lint gate.
- **Built**: the function keeps its name, signature and body and carries
  `#[cfg(test)]`. The tests that state the predicate at a nonce use it as
  before, and it is there for the prototype-equivalence property of WP06.
  Exporting it would have added a function to the public interface that ADR
  0043 keeps out of it.

### W02-3 — files changed beyond the plan's list

The plan lists `src/epoch/mod.rs`, `src/epoch/context.rs`, `src/lib.rs`,
`src/state.rs`, `src/strategies/view.rs`, `src/strategies/edge.rs`,
`src/strategies/connection/selection.rs` and the call sites under
`src/experiments/` and `src/state/tests/` that read the nonce. Also changed,
because they read or build the field that was replaced:

- `src/strategies/acceptance/unified.rs` reads the view's epoch for the gate
  (four call sites; no other line).
- `src/strategies/test_support.rs` builds the view for the strategy tests
  (`view_with_nonce` keeps its signature and builds
  `EpochContext::prototype(nonce)`).
- `src/strategies/connection/mod.rs`, `src/strategies/acceptance/mod.rs`:
  one doc comment each named `view.epoch_nonce`.

Added, test-only: `src/strategies/prototype_reference.rs` (the reference
copies and the comparisons with them; declared in `src/strategies/mod.rs`)
and `src/state/tests/epoch_context.rs` (the same comparisons through `apply`;
declared in `src/state/tests/mod.rs`). No call site under `src/state/tests/`
read the nonce; the only reader under `src/experiments/` is
`Participant::epoch_nonce` in `population.rs`.

### W02-4 — where the design documents differ, and which was followed

- `EpochRandomness::from_bytes` returns `Option<Self>` (DESIGN 3.2).
  Appendix A 3.2 and the reconciliation table of appendix B have
  `Result<Self, EpochRandomnessError>`; that error type is not built. A
  later caller that needs to say why a value was refused checks the length
  itself; both beacons produce 32 bytes.
- `Event::Epoch { nonce }` installs `EpochContext::prototype(nonce)`, index
  and randomness together (PLAN, WP02; DESIGN 6.6). Appendix A 4 writes the
  randomness only and leaves the index. The two agree for every state that
  exists before WP14: the index of a state built by `NodeState::new` is zero
  and nothing else writes it. WP07's test states, which take their epoch
  from this event until WP14, are therefore at index zero.
- `EpochIndex` has `ZERO`, `Default` and a decimal `Display`, and
  `EpochRandomness` a hexadecimal `Debug`, from appendix A 3.2; DESIGN 3.2
  names only the four methods and does not exclude them.

### W02-5 — the reference copies take raw bytes

- **Plan**: "test-only reference copies of the pre-change functions".
- **Built**: the copies in `src/strategies/prototype_reference.rs` have the
  bodies of the functions at the starting commit, over raw bytes (the topic
  name's UTF-8, the raw key bytes) with their own length prefix and their own
  copies of the domain tags, so that they share no code with what they check
  and need no edit when WP03 removes `TopicId::as_str`. They were committed
  and passed against the unchanged code (`22202ce`) before any production
  line changed. Literal verdicts and pick seeds at nonce
  `0x0102030405060708`, reproduced by a computation outside the crate, hold
  the copies themselves.
- **What the comparisons cover**, beyond the plan's "gate and pick draws":
  the four `u64` predicates; the four forms over the context's randomness;
  what `Selection` dials and what `UnifiedAcceptance` admits through the
  view; the pick-draw seed; and, through `apply`, the dial at genesis, the
  dial after `Event::Epoch`, and admission before and after it. Nonces are
  random and, in every run, a fixed list of 28 that includes values with
  eight pairwise distinct bytes and one value per byte position.
  `the_fixed_tables_see_every_byte_of_the_nonce_and_its_order` shows that
  the fixed gate tables change when the bytes are reversed or any one byte
  is changed.
- **Shown to fail**: nine single changes, each restored afterwards. The
  nonce big-endian in `from_nonce` fails 19 tests (18 unit tests and
  `gated_selection_matches_predicate_and_reproduces` in
  `tests/bounded_selection.rs`) and leaves the six pin tests green, which
  is finding G1 of `analysis.md` seen from this side.
  The randomness length-prefixed in the gate body fails 10, in the pick seed
  8; the epoch fold ignoring the nonce 4, reversing its bytes 4;
  `NodeState::new` ignoring the genesis 3; the view carrying a constant
  epoch 5; one `u64` predicate reading big-endian 4; the acceptance reading
  a constant randomness 3.

## WP03 — `TopicId` representation and the opaque payload

Starting commit `87d0486`. The bytes of the prototype profile are unchanged:
the signed-bytes vectors below were recorded on the starting commit and pass
unedited after the change, and the pin digests are untouched. The entries
are about files, the places where the design documents differ, and two
things later packages have to know.

### W03-1 — the signed-bytes vectors, and what they were checked against

- **Plan**: "a prototype `signed_bytes` vector for a `Ping` message captured
  before the change still matches".
- **Built**: `tests/prototype_signed_bytes.rs`, through the public interface
  only, committed on the unchanged code (`2bf49ed`) before any type changed.
  It holds, as literal hex: the signed bytes of two `Ping` messages (one
  with every field distinct in every byte, 96 bytes; one with every field at
  its smallest and no parent, 79 bytes), the message hash and the mock
  signature of each, and the signed bytes and mock signature of a handshake
  for each of the three handshake kinds and each of the four actions
  (twelve of 33 bytes). The topic of the first message and of the
  handshakes holds a two-byte character, so the vectors also fix that a
  name is signed as its UTF-8. The handshake vectors are wider than the
  plan's one vector: the handshake preimage is edited by the same change
  and `signed_bytes_layout_is_stable` in `src/message.rs` covers one kind
  and one action only.
- **Checked against**: every value was computed a second time outside the
  crate (the layouts written out by hand, SHA-256 from another
  implementation) and the two agreed before the file was committed.
- **Shown to fail** on the unchanged code: sixteen single changes to the two
  encoders, each restored afterwards (the topic bytes, the publisher bytes,
  the sequence, the timestamp, the `Ping` tag, the `Ping` number, the length
  prefix; in the handshake the topic bytes, the emitter bytes, each of the
  three kind tags and each of the four action tags). Every one fails the
  vector tests it concerns; none could have failed the pin, which is what
  finding G1 of `analysis.md` says.
- **A later vector in the same file**: the opaque payload did not exist on
  the starting commit. Its vector (91 bytes, with the hash) was computed
  outside the crate before the encoder was written and fixes the encoding
  the design gives it. The file's header says which vectors are a record of
  the starting commit and which is not.

### W03-2 — files changed beyond the plan's list

The plan lists `src/topic.rs`, `src/message.rs`, `src/strategies/edge.rs`,
`src/strategies/connection/selection.rs`, `src/topic_registry/in_memory.rs`,
`src/experiments/sweep.rs`, `src/state/tests/mod.rs`,
`src/state/tests/apply_basics.rs` and `tests/common/mod.rs`. Also changed:

- `tests/prototype_signed_bytes.rs`, new (W03-1).
- `src/lib.rs`: two lines of the crate's summary, which said that a topic is
  an opaque newtype and that `Ping` is the only payload. No code.

The line numbers of DESIGN 3.2's table are those of the tree before WP02;
the call sites are the same fifteen, and none is left: `as_str` no longer
exists on `TopicId`.

### W03-3 — where the design documents differ, and which was followed

- `src/topic_registry/in_memory.rs` (a test): DESIGN 3.2 replaces `as_str()`
  by `as_bytes()`, appendix A 4 by `name()` or plain `Ord`. `as_bytes()` was
  used, matching on byte-string literals; the failure message prints the
  topic with `Display`.
- `tests/common/mod.rs`: DESIGN 3.2 says "sort by `Ord` on `TopicId`; print
  with `Display`". The four sites sort; none printed through `as_str`. The
  assertion messages beside them print topics with `Debug`, as before.
- `Debug` is derived on `TopicId` and on its representation (appendix A
  3.2), so a named topic's `Debug` form is now `TopicId(Name("t1"))` where
  it was `TopicId("t1")`. No production code formats a topic with `Debug`
  (log lines use `Display`), and no test asserts on the form.
- `TopicIdError` gains `WrongIdLength { got }` and `InvalidHex` (appendix A
  3.2; DESIGN 3.2 does not name the error type). Text of the wrong length is
  `InvalidHex`, not `WrongIdLength`: the length of the text is not the
  length of an identifier, and the message of `InvalidHex` states the whole
  rule.
- `MessagePayload::opaque_bytes` (appendix A 3.2) is built here although
  DESIGN 6.1 does not show it: WP06's `Profile::message_preimage` needs it
  and WP06 does not list `src/message.rs`.
- Hexadecimal text is decoded by a few lines in `src/topic.rs`. The `hex`
  crate arrives with WP04, on which this package does not depend.

### W03-4 — three consequences for later packages

- **The text of an identifier is not parsed back by `FromStr`.** DESIGN 3.2
  and appendix A 3.2 keep `FromStr`, `TryFrom<String>` and `Deserialize`
  producing a name whatever the text, and print an identifier as 64
  lowercase hexadecimal characters. So 64 hexadecimal characters parsed as
  text are a name: a different topic from the identifier they spell, with
  the same printed form
  (`topic::tests::a_name_spelled_as_64_hex_digits_is_still_a_name`). Code
  that reads a CIP topic from text (configuration, the local interface, the
  devnet files) must call `TopicId::from_id_hex`; a serde field of type
  `TopicId` gives a name. Nothing in this package reads such text.
- **An opaque payload has no length limit of its own.**
  `PlainMessage::signed_bytes` writes the payload behind the prototype's
  four-byte length prefix, whose `expect` on the length is the code that was
  there. With `Ping` the field was nine bytes; with `Opaque` it is as long
  as the payload. Whatever builds an `Opaque` payload from bytes it was
  given (the wire decoder, the local publish path) bounds the length before
  building it; DESIGN 4.3 has that bound (`MAX_PAYLOAD_LEN`) in
  `cip::message::decode_cbor`. The documentation of `signed_bytes` says so.
- **`as_bytes()` does not say which representation it read.** A name whose
  UTF-8 is exactly 32 bytes and the identifier with those 32 bytes are
  unequal `TopicId` values (separate map keys, subscriptions and registry
  entries) with the same `as_bytes()`. DESIGN 3.2 puts `topic.as_bytes()`
  in the four prototype encoders (`PlainMessage::signed_bytes`,
  `PlainConnection::signed_bytes`, the gate body in
  `src/strategies/edge.rs`, the pick seed in
  `src/strategies/connection/selection.rs`), so in the prototype profile
  the two topics have the same signed bytes, the same message hash (the
  key of duplicate suppression), the same gate verdicts and the same pick
  seed: those encodings tell topics apart only among names
  (`topic::tests::a_32_byte_name_and_the_identifier_of_its_bytes_differ_but_read_alike`,
  `message::tests::a_32_byte_name_signs_as_the_identifier_of_its_bytes`).
  Nothing built so far reaches this: text and deserialization give names
  only, and no prototype path builds an identifier. The CIP encoders of
  WP04 to WP06 (`cip::message::preimage` behind `Profile::message_preimage`,
  the gate behind the CIP arm of `edge_holds`, the link preimage) must
  select on `topic.id()` and refuse a name. They must never test
  `as_bytes().len() == 32`, which a name of 32 bytes passes. The
  documentation of `TopicId::as_bytes` says so.

### W03-5 — tests beyond the plan's list, and what was shown to fail

- Beyond the list: two identifiers order as their bytes; `from_id_slice`
  refuses every length but 32 and reports the length; arbitrary text is an
  identifier only as 64 hexadecimal digits and never panics, including 64
  bytes that are not 64 characters; parsing, `TryFrom` and deserializing
  give a name with the old checks; a topic given by its identifier is
  signed as its 32 bytes in a message and in a handshake; an opaque payload
  never signs as a `Ping` (eight bytes spelling the number, nine bytes
  spelling the whole encoding); `opaque_bytes` of both kinds; and through
  `apply`, on a prototype state, that opaque payloads are recorded,
  forwarded as they arrived, told apart by their bytes, and refused with
  severance when changed after signing.
- Shown to fail, one change at a time, each restored afterwards: ten
  changes to `src/topic.rs` (the bytes of a name, the printed form of a
  name and of an identifier, the order of the two representations, the
  length check and the digit table of the hex parser, its nibble order, the
  reported length, text parsed into an identifier, `TryFrom` without its
  checks); the five call sites that read `as_bytes()` or the printed form
  (message, handshake, gate, pick draw, manifest); nine changes to the
  opaque payload (its tag, the tag equal to `Ping`'s, no tag, a byte
  dropped, no bytes signed at all, `opaque_bytes` copying, `opaque_bytes`
  of a `Ping` without its tag or little-endian, the `Ping` tag). Every
  change fails at least one test. The topic bytes of the gate and of the
  pick draw and the manifest's topic string fail the pin, as the plan's EXP
  note expects; the topic bytes of a message and of a handshake fail only
  the vectors and the unit tests of `src/message.rs`.
- Added after review, with what each was shown to fail on:
  - The pin and the reference copies only ever gate and draw on names, so
    nothing held the bytes of an identifier at those two sites: the 64
    printed characters in place of the 32 bytes passed the whole suite at
    either site. `strategies::edge::tests::an_identifier_topic_is_gated_on_its_32_bytes`
    (all four gates, against a preimage written out in the test) and
    `selection::reference_seed::topic_seed_of_an_identifier_topic_hashes_its_32_bytes`
    with its property now fail on that change, one site each.
  - `two_names_order_as_their_strings` drew its two names apart, so equal
    names and a name with its own beginning were almost never compared. It
    now draws pairs that are unrelated, the same, one the start of the
    other, or alike at the start. An order that is reversed only between a
    name and its own beginning passed before and fails in every one of five
    fresh runs now.
  - `text_is_an_identifier_only_as_64_hex_digits` drew arbitrary strings,
    which are never 64 hexadecimal digits, so its accepted branch never
    ran. The text is now also drawn as 64 digits in either case, as digits
    a few short of or beyond 64, and as 64 characters of which some are not
    digits. A `panic!` placed in the accepted branch fails in every one of
    five fresh runs.

## WP06 — Profile seam and CIP strategies

Starting commit `b48bf56`. The prototype profile keeps its bytes and its
behaviour: the pin passes on its recorded digests, and
`tests/prototype_signed_bytes.rs`, the reference comparisons of WP02
(`strategies::prototype_reference`, `state::tests::epoch_context`) and the
acceptance guards named on the task group pass unedited. Nothing in the core
runs under the CIP profile yet: `NodeState::new` is still the only
constructor and gives `Profile::Prototype`. What this package adds for the
CIP profile is reached by its tests, through the two strategy seams and the
adapter functions, and by the packages that follow.

### W06-1 — a message above the payload limit has no CIP form

- **Design** (DESIGN 4.2, appendix A 3.2): `Profile::message_preimage`
  under `Cip` is `None` "if the topic is not a 32-byte identifier or the
  publisher key is not 32 bytes".
- **Built**: also `None` when the payload is longer than
  `cip::message::MAX_PAYLOAD_LEN`, and so are `message_hash` and
  `sign_message`.
- **Reason**: it is the limit the CIP decoder applies, so with it no message
  the decoder would refuse has a hash or a signature; and the length prefix
  of the preimage is then never asked for a length it cannot write, whoever
  built the payload (W03-4, second point).

### W06-2 — what of the profile waits for the package that reaches it

- `ProfileError`, `NodeState::with_profile` (DESIGN 6.4: `into_cip`),
  `Node::new_with_profile` and the `NodeError` variant are not built. They
  are how a state enters the CIP profile, which is WP07's scope; the plan
  has `NodeState.profile` "always `Prototype` so far". `src/lib.rs`
  therefore re-exports `DeploymentIdError` (appendix A 3.2) and not
  `ProfileError`.
- `Profile::deployment` is built and carries a lint allowance with its
  reason: its first reader is the link handshake.
- The message path of `src/state.rs` (`handle_publish`,
  `handle_dissemination`, the hash of duplicate suppression) is not routed
  through the profile. Step 6 of appendix A 6 has "message preimage and
  hash through the profile" beside the seam; the plan gives the CIP
  profile's message path to WP09 and does not have it in this package's
  scope line. The state holds the profile and hands it to the view; the
  two strategy seams are the only readers.

### W06-3 — the existing `TopicEntry` interface, and its one call site

- **Design**: appendix A 4 has `is_publisher_authorized(key)` become
  `policy().authorises(key, rule)` at its one call site in `src/state.rs`;
  appendix A 3.6 lists the kept interface without `is_publisher_authorized`.
- **Plan**: "`TopicEntry::from_policy` with the existing `TopicEntry` API
  unchanged".
- **Built**: the plan was followed. `is_publisher_authorized` stays and is
  `policy().authorises(key, OpenRule::AnyKey)`; the call site is not
  edited. The rule a CIP state passes there (`RegisteredNodes`) needs the
  registered node set, which the state does not hold before the snapshots
  exist.
- `is_open` has no caller left outside the tests, authorisation going
  through the policy, and is compiled for the tests only (as W02-2).
- `TopicEntry` no longer derives `Default`. Nothing used it, and which
  policy a topic has when none was given is not for a derive to decide.
- The stream's reading is kept where the stream is the source:
  `from_publishers(∅)` is `Open`, and a diff that leaves the set empty
  leaves the topic `Open`. `Restricted(∅)`, which authorises nobody, is
  reachable through `from_policy` only.
- The entry holds, beside the policy, which of the two sources filled it,
  where appendix A 3.6 has the policy alone, and `apply_publishers_diff`
  changes an entry of the stream only. An entry of `from_policy` is left
  exactly as it is, whatever the diff carries (`analysis.md`, F29). As the
  package first had it, a diff read every entry the stream's way: one that
  added nothing turned `from_policy(Restricted(∅))` into `Open`, and
  removing the last listed key opened a stated restricted policy, against
  DESIGN 3.2 and the CIP ("Removing the last publisher from a restricted
  policy MUST leave the topic restricted"). Nothing reached it, since
  `from_policy` has no caller outside the tests yet.
- Two entries with the same policy and different sources are not equal.
- `from_policy` carries a lint allowance with its reason, having no caller
  in a build without the tests until an epoch's topics are installed.
- For the package that installs them (WP14): the entry guards the diff and
  nothing else. A `Registered` event replaces an entry whole, by
  `from_publishers`, and a `Removed` event drops it. That a state whose
  topics come from snapshots ignores the registry stream (DESIGN 6.2) is
  still that package's to build and to test.

### W06-4 — the CIP arm of the gate with no CIP form, and its bucket count

- **Design** (appendix A 3.6): under `Cip`, "`draw` must be `SymmetricPair`,
  the topic a 32-byte identifier and both keys 32 bytes, else `false`; then
  `cip::gate::holds`".
- **Built**: as written, and the `false` holds at every bucket count, one
  bucket included, where `cip::gate::holds` itself admits every pair. A
  pair the CIP profile has no bytes for is not a legal link whatever the
  table says. The topic is asked for its identifier and the keys for their
  32-byte form; no length is tested (W03-4, third point), and a name of 32
  bytes is among the tested cases.
- The gate takes its bucket count as `u64` and the seams hold `usize`. The
  conversion is checked; a count that did not fit would be read as the
  largest `u64`. No target the crate builds for has a wider `usize`.

### W06-5 — the pick draw: two derivations, selected by the view's profile

- **Design** (DESIGN 4.9, D14): in the CIP profile the pick seed is
  `SHA-256(LP("pubsub-node/selection/v1") ‖ LP(secret) ‖ LP(self key) ‖
  e_be8 ‖ LP(T))`. Appendix A 4, in the row for
  `src/strategies/connection/selection.rs`, has "`topic_seed` takes
  `(Profile, &EpochContext, &TopicId)` and keeps today's bytes for
  `Prototype`" and "`gate_admits` calls `edge_holds`". Appendix A 4.1,
  point 3, says of the prototype's `topic_seed` that it is not edited.
- **Built**: neither half of that row as written. `Selection::topic_seed`
  keeps its signature, `(&EpochContext, &TopicId)`, is untouched and is the
  prototype's draw. `Selection::cip_topic_seed` is the CIP's, and
  `Selection::pick_seed`, which takes the profile, chooses by
  `view.profile`: the dispatch the row puts inside `topic_seed` is a
  function of its own, so that the prototype's derivation is not edited at
  all. `gate_admits` is removed and does not call `edge_holds`: its choice
  among the four predicates is `EdgeDraw::select`, which the acceptance
  shares, and `expected_links` calls `edge_holds` with that draw where it
  called `gate_admits`. The instance's one `seed` field is the operator's
  sampling seed in the prototype profile and the node's selection secret
  in the CIP's; `NodeStrategies::cip` puts the secret there.
- The CIP seed is `None` for a topic that is a name or a node key that is
  not a 32-byte key, and a selection that has a pick count then picks
  nobody on that topic. With the `cip` strategy set the gate has refused
  every candidate before that point; the rule matters for a selection built
  by hand with no gate.
- The seed reads the epoch by its index alone, as D14 has it. A test holds
  that another epoch randomness leaves the picks as they were.

### W06-6 — `CipStrategyParams` does not print its secret

- **Design** (appendix A 3.6): `#[derive(Clone, Debug)]`.
- **Built**: `Clone` derived, `Debug` written by hand with the selection
  secret replaced by `[REDACTED]`, as `PrivateKey` and `Ed25519Signer` do.
- **Reason**: the CIP has the pick randomness "private to the node,
  unpredictable to others"; a derived form puts the 32 bytes into any log
  line that prints the parameters.
- `NodeStrategies::cip` checks `pick_count ≥ 1` and nothing else, as the
  design has it. An admission budget of zero is accepted: where the gate is
  off the small-topic rule raises it, and where the gate is on a node that
  admits nobody still dials. That the node's identity is a 32-byte key is
  checked where a state enters the CIP profile (W06-2); a set built over
  another identity dials nobody and admits nobody, by W06-4.

### W06-7 — files changed beyond the plan's list

The plan lists `src/profile.rs`, `src/lib.rs`, `src/state.rs`,
`src/strategies/{view,edge,rules,config}.rs`,
`src/strategies/connection/selection.rs`,
`src/strategies/acceptance/unified.rs` and
`src/topic_registry/topic_entry.rs`. Also changed:

- `src/strategies/mod.rs`: the new module declared.
- `src/topic_registry/mod.rs`: `PublicationPolicy` and `OpenRule`
  re-exported, for `src/lib.rs`.
- `src/cip/tags.rs`: the lint allowance on `SELECTION_DRAW_V1` removed. The
  tag has its reader.
- `src/strategies/test_support.rs`: the `profile` field in the three view
  builders, `view_under` and `view_under_with_admitted`, and the fixture of
  the tests that leave the prototype profile (numbered 32-byte keys, a
  topic's membership, an epoch with 32 bytes of randomness).
- `src/state/tests/epoch_context.rs`: one test, that a new state is in the
  prototype profile and its view says so; after the review, three more
  (W06-9).

### W06-8 — tests beyond the plan's list, and what was shown to fail

72 unit tests are added, 548 to 620. Every test of the plan's list is among
them. Beyond the list:

- `src/profile.rs`: the CIP's message vector through the adapter (preimage,
  hash, and the signature of RFC 8032 test 1's key over it); a name of 32
  bytes, a key of another length and a payload above the limit have no CIP
  form; a signer that does not hold the publisher key signs nothing; a
  signature made through the profile stops verifying when any signed field
  changes; the text form of a deployment identifier.
- `src/topic_registry/topic_entry.rs`: a property that an entry built from
  a set and changed by any sequence of diffs answers as the bare set did.
  It was also run against the entry of the starting commit, where it
  passes.
- `src/strategies/edge.rs`: the prototype arm of `edge_holds` against the
  public predicate its draw names and against the reference copy of WP02,
  at the 28 fixed nonces and as a property, for names and for identifiers;
  the four prototype draws are pairwise different gates; both gate vectors
  of the CIP through the entry point; the CIP arm has the pair draw only
  and admits nothing without a CIP form.
- The two policy files: under a view in the CIP profile a symmetric
  selection dials exactly the survivors of the CIP's gate and a symmetric
  acceptance admits exactly those; the count builders set the `Fixed`
  rules, also over a rule set before; a rule is resolved per topic; the
  seed of the CIP pick draw against a preimage written out by hand and a
  value computed outside the crate; each of its four inputs separates; the
  two profiles draw differently from one seed.
- `src/strategies/config.rs`: from twelve members the node picks its pick
  count, above forty among the survivors of the table's gate at the
  table's bucket count; the admission budget is raised where the gate is
  off and holds where it is on; what one node dials under the `cip` set
  the other end admits, and what it could not legally dial is refused.

Shown to fail, one change at a time in a copy of the crate, each restored
afterwards. Every change fails at least one test; none was left standing.

- 13 changes to `src/profile.rs`: each field of the CIP preimage, the zero
  parent, the two refusals, the payload limit, the hash, the signer check,
  the arm each profile takes, the hex reader.
- 11 changes to `src/topic_registry/topic_entry.rs`: the two arms of
  `authorises`, each rule, `Restricted(∅)` read as open, `from_policy`
  normalising, the empty set of the stream not read as open, the two
  halves of a diff.
- 20 changes to the gate entry point, the view and the two call sites: each
  prototype draw sent to another predicate, the ordered arm's direction,
  the CIP arm taking any draw, deciding the topic by its length, admitting
  a pair with no CIP form at one bucket, a wrong or truncated bucket
  count, `select` in both of its conditions, the view's profile fixed, the
  population without the node itself, either seam ignoring the profile,
  swapping the pair or skipping the gate. One line of this list was wrong
  when the package was reviewed: with the view's profile fixed to the
  prototype's where the state builds its view (`NodeState::view`), every
  test passed (`analysis.md`, F30). The tests of W06-9 fail under it now.
- 42 changes to the rules, the two policies and the construction: each
  fixed rule ignored; the table rule off or looked up without the node
  itself; the small-topic rules always the configured value or off by one
  member; each count builder setting a CIP rule; each rule setter doing
  nothing; the population read without the node itself on either seam;
  the CIP draw being the prototype's and the reverse; the CIP seed with
  its index little-endian or absent, without the secret, the key or the
  topic, under another tag, without a length prefix, deciding the topic by
  its length, taking any key; picking without a seed; and in
  `NodeStrategies::cip` a pick count of zero accepted, the flag or either
  side not symmetric, a fixed pick count or budget, either side without
  the table, a publisher seam, the secret ignored, the budget taken from
  the pick count, the secret printed.

What the pin itself sees of the plan's EXP note ("if the pin fails, check
that the builder methods still set the `Fixed` variants") was measured by
running eight of those changes against `tests/experiments_pin.rs` alone:

- It fails, on three to six of its six digests, when a fixed bucket, pick
  or budget rule is ignored, when the selection's or the acceptance's
  bucket builder sets the table rule, and when the prototype's pick draw
  is replaced by the CIP's.
- It passes when `with_pick_count` sets the small-topic pick rule and when
  `with_accept_cap` sets the small-topic budget rule. The pinned sweeps
  have 100 and 120 nodes on their one topic, and above 40 members both
  rules give the configured value. Those two builders are held by the unit
  tests instead: `the_count_builders_set_the_fixed_rules` in each policy
  file, and the pick-set and admissions-budget tests that run on small
  topics (six and seven tests fail under the two changes).

### W06-9 — after the review of the package

The review made seven findings, five of them distinct (`analysis.md`, F29
to F33). What changed:

- `TopicEntry` holds its source, and the stream's diff does not change a
  stated policy (W06-3).
- The module documentation of `src/topic_registry/topic_entry.rs` linked
  `is_open`, which is compiled for the tests only, so the link did not
  resolve in a build of the private documentation. It names `policy` and
  `is_publisher_authorized`.
- W06-5 names the row of appendix A 4 it departs from. W06-8 says which of
  its changes failed no test.
- Eight unit tests are added, 620 to 628:
  - `src/topic_registry/topic_entry.rs`, four: no diff opens a topic stated
    as restricted; a diff leaves each stated policy as stated; an entry of
    the stream and one of a stated policy differ under the same diff; as a
    property, no sequence of diffs changes a stated policy. All four failed
    before the change.
  - `src/state/tests/epoch_context.rs`, three: the view of a state put in
    the CIP profile carries that profile, also after an `Epoch` event;
    through `apply`, such a state dials the survivors of the CIP's gate and
    admits by it, and the prototype profile does otherwise on the same
    state. `NodeState::new` being the only constructor, the tests write the
    profile and the epoch into the state. (Since the review of WP07 the
    three are built on the fixture `cip_state`, through `into_cip` and on
    Ed25519 keys, and write the epoch only: `analysis.md`, F35.)
  - `src/strategies/connection/selection.rs`, one: on a topic of 60 where
    the gate at 8 buckets leaves the node no more than ten peers, the
    small-topic pick rule at `k = 3` picks three.

Shown to fail, one change at a time in a copy of the crate, each restored
afterwards:

- the view's profile fixed to the prototype's in `NodeState::view`: the
  three tests of the state fail;
- the pick rule resolved against the number of survivors and the node: the
  test of the selection fails;
- in `apply_publishers_diff`, the check of the source removed, or replaced
  by "the policy is `Restricted(∅)` and the diff adds nothing" (the
  smallest change the review proposed): the four tests of a stated policy
  fail under either;
- `from_policy` building an entry of the stream: the same four fail;
- `from_publishers` building an entry of a stated policy, and the check of
  the source reversed: the tests of the stream's reading fail, the
  property that an entry answers as the bare set did among them.

## WP09 — CIP-profile message path, drop causes, notifications

Starting commit `46be163`. The prototype profile keeps its bytes and its
behaviour: the pin passes on its recorded digests, and
`tests/prototype_signed_bytes.rs` and the guards named on the task group
pass unedited. A state from `NodeState::new` has no store and no registered
nodes; its messages pass the checks they passed, in the order they passed
them, and its record point writes `seen` and `received` and returns the
`Send` effects it returned. What changed for it: the bytes its publisher
signed are built once where they were built twice, and the hash is taken
from them before the signature is verified where it was taken after. The
hash is the same value (`SHA-256` of `PlainMessage::signed_bytes`), and a
message that fails verification still never enters `seen`.

### W09-1 — the cause of a drop reaches a test beside the effects

- **Design** (PLAN, WP09): the tests go "through `apply`", and "each check
  0 to 6 yields its `DropCause`".
- **Built**: `apply` returns the effects, as before. The two functions it
  runs for a message, `publish_message` and `receive_message`, return
  `(MessageOutcome, Vec<Effect>)`, with `MessageOutcome = Result<(),
  DropCause>`; `handle_publish` and `handle_dissemination` take the second
  half. A test that names a cause calls one of the two; a test of each file
  shows that `apply` returns the same effects for the same event.
- **Reason**: a dropped message has no effect, so through `apply` alone a
  drop for one cause cannot be told from a drop for another, and the cause
  is otherwise only logged; logs are not a test surface. The cause as a
  returned value is also what local publication needs to answer its caller
  (DESIGN 8.4, `Check(DropCause)`).

### W09-2 — the tags of the causes that had none

- **Design** (8.3): `log_tag` gives "the existing strings where one
  exists". For the others the appendices have `publisher_revoked` and
  `malformed_for_profile`, and for the third content of a slot
  `equivocation_excess` (appendix A 3.7, appendix D 3) in one place and
  `sequence_conflict` in another (the publish verdicts of appendix E).
- **Built**: every cause that had a tag keeps it. A cause that had none has
  its variant's name in lower case with underscores: `publisher_revoked`,
  `malformed_for_profile`, `sequence_conflict`, `settled`, `stream_limit`,
  `rate_limited`, `not_participating`. `NotLinked` keeps the existing
  `not_connected`. The tags are log fields and no test reads them (ADR
  0062), but for three: `invalid_signature`, `emitter_not_sender` and
  `invalid_link_signature` leave the node as the cause of a report
  (`Effect::Misbehaved.cause`), and a test writes those out a second time.
  The others were compared with the strings before the change by reading
  the diff. (The package first had a test write every tag out; the review
  took that back, W09-12.)
- **Reason**: one rule for the new tags, and the tag of `SequenceConflict`
  is then the string a publisher is answered with for the same refusal.
- `DropCause` is exported from `src/lib.rs`, as the type a publish verdict
  will carry. `Effect::Misbehaved.cause` stays a string filled from
  `log_tag` (8.3); `Effect::is_handshake_violation` reads the enum, so the
  two string constants of `src/state/link.rs` are gone (the note from
  WP07).

### W09-3 — the standing, the arm no state can reach, and who asks

- **Design** (6.5): `publisher_standing(topic, key)` is the one predicate;
  the plan has it here "without the tip arm".
- **Built**: `Standing { Authorised, NotInSnapshot, RevokedAtTip }`,
  crate-internal, with `refusal()` giving the cause of each. Nothing
  produces `RevokedAtTip` until the view of the chain tip exists; the
  variant and its cause `PublisherRevoked` are there so that the mapping is
  written once, and are tested through `Standing::refusal`. The message
  path asks through a private `standing_under(entry, key)`, because
  `validate_dissemination` already holds the topic's entry and the
  experiments pass through it once per message per node: asking by topic
  would look the topic up a second time. `publisher_standing` is that
  lookup followed by the same function; it has no caller outside the tests
  yet and says so on its lint expectation.
- In the CIP profile an open topic takes the identity keys of the
  registered nodes (`OpenRule::RegisteredNodes`), read from a new field
  `registered_nodes`. `TopicEntry::is_publisher_authorized`, the
  prototype's reading, has no caller left outside its tests and is
  compiled for them only.

### W09-4 — what a snapshot will write is written by the tests

- **Design** (6.5): `topic_retention` is the "retention in epochs of a
  topic live in the current snapshot".
- **Built**: `TopicEntry` gains an optional retention, `retention()` and
  `with_retention(u64)`; `topic_retention` reads it. `registered_nodes`,
  a topic's retention and the index of the epoch are installed with a
  snapshot (WP14). Until then `NodeState::new` leaves the first empty and
  no entry states a retention, and the tests of this package write all
  three into the state, together with the links, which have their own
  tests in WP07. A message reaches the state as the event that carries it.
- **Consequence until WP14**: a CIP-profile state built otherwise than by
  these tests accepts no message on an open topic, there being no
  registered node; on a restricted topic it accepts the listed keys. No
  such state can be built outside the tests (`into_cip` has no other
  caller).
- A stated retention is kept as stated, zero included; the node holds it to
  `1..=max_retention_epochs` where it uses it
  (`RecoveryConfig::retention_for`). `apply_publishers_diff` leaves it.

### W09-5 — `into_cip` validates the recovery settings

- **Design** (6.4): `CipParts` gains `recovery`; where the settings are
  validated is not said.
- **Built**: `into_cip` calls `RecoveryConfig::validate` and returns
  `ProfileError::Recovery(RecoveryConfigError)`, a new variant, before it
  changes the state.
- **Reason**: the store takes its two byte bounds from the settings as they
  are, and its accounting assumes what `validate` enforces (a stream's
  bound no larger than the store's and no smaller than the largest message
  twice). With the check at the one door to the CIP profile no state holds
  a store built from settings that were never checked, whoever built the
  parts.

### W09-6 — the acceptance point in its first form

- **Design** (14.3): `AcceptRefusal { Duplicate, Excess, Settled,
  StreamLimit, RateLimited }`; `accept` emits `Persist` effects, the
  delivery, chain-check notifications and the report of a conflict.
- **Built**: `AcceptRefusal { Duplicate, Excess, NotParticipating }`.
  `Settled`, `StreamLimit` and `RateLimited` are refusals of the stream
  tracker and the acceptance allowance and come with them (WP31); their
  drop causes exist. `NotParticipating` is added: `accept` needs an epoch
  to count the retention from and a store, and a caller could have
  neither. `epoch_context` cannot be `None` yet and `record_and_fanout`
  only calls `accept` on a state with a store, so one test reaches the
  refusal, on a prototype state; the other half becomes reachable with the
  phases of WP14. It maps to the cause of the same name.
- `accept` emits `Notify(Delivered)` and, for a second content,
  `Notify(Equivocation)`, in that order, and nothing else: no `Persist`
  (WP35), no chain check (WP31). `Recovery` holds the settings and the
  store and nothing more: the tracks, the record of conflicting pairs,
  the publishers' cursors and the rest of appendix D 2 come with the
  packages that read them. `Accepted::Delivered.late` is always `false`.
- The list of received deliveries is written when
  `RecoveryConfig::delivery_record` is `Both` and left alone when it is
  `NotificationsOnly` (appendix D 3.2, step D 3).
- **Where the design documents differ**: appendix D 3.2 has `accept`
  return the effects and do the fan-out itself as its step D 8. DESIGN
  14.3 has the signature built here, a `Result` with the effects appended
  to the caller's vector, and the forwarding done by `record_and_fanout`
  after an `Ok`. DESIGN was followed.

### W09-7 — check 5, and the question before forwarding

- **Design** (8.1): check 5 is "the store holds `hash`", check 6 is
  `accept`; appendix D 3.2 has the same question as step A of `accept`,
  before the slot's verdict. 14.3: "Forwarding happens after `accept`
  returns `Ok`, and only when `publisher_standing` is `Authorised`."
- **Built**: check 5 is the first thing `accept` decides, from the store's
  verdict for the slot (`SlotVerdict::Duplicate`), not a separate question
  before it. The slot records a hash whether or not the body is held, so
  this also finds a second content whose body the store could not keep
  (ADR 0058), which "holds" would miss. A hash covers its topic, publisher
  and sequence number, so a held body is always in the slot the verdict
  reads.
- The standing is not asked a second time before forwarding. The same
  transition asked it at checks 2 and 3 and nothing between that answer and
  the fan-out can change it; the second question is for forwarding out of
  recovery, where time has passed, and belongs to the packages that
  forward from there.

### W09-8 — the sink is the event loop's

- **Design** (PLAN, WP09): "`src/node.rs` (sink field, `Notify` arm)".
- **Built**: `Node::new` makes a sink that keeps nothing and moves it into
  the event loop, which hands it to the executor; `Node` has no field for
  it.
- **Reason**: nothing but the loop reads it, and a field nothing reads
  needs a lint allowance. `Node::from_parts` (WP18) takes the
  application's sink and passes it the same way. DESIGN 6.4 has the
  behaviour: "executed by `Node` through a sink that is a no-op for
  `Node::new`".

### W09-9 — a message the store does not record

- **Design** (14.3): "Forwarding happens after `accept` returns `Ok`". ADR
  0058 has, under what WP09 has to expect, that the first form of the
  acceptance point delivers and forwards "a second time" a message the
  store has forgotten.
- **Built**: forwarding happens after `accept` returns `Ok` and says that
  the store records the message in its slot once it is accepted
  (`Accepted::Delivered.recorded`, a field the design's type does not
  have). A message the store does not record is accepted and delivered to
  the node's application, and is sent on no link. This holds for the
  node's own publications too: `publish_message` answers `Ok` and the
  effects carry no `Send`. The operator's log has an event for each such
  message, a warning for a publication made at the node
  (`publication_not_sent`) and an informational one for a peer's delivery
  (`message_not_forwarded`); nothing else tells a caller until the answer
  to a publication exists (WP26, `forwarded_to`).
- **Reason**: the acceptance point in this form knows what the store holds
  and nothing else, and the store forgets a slot with its last body (ADR
  0058). A message it does not record is therefore the first content of an
  empty slot every time it arrives, not only the second time. If it were
  forwarded, every copy that came back would be forwarded again, and
  wherever the links form a cycle the message would never stop: between
  four nodes that are all linked, the copies in flight doubled every round
  (1, 3, 6, 12, 24, 48 in the test before the change, which stops at six
  rounds; the review's probe ran to 6,144). The CIP ends flooding by
  duplicate suppression ("Dissemination, recovery and retention"), so a
  node may forward only what its duplicate suppression will know again. The
  same paragraph has the cache hold what a node accepts "for forwarding".
- **What the store does not record**:
  - a first content whose body is larger than the stream bound or than its
    topic's share. Under the default settings a share is smaller than the
    largest message only beyond 8,160 topics;
  - a first content below a stream that is at its bound: the stream bound
    evicts from the lowest sequence number upwards, so the body just
    inserted is the one that leaves. Under the default settings a stream
    is at its bound with 255 messages of the largest payload
    (16,776,960 of 16,777,216 bytes), and any linked peer can then send a
    validly signed message of that publisher with a lower sequence number.
    This is the case a linked peer reaches without unusual settings;
  - a new message, at the head of its stream and below both bounds, that
    is the body its topic's share evicts. A topic over its share loses the
    body that expires first in its largest stream, the lowest publisher
    key among streams of one size. A message that is alone in its stream
    is that body when no other stream of the topic is larger. Limit 5 has
    what this takes;
  - any other content, first or second, evicted with the rest of its slot
    in the insertion that brought it: a message that expires before the
    other bodies of its stream, or with them at a lower sequence number,
    when that stream is the largest of a topic over its share.
  A second content whose body cannot be held is recorded in its slot (ADR
  0058) and is forwarded as before.
- **Limits that remain until the stream tracker (WP31)**, each asserted by
  a test so that WP31 has to turn it round. The first three are of what a
  node delivers and reports; the last two are of forwarding, which until
  then depends on what the store can keep:
  1. A message the store does not record is delivered again every time it
     arrives again: the application is told more than once, and under
     `DeliveryRecord::Both` the list of received deliveries grows by one
     entry each time (W09-12, on that list). On an arrival the store does
     not record, it costs the sender one message per delivery and reaches
     only the nodes the sender sends it to. Limit 4 is the arrival the
     store does record.
     `a_first_content_the_store_cannot_hold_is_delivered_and_never_forwarded`,
     `a_message_below_a_full_stream_is_delivered_and_never_forwarded`.
  2. Contents for one sequence number that the store does not record are
     each a first content: none is marked with `conflicts_with` and no
     `Equivocation` is reported, however many there are. None is
     forwarded.
     `until_positions_are_tracked_contents_below_a_full_stream_are_each_the_first`.
  3. The ceiling of two contents per topic, publisher and sequence number
     (CIP, "Duplicate suppression": a node MUST NOT forward more than two)
     and the report hold while the store holds a body of the slot, as ADR
     0058 says of the store. After a byte bound has evicted both bodies, a
     third and a fourth content for that sequence number are accepted and
     forwarded as a new pair, and reported as one. Either bound does it,
     and each further pair takes the publisher's signature on its two
     contents. Where the stream bound empties the slot it also takes the
     messages that push the publisher's stream past the bound again,
     about the stream bound in accepted bytes for each further pair:
     `until_positions_are_tracked_the_ceiling_ends_with_the_last_body_of_a_slot`.
     Where the topic's share empties it, the bytes are other publishers':
     the pair's stream has to be the largest of a topic at its share, and
     the further pair then costs its publisher nothing but the two
     signatures:
     `until_positions_are_tracked_the_ceiling_ends_when_other_publishers_fill_the_topic`.
  4. A message the store recorded and has since let go of is a first
     content again, and if the store can record it on a later arrival it
     is delivered and forwarded again, by every node that had let go of
     it: one copy crosses the whole mesh once more and is delivered at
     every node. It ends like any dissemination, each node recording the
     message, so it is one crossing for each replay the stores can record
     and not a loop. Any linked peer can send the copy; it needs no key,
     the message being the publisher's own. The store can record the
     replay when the replayed body is no longer the one a byte bound
     evicts: after a change of epoch it expires later than the other
     bodies of its stream, so the share takes one of those in its place
     (and that one can be replayed in its turn: in the test, two crossings
     in every epoch from two messages, and none from a second replay in
     the same epoch); and within an epoch once another stream of the topic
     has outgrown its own. Both need a topic at its share, which under the
     default settings is 512 MiB divided by the subscribed topics. Nothing
     expires a body yet (the store is told of an epoch's install with the
     tracker, WP31), so a replay after expiry is not reachable before the
     tracker is there to refuse it.
     `until_positions_are_tracked_a_forgotten_message_crosses_the_mesh_again_in_a_later_epoch`
     (four nodes, every pair linked: the copies per round are 1 in the
     epoch the message was forgotten in and 1, 3, 6 in each later epoch,
     with four deliveries),
     `until_positions_are_tracked_a_forgotten_message_is_forwarded_again_once_another_stream_is_larger`.
  5. A new message is not forwarded when the store cannot record it, and
     the store cannot record a message that is alone in its stream when
     its topic is at its share and no other stream of the topic is larger
     (the third case above). Such a message is below both byte bounds and
     carries the highest sequence number of its stream. It is delivered
     and sent on no link at every node whose store is in that state, the
     node it was published at included: where all are, it never leaves the
     first node, and a publisher's new publications go nowhere while
     `publish_message` answers `Ok`. Among streams of one size the lowest
     publisher key is the one stopped, every time. Under the default
     settings and one subscribed topic a share holds 8,160 messages of the
     largest payload, so it takes at least 8,160 other streams of one
     such message each to stop a publisher's largest message, and more
     streams of smaller bodies to stop a smaller one; fewer as the share
     shrinks with every subscribed topic or with a smaller store. That is
     unlikely on a devnet and reachable with small stores, many topics or
     many small publishers. On an open topic, whoever holds enough
     registered identities to fill the share with streams no smaller than
     a chosen publisher's messages stops that publisher's dissemination
     at the nodes whose stores they fill. Before the condition on
     forwarding these messages were forwarded, and circulated without end
     like any message no node records; in the design's final form (14.3)
     they are forwarded and a returning copy is dropped as settled.
     `until_positions_are_tracked_a_new_message_the_topics_share_evicts_is_not_forwarded`
     (a peer's deliveries and the node's own publications),
     `until_positions_are_tracked_among_equal_streams_the_lowest_key_is_not_forwarded`,
     `until_positions_are_tracked_a_new_message_can_stop_at_the_first_node`
     (four nodes, every pair linked: one copy and one delivery for each of
     three new messages).
  DESIGN 17 has "Equivocation flooding: two contents per (topic,
  publisher, sequence); evidence bounded". Until WP31 that row holds
  subject to limits 2 and 3. Its row "Store exhaustion by one publisher or
  one topic" bounds the store's bytes as designed; until WP31 a full topic
  share also decides what is forwarded (limits 4 and 5), which the design
  does not intend.
- **What the tracker changes**: an accepted position is then known without
  its body, so the second arrival of 1 is `Settled` and dropped, the
  further contents of 2 and 3 arrive at positions the tracker knows to be
  accepted, and the replay of 4 is `Settled` at every node that accepted
  the message, whatever its store holds now. Limit 5 closes only if WP31
  also forwards a message the tracker has accepted and the store does not
  record, as appendix D 3.2 does (its step 8 follows every acceptance):
  the condition on forwarding built here cannot stay as it is. What makes
  that safe is that a returning copy is refused by the tracker;
  `a_message_no_node_records_does_not_circulate` has to keep passing,
  also for a stream whose track the limit on streams per topic removed.
- **Not built here**: keeping the two hashes of a slot after a byte bound
  evicted its bodies, which would close limit 3 in the store. The store's
  metadata is bounded by its bodies today (ADR 0058); slots without bodies
  need a bound of their own, which is the bounded record of DESIGN 14.1
  and 14.2 and is WP31's.

### W09-10 — files changed beyond the plan's list

The plan lists `src/state/drop_cause.rs`, `src/state.rs`,
`src/state/recovery.rs`, `src/recovery/mod.rs`, `src/node.rs`,
`src/experiments/driver.rs` and `src/state/tests/cip_message.rs`. Also
changed:

- `src/lib.rs`: `DropCause` exported and described.
- `src/state/link.rs`: the handshake's drops take a `DropCause`; one
  function logs a drop and reports the two causes that are violations.
- `src/profile.rs`: `ProfileError::Recovery`.
- `src/topic_registry/topic_entry.rs`: the retention (W09-4);
  `is_publisher_authorized` for tests only (W09-3). The comment of
  `src/strategies/acceptance/mod.rs` that named it now names the policy.
- Tests: `src/state/tests/drop_causes.rs` (new: the causes of the
  prototype's path), `src/state/tests/mod.rs` (the fixture takes recovery
  settings; the helpers that read effects name the new variant),
  `src/state/tests/connection.rs` and `src/state/tests/cip_link.rs` (the
  same two adjustments).

### W09-11 — tests first, tests beyond the plan's list, and what was shown to fail

- **First**: the package is three commits of code, each with its tests
  written before it. The causes: the enum's own tests and the eleven of
  `drop_causes.rs` did not compile before the enum existed; they pin what
  the path did. The standing: five of eight tests failed against a
  predicate that authorised everybody. The message path: 18 of the 38
  tests then in `cip_message.rs` failed against an acceptance point that
  refuses everything and a retention that is never stated; of the 20 that
  passed, eight were the standing's and twelve assert a refusal the path
  already made, the construction, or what a prototype state does.
- **Beyond the plan's list**: the publish path beside the receive path for
  every check; a pending dial and a link on another topic at check 0; a
  restricted topic whose listed key is not a registered node's; the payload
  limit from both sides and a topic given by a name at check 4, with the
  verifier's count; a known hash under another signature that verifies
  (verified, then a duplicate, the held copy unchanged); a duplicate from
  another peer and by publication; the node's own second and third
  publication; the retention from the topic, from the default, clamped, and
  counted from the node's epoch; `NotificationsOnly`; the store's two
  bounds each in its role; a first and a second content the store cannot
  hold; `into_cip` with settings out of bounds; `accept` on a state with no
  store; the executor's arm, in `src/node.rs`, with the sink receiving each
  notification in the batch's order between the sends. "No state change"
  is asserted on every field of the state a message could touch and on
  what the store says of the messages in the test.
- **The property**: a prototype state is fed up to 60 steps drawn from
  registry and membership events, readiness, heartbeat, epoch, shutdown,
  the eight control messages of both handshakes, a link message, and
  deliveries and publications, a fifth of them with a payload changed
  after signing, over two topics and four nodes, under either handshake.
  No effect is a notification and the state gains no store. A fixed script
  of the same steps beside it records a publication and a delivery and
  drops two duplicates, so the steps do reach the record point. (The
  scripts seldom did: W09-12 has what the review found and what the
  property is now.)
- **Shown to fail**, one change at a time in a copy of the source outside
  the checkout, each run against the tests of `state::`, `node::`,
  `recovery::` and the topic entry: 53 changes. 26 to the message path
  in `src/state.rs` (each check skipped, weakened or reported under
  another cause; the fast path removed, deaf to the signature, or severing;
  the signature read before the cheap checks; verification over the
  prototype's bytes; the prototype's hash on the CIP path; a drop that
  writes state; a drop that severs; the mirror half kept; forwards before
  notifications; no split horizon; a prototype state with a store and a
  CIP state without one), 22 to `src/state/recovery.rs` (each verdict
  taken for another; each field of the delivery and of the report; the
  list written always or never; the retention unclamped, ignored or one
  more; the epoch; a refusal that writes state; a second content left out
  of the store), three to the topic entry, one to `Recovery::new` and one
  to the executor. Every one fails at least one test.
- **What the round changed.** While the changes were being listed, before
  any was run: the two byte bounds of the settings handed to the store in
  each other's place would have passed every test, the fixtures having
  equal bounds or messages far below both.
  `the_store_is_bounded_per_stream_and_in_total_as_the_settings_say` was
  added for it and the change then fails it. The message of the commit
  that adds the acceptance point counts "18 of the 41 tests of
  `cip_message.rs`"; the file had 38 tests then, 41 being what a filter on
  the name matched across the crate. The count here is the right one, and
  the message cannot be changed without rewriting history.

### W09-12 — after the review of the package

The review made eight findings, seven of them distinct (`analysis.md`,
addendum 13). What changed:

- **Forwarding** follows an acceptance the store records (W09-9, which is
  rewritten: it said such a message was accepted, delivered and forwarded
  "a second time", and named a body larger than a topic's share as the
  case). Six tests, all failing before the change:
  `a_first_content_the_store_cannot_hold_is_delivered_and_never_forwarded`
  (the package's test of the limit, turned round),
  `a_publication_the_store_cannot_hold_is_delivered_and_sent_to_nobody`,
  `a_message_below_a_full_stream_is_delivered_and_never_forwarded` (the
  default settings, 255 messages),
  `a_message_no_node_records_does_not_circulate` (four nodes, every pair
  linked: the copies per round were 1, 3, 6, 12, 24, 48 before the change
  and are 1 after it),
  `a_second_content_that_leaves_with_the_first_is_reported_and_not_forwarded`
  and
  `until_positions_are_tracked_contents_below_a_full_stream_are_each_the_first`.
  A seventh,
  `until_positions_are_tracked_the_ceiling_ends_with_the_last_body_of_a_slot`,
  passed before and after: it asserts limit 3 of W09-9, which this change
  does not close.
- **The property** `a_prototype_state_never_emits_a_notification` drew its
  scripts for a state that knew no topic, no member and no link, so a
  script reached the checks behind the link gate only where its own steps
  had built a link first: the review counted one script in 4,000 that
  recorded a peer's delivery and none that severed a link, and a
  notification added beside the report of a severed link passed. Every
  script now begins on a state with both topics registered and subscribed,
  three members and active links with two of them on both topics, built by
  the events a node is fed, and seven deliveries in eight name a peer the
  script began linked with. `the_scripts_reach_the_message_path` counts,
  over 400 scripts drawn as the property draws them with a fixed seed, how
  many record a peer's delivery (245), drop a duplicate at the record point
  (74), sever a link (125) and record a publication (256), and asserts a
  floor for each. The fixed script beside the property reaches a
  publication, a peer's delivery, a duplicate of each, a peer without a
  link and a severed link, in both handshakes.
- **The tags**: three tests of `src/state/drop_cause.rs` asserted the
  string of every cause's tag or its form. Sixteen of the nineteen tags
  are read by the log and by nothing else, and the constitution has no
  test assert on a log field; ADR 0062 says of these tags that no test
  reads them. One test now writes out the three tags that leave the node
  in an effect (W09-2). The tests that the list of causes is complete,
  that no two share a tag, and of the two handshake violations are as
  they were. When a publication's refusal is answered with a cause's tag
  (DESIGN 8.4), the tags it can carry become values a caller reads, and
  their tests come with that package.
- **A citation**: the documentation of `authenticate` began "Check 4 of
  the message path", a number only DESIGN 8.1 defines. It says what the
  step is.
- **The list of received deliveries** is not changed. Under
  `DeliveryRecord::Both`, the library's default (DESIGN 14.10), every
  accepted message is appended to `NodeState.received`, which nothing
  bounds or drains and which the store's byte bounds do not reach: an
  authorised publisher, and with limit 1 of W09-9 any linked peer, grows
  it. The design has the runtime set `NotificationsOnly` (appendix E,
  start-up step 4); no constructor does so yet, there being none for the
  CIP profile outside the tests. The notes on WP18 and WP28 in `tasks.md`
  carry it.

Shown to fail, one change at a time in a copy of the source outside the
checkout, each run against the tests of `state::`: twelve changes, each of
which fails at least one test.

- The condition on forwarding: removed (the six tests above); read as "the
  body is held" (the second content the store cannot hold is then not
  forwarded, one test); not applied to the node's own publications (two);
  read as "a second content, or held" (the second content that leaves
  with the first, one); never true (twelve); true for first contents only
  (four).
- A notification added to the prototype's path, each caught by the
  property and by at least one other test: beside the report of a severed
  link (the change that passed before); where a delivery finds no link;
  where a delivery fails a check before the signature; where a
  publication fails a check; at the record point for a duplicate; at the
  record point for a new message.

### W09-13 — after the check of the fixes

The check of the fixes of W09-12 made five findings (`analysis.md`,
addendum 14). All five are confirmed against the code, each by a test. One
changes code, an event in the operator's log. The others are of what
W09-9, the ledger, ADR 0058 and two notes in `tasks.md` said: the
condition on forwarding closed the loop and left two consequences that
those texts did not state, and three of their sentences denied the first.

- **Stated now, as limits 4 and 5 of W09-9**, with the tests that assert
  them for WP31 to turn round: a message the store let go of crosses the
  mesh again once a store can record it (two tests), and a new message the
  store cannot record is not forwarded, a node's own publications among
  them (three tests). Limit 3 names either byte bound, with a test of the
  topic's share emptying a slot at no cost to the publisher of the pair.
- **Corrected**: limit 1 said such a message "reaches the nodes it sends
  to itself", which holds for an arrival the store does not record and not
  for a later one it does; the note on WP31 said "nothing the store
  forgets circulates"; the ledger's F74 said what remained was "one
  delivery for each copy the sender itself sends". W09-9 called the
  replay below a full stream "the case that matters". The note on WP26
  said that with sequence numbers taken from the cursor an unforwarded
  publication "needs a body larger than the stream bound or the topic's
  share": a publication at the next sequence number, below both, is
  unforwarded under limit 5, and WP26 has to answer for it.
- **Not changed**: the condition on forwarding, and the store's rule for
  what a topic over its share loses. Without the condition a message no
  node records never stops (the tests of limit 5 then fail on the copies
  per round, as `a_message_no_node_records_does_not_circulate` does).
  Exempting the body just inserted from the share would let one publisher
  with a new stream push out every other publisher's bodies of the topic,
  where the rule has the largest stream pay; ADR 0058 lists the exemption
  among the alternatives it did not take.
  Sending a node's own unrecorded publication on its links, and nobody
  else's, would end too, and reach the node's neighbours and no further
  where the stores are alike; it was not taken, being a third rule for
  what WP31 replaces. What closes both limits is a node that knows an
  accepted position without its body, which is the tracker.
- **The log**: `record_and_fanout` returned `Ok` for a message it did not
  forward and logged nothing, so neither the operator nor a caller could
  tell. It logs `publication_not_sent` as a warning for a publication made
  at the node and `message_not_forwarded` at the level of a drop for a
  peer's delivery, each with the topic, the publisher and the sequence
  number. No test reads them. `Node::publish` returns nothing for any
  publication, dropped or accepted; the answer to a caller is WP26's.

Shown to fail, one change at a time in a copy of the source outside the
checkout, against the tests of `state::tests::cip_message`: nine changes.
Each of the six new tests fails under at least two of them.

- The condition on forwarding removed (eleven tests fail, five of the six
  new ones among them); never true (eighteen); true for every first
  content (ten); not applied to the node's own publications (three, one
  of them new); read as "the body is held" (one, as before).
- The store told a fixed epoch in place of the node's (three, among them
  the replay in a later epoch).
- The share taking the body that expires last (three, all new), a body of
  the smallest stream (the six new ones), or nothing on an insertion (the
  six new ones).

## WP10 — Chain value types, Plutus Data, datums

Starting commit `b48bf56`. New module only (`src/chain/`); nothing the
prototype profile or the experiments run was touched, the pin digests are
unedited, and no dependency was added.

### W10-1 — the error for bytes that are not Plutus Data is typed

- **Design**: `DatumError::Cbor(String)` (appendix B 2.4).
- **Built**: `DatumError::Cbor(CborFault)`, with `CborFault` one of
  `Truncated`, `TrailingBytes`, `TooDeep`, `TooManyNodes`, `Unsupported`
  (text, a float, a simple value, a tag that is neither a constructor nor a
  big integer) and `Malformed` (an item in a place that cannot hold it, an
  unassigned head, a break with nothing to end). The message is the
  design's, "not well-formed Plutus Data: …", with the fault's own text.
- **Why**: the plan lists each refusal as a test (trailing bytes, depth 17,
  more than 100,000 nodes, floats and text), and a test has to say which
  rule refused an input: a list one over the node limit that was refused
  for its depth would pass a test that only asks for an error. With a
  string the tests would compare message text. A fixed set of faults also
  means no text is ever built from chain bytes.
- A big integer beyond 128 bits is well-formed Plutus Data that
  `Int(i128)` (the design's type) cannot hold. `decode` does not refuse
  it: it gives the end of the range the integer lies beyond,
  `Int(i128::MAX)` or `Int(i128::MIN)`. No field of a datum is wider than
  64 bits, so each integer field refuses either end as `Range` under the
  field's own name, and an element of the endpoint list that holds one, or
  is one, is malformed and left out like any other (W10-4). What is lost
  is which integer the datum held; nothing in the crate reads a decoded
  `Int` as a number without first holding it to 64 bits or to a port.
  **As first built** `decode` refused such an integer as
  `Range { what: "integer" }`, and this entry said that no datum the
  design accepts was refused by it. That was false for the endpoint list:
  a node datum with an endpoint whose port is 2^127 was refused whole,
  the same datum with a port of 2^127 − 1 kept with the endpoint left
  out, against DESIGN 11.2 ("a malformed endpoint is skipped", and in
  appendix B 2.4 "it does not invalidate the entry"). The review of the
  package found it (`analysis.md`, F61).

### W10-2 — where the design documents differ, and which was followed

- `NetworkKind` and `ClockAnchor` are in `src/chain/types.rs` (DESIGN 3.1
  and 11.1). Appendix B 2.1 and 2.5 put them beside the chain source. The
  schedule, the beacons and the slot clock of WP11 need them, and the
  source arrives with WP13. `ChainError` and `ChainSource` are not built
  here (WP13). WP11 has since defined `ChainError`, in
  `src/chain/source.rs`, because its nonce source returns it (ADR 0053);
  `ChainSource` is still WP13's.
- `Hash28` and `Hash32` are defined in `types.rs` (DESIGN 11.1), not in
  `datum.rs` (appendix B 2.4). The output reference is `OutputRef`,
  re-exported from `cip::topic_id` (DESIGN 3.2); there is no `OutRef`.
  `ChainTx` has `required_signers` (DESIGN 11.1).
- `BeaconSource` is defined in `src/chain/datum.rs` (appendix B 2.4: "the
  datum enum"). DESIGN 10.3 shows it in the listing of
  `src/epoch/beacon.rs` with the comment "decoded from the parameter
  datum". It has to exist for `ParametersDatum`, which is this package's.
  **For WP11**: `fixing_slot` and `ledger_epoch_of` are an inherent `impl`
  in `src/epoch/beacon.rs` on this type; the type does not move.
- `DatumError` is defined in `src/chain/plutus_data.rs` (appendix B 2.1),
  because `plutus_data::decode` returns it, and re-exported from
  `chain::datum` (appendix B 2.4 lists it there).
- The pending change is held to `t_epoch ≥ 1` and
  `effective_from > anchor_epoch`, and the ledger beacon to
  `epoch_length ≥ 1` (the layout of appendix B 2.4). DESIGN 11.2's layout
  is the shorter one and omits the three comments, and says the functions
  are those of appendix B. `EpochSchedule::from_parameters` (WP11) keeps
  its own checks: a `ParametersDatum` can also be built by hand, for a
  devnet genesis.
- `src/chain/mod.rs` re-exports the value types, the datum types and
  functions, `PlutusData` and `CborFault` (appendix B 2.1: "re-exports").
  `plutus_data::decode` and `encode` are not re-exported: under
  `chain::` the two names would not say what they decode.

### W10-3 — what the decoder accepts, stated where the design is silent

DESIGN 11.2 has one sentence. What was built, and tested, beyond it:

- **Depth.** The datum itself is at depth 1; a field, an element, a key or
  a value is one deeper than what holds it. Sixteen levels decode. A
  seventeenth is refused whatever it is, also an integer or an empty list.
- **Nodes.** Every constructor, integer, byte string, list and map counts
  one, at any depth. The chunks of a byte string, the byte string of a big
  integer and the pair under tag 102 are encoding, not values, and do not
  count.
- **Heads of any width.** A length, a count, a tag or an integer need not
  be in its shortest form. The ledger keeps a datum's bytes as written and
  a validator sees the value, so a reader that refused them would disagree
  with the validator about which entries exist.
- **Tag 102** is accepted for every index, also one that has a compact
  tag, and its pair may be definite or indefinite. A map decodes, definite
  or indefinite (the type has `Map`); no datum layout has one, so a map in
  a datum is a `Kind` error.
- **Big integers** may have leading zero bytes and may be chunked.
- **Byte strings**: a definite string or a chunk of any length the input
  holds is accepted. The encoder never writes a chunk over 64 bytes, as
  the design says; the ledger's own decoder is understood to refuse a
  longer one, which could not be checked here against the ledger's code.
  Accepting them admits only bytes the ledger would not have carried.
- **Memory.** A decoded value takes 32 bytes, and a vector's first
  allocation holds four elements, so a list, a constructor or a map with
  one element reserves 128 bytes for it. `decode` therefore holds at most
  about 128 bytes for each value, 12.8 MB at the limit of 100,000 values,
  and for a moment, while a vector grows, up to half as much again. A
  value can take one byte of input, so a small input holds up to about
  128 times its own length. Measured with a counting allocator around
  `decode`: 6,666 chains of fourteen one-element lists around an integer
  (99,992 bytes of input) hold 12,207,616 bytes, 122 for each byte of
  input; 33,333 one-pair maps (100,001 bytes) hold 10,630,400; 49,999
  one-element lists (100,000 bytes) hold 8,497,024; a flat list of 99,999
  integers holds 4,194,304 and reaches 6,291,456 while it grows; 8,191
  one-element lists (16 KiB) hold 1,310,592, 80 times the input. On top
  of that comes the content of the byte strings: the length of a definite
  string, and for a chunked one at most twice its length reserved, so not
  more than twice the input. A vector grows as elements arrive, never from
  a stated count, and a stated length is checked against the bytes that
  remain before they are copied, so the bound does not depend on what the
  input states. **As first written** this entry gave 32 bytes for each
  value and at most twice that reserved, which is 6.4 MB; the review
  measured twice that (`analysis.md`, F62). There is **no limit on the
  length of the input itself**: the caller already holds it. **For WP16
  and WP37**: whatever reads a record from the devnet file or a response
  from the indexer bounds the size of an inline datum before it reaches
  `TxOutput::inline_datum`, and sizes that bound, and the number of datums
  it decodes at once, from these figures: about 128 bytes held for each
  byte of a small datum, 12.8 MB and the byte strings for one datum of any
  length.
- **Recursion** is bounded by the depth limit: a million nested arrays are
  refused at the seventeenth without recursing further.

### W10-4 — the datum rules, stated where the design is silent

- **A malformed endpoint** is any element of the endpoint list that is not
  `C0 [ C0 [name] | C1 [B4] | C2 [B16], port ]` with a name and a port
  within their rules: also an integer, a list, another constructor. It is
  left out. An integer of any size is Plutus Data, so an element whose
  port, host or own value is an integer beyond 128 bits is left out too
  (W10-1). If the endpoints field is not a list, or any item anywhere in
  the datum is not Plutus Data (a host name as CBOR text, as the CIP's
  schema writes it), the datum is refused whole.
- **Eight** are kept of the well-formed endpoints; a malformed one does
  not take a place.
- **A host name** is checked for its length (1 to 255 bytes) and its
  characters (ASCII letters, digits, `-`, `.`) and nothing else: not for
  empty labels, a leading hyphen or two dots in a row. **For WP17 and
  WP22**: the dialler treats it as untrusted text.
- **An endpoint is held to no class of address.** The layout is the
  design's and has no such rule. An address may be loopback, link-local,
  private, unspecified, multicast or broadcast (the design's own node
  fixture has `127.0.0.1`; `0.0.0.0` and `255.255.255.255` are among the
  tested well-formed endpoints). A name may be the text of an address in
  any spelling its characters allow and some resolver reads as one
  (`127.0.0.1`, `0x7f.1`, `2130706433`, `169.254.169.254`), or
  `localhost`. Whoever pays
  one deposit chooses up to eight such targets, and every node whose
  selection picks that identity dials them. **For WP17 and WP22**: the
  control is the address policy of appendix C 2.6 (step 3; its gap G10
  states the attack), and it has to be applied where that step puts it:
  to every socket address after resolution, of a literal and of a name
  alike, never to the kind of host the datum gave. An address the policy
  refuses is a failed attempt for that identity (step 5: backoff), not a
  reason to resolve again.
- **No upper bound on the number of topics or of publisher keys** beyond
  the node limit. Appendix E (C-N5) asks the validator for at most 64
  topics; the reader does not rely on it. A topic or a key listed twice is
  held once.
- **The datum types have public fields**, as the design gives them, so a
  value can be built that `decode_*` would never return (no topic, nine
  endpoints, an epoch length of zero). Chain bytes reach these types only
  through `decode_*`, which holds every rule; the `encode_*` functions
  write the value they are given, and the module documentation says so.
- **The fixtures** are the design's bytes. They were computed by a script
  outside the crate from the values the design states, and compared with
  the design's text: equal for `node`, `topic` and `topic-indefinite`, and
  for `parameters` equal to appendix B's vector with the header `8b` and
  the byte `02` after the deposit, as DESIGN 11.2 says. As appendix B
  notes, none of them was produced by a compiled validator.
- The fixture's ledger beacon has `zero_epoch = zero_slot = 0`, so it
  cannot show the order of those two fields.
  `the_ledger_beacon_names_an_epoch_and_then_its_slot` holds a second
  vector, `(4, 345600, 86400, 34560)`.

### W10-6 — the datum reader is the crate's own, not `minicbor`

- **Design**: DESIGN 18 lists `minicbor` as used by "message, wire,
  datums, devnet log, persistence", and appendix B 2.1 names it among this
  area's dependencies.
- **Built**: `src/chain/plutus_data.rs` reads and writes CBOR itself: the
  head of an item (major type, argument, the indefinite marker), lengths,
  tags and breaks. `minicbor` is in the build since WP04 and is used by
  `cip::message` only; nothing under `src/chain/` uses it.
- **Why**: what this reader has to do is its own walk over every head
  whichever library reads the head. It counts depth and values and stops
  at either limit before it reads further; it takes non-shortest heads,
  indefinite arrays, maps and byte strings, tags 2 and 3 over a chunked
  byte string, tag 102 and the two ranges of constructor tags; it sizes
  nothing from a stated length or count; and it answers each refusal with
  one of six faults that the tests assert (W10-1), where the library's
  error tells the end of the input and a type mismatch apart and little
  else. Reading a head is some twenty lines; the walk, the limits and the
  faults would be the same code around the library's token reader.
- **Cost**: a second CBOR reader in the crate, with its own tests (W10-5)
  and no shared code with the message codec. The two read different
  things: the message codec takes one canonical form and refuses the
  rest, this one takes every form a ledger carries.
- **For WP13**: ADR 0054 records the choice, so that the table of
  DESIGN 18 and the code agree on record. **For WP16 and WP35**: the
  devnet log and persistence use `minicbor` as the design says; this
  entry is about datums only.

### W10-5 — tests first, tests beyond the plan's list, and what was shown to fail

- **First.** The tests of `plutus_data.rs` were run against `decode` and
  `encode` that returned an error and nothing: 24 of 27 failed (the three
  that passed are the two tests of `types.rs` and the no-panic property,
  which a decoder that refuses everything satisfies). The tests of
  `datum.rs` were run against `decode_*` that parsed the Plutus Data and
  then refused, and `encode_*` that wrote an empty list: 45 of 51 failed.
  The six that passed need nothing from the datum layer: the fixture files
  against the bytes held in the test, trailing bytes, every truncation of
  a fixture, the two limits inside a datum (all four are refused by the
  Plutus Data layer, which was already there), a strict prefix of an
  encoding, and the no-panic property.
- **Beyond the list**: hand-written vectors for every scalar form in both
  directions; every refusal asserted with its fault; both limits at their
  boundaries in every way a value can hold another (property over nine
  kinds of nesting); a million levels in eight forms; the node limit
  across two levels and against chunks, big integers and tag 102; a stated
  length or count beyond the input; properties against a second encoder,
  written apart from `encode`, that writes every accepted form; at the
  datum level, every integer field (18) negative, over 64 bits, at
  `u64::MAX` and of another kind; every hash and key (10) at four other
  lengths; every constructor place (14) with an index it does not have,
  one field more, one fewer, none, and another kind of value; each minimum
  at zero and at one, and zero where there is no minimum; the alternatives
  the fixtures do not use; a datum of one kind given to the decoder of
  another; plain CBOR as the CIP's schemas write it; appendix B's
  ten-field parameters refused; 35 malformed endpoints; the endpoint rule
  as a property over lists of well-formed and malformed elements.
- **Shown to fail**, one change at a time in a copy of the source outside
  the checkout, each run against the tests of `chain::`: 43 changes to
  `plutus_data.rs` and 51 to `datum.rs`. Every one fails at least one
  test. Three of the 43 (an element, an indefinite element or a map key
  read at its container's depth) are caught by the million-level test,
  which ends the test process with a stack overflow rather than an
  assertion; the nesting property catches the same changes when it is run
  alone.
- **What the round changed.** In `plutus_data.rs`: a vector meant for "a
  negative constructor index under tag 102" was refused for its second
  element and so passed with the index check removed; corrected. A check
  of a stated count against the bytes that remain was removed from the
  decoder: with no vector sized from the count, no input behaves
  differently without it (a count the input cannot hold ends at the first
  missing element), so no test could hold it. In `datum.rs`: a host name
  whose bytes are all Latin-1 letters and valid UTF-8 (`ê`), and a fourth
  kind of host with a well-formed address or name, were not among the
  malformed endpoints, and two changes passed without them; added. The
  second ledger-beacon vector above was added for the same reason.
- **After the review** (`analysis.md`, Addendum 11): the test that a big
  integer beyond 128 bits is refused became the test that it is held as
  the end of its range (W10-1), and two tests were added to `datum.rs`
  that write such an integer as bytes, since no `PlutusData` holds one:
  in each of the 18 integer fields, and in five places of an element of
  the endpoint list. All three were written first and failed against the
  reader as it was. No change was tried against them in a copy of the
  source; what they were seen to fail for is the old behaviour.
