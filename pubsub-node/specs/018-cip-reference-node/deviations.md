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

## WP12 — Epoch inputs, snapshot digest, narrowing

Starting commit `46be163`. New code only (`src/epoch/inputs.rs`,
`src/chain/snapshot.rs`); nothing the prototype profile or the experiments
run was touched, the pin digests are unedited, and no dependency was added.
No byte of the digest's layout and no rule of the narrowing is changed.

### W12-1 — the digest of a snapshot is an `Option`

- **Design**: `snapshot_digest(snapshot: &RegistrySnapshot) -> [u8; 32]`
  (appendix B 2.6), over a layout in which every key and every topic
  identifier is 32 bytes (DESIGN 10.1).
- **Tree**: a snapshot's keys are `PublicKey` and its topics `TopicId`
  (DESIGN 10.1), and its fields are public. A `PublicKey` holds bytes of any
  length, and a `TopicId` is a name or an identifier (DESIGN 3.2). So a
  snapshot can be built that the layout has no place for, and the function
  has to say what it does with one.
- **Built**: `snapshot_digest` returns `Option<[u8; 32]>`. It is `None` when
  a node key or a publisher key is not 32 bytes long, when a topic (an
  entry's, or one a node lists) is a name, or when a list has more elements
  than the layout's `u32` counts. This is how the crate's other CIP
  constructions answer a value with no CIP form (`PlainLink::signed_bytes`;
  W06-1, W06-4).
- **Why the bytes are not written as they are held**: the layout counts its
  lists and gives no element a length, so a key of another length moves
  every byte after it, and two different snapshots could then share one
  preimage. A name of 32 bytes has the bytes of an identifier (W03-4), so
  reading `as_bytes` would give a snapshot with a named topic the digest of
  a snapshot with another topic. A digest is there to tell snapshots apart.
- **Why the snapshot's types are not narrowed instead**: `PublicKey` and
  `TopicId` are the types the state holds its registered nodes, candidates
  and topics in, and an epoch's install moves the snapshot's values into
  those fields (DESIGN 9.4). Private fields with a checking constructor
  would change the type every later package of the slice reads, for a case
  only hand-built values reach.
- **For WP13**: `build_snapshot` makes its node keys through
  `parse_public_key`, its publisher keys from the datum's 32 bytes and its
  topics through `TopicId::from_id`, so every key and every topic of what
  it builds has its place in the layout. One cause of `None` is left that
  no type excludes: a list of more than 2^32 − 1 elements, which the
  view's maps could hold and no chain does. The arm has to be written, and
  how is settled here (after the review; `analysis.md`, F74):
  - **`build_snapshot` returns `Result<RegistrySnapshot, SnapshotError>`**,
    not the `Result<RegistrySnapshot, ScheduleError>` of DESIGN 11.4 and
    appendix B 2.6. `SnapshotError` is a new type in
    `src/chain/snapshot.rs` with two variants: `Schedule(ScheduleError)`,
    with a `From`, for parameters that state no schedule, and `NoDigest`
    for a snapshot that `snapshot_digest` answers with `None`. It derives
    what `ScheduleError` derives. `BeaconError::Schedule` (ADR 0053) is
    the same shape for the same reason.
  - **Not a variant of `ScheduleError`, and none of its seven**: none says
    this, and the type is also the answer of `cutoff_slot`, of
    `Beacon::fixing_slot` and of the schedule's own functions, whose
    callers would each get an arm for something those functions cannot
    answer.
  - **Not `expect` or `unreachable!`**: the arm can be reached as far as
    the types go, and what is counted comes from the chain. **Not a
    snapshot with a digest of zeroes**, or of the part of the layout that
    was written: two different snapshots would share it.
  - **The arm has a test.** `build_snapshot` cannot be brought to it in a
    test, which would take 2^32 entries. So the step that computes the
    digest and writes it to the field is a function of its own over a
    snapshot, and its test gives it a snapshot with a key of 31 bytes and
    expects `NoDigest`, beside a control that has a digest.
  - This is a second correction to DESIGN 11.4 that follows from the
    first. ADR 0054, which is WP13's, records it with that package's
    other decisions.
  - What the reader does when a snapshot cannot be built is WP17's:
    DESIGN 11.7, step 4.4, says nothing of a build that fails, with
    either variant.
- **For WP14 and WP15**: the state shows `snapshot.digest` and does not
  compute it.

### W12-2 — where the design documents differ, and which was followed

Where `DESIGN.md` and appendix B differ, `DESIGN.md` wins.

- The snapshot's value types are `NodeRecord` and `TopicRecord` (DESIGN 3.2
  and 10.1), not appendix B's `SnapshotNode` and `SnapshotTopic`.
- `deployment` is a `DeploymentId`, the type of `src/profile.rs` (DESIGN 3.2
  and 10.1), not appendix B's alias of `Hash28`. The beacon functions of
  WP11 take the 28 bytes (ADR 0053); a caller that holds a snapshot passes
  `*snapshot.deployment.as_bytes()`.
- `PublicationPolicy` is the topic registry's (DESIGN 3.2). Appendix B 2.3
  defines a second one; it is not built.
- `ChainStatus` has six variants: DESIGN 10.1 adds `SnapshotDiverged` to
  the five of appendix B 2.3.
- `TipNarrowing::observe`, `TipNarrowing::permits` and the derive of
  `Default` are appendix B 2.3's. DESIGN 10.1 lists the two fields only;
  DESIGN 9.6 names `permits(key, node_keys)` and gives the rule.
- The derives are appendix B's: `EpochInputs` and `TipView` are `Clone` and
  `Debug` and are not compared; the others are also `PartialEq` and `Eq`.
  `DegradedPolicy` has no `Default`: DESIGN 9.1 states the default (`Hold`)
  as that of `EpochConfig`, which is WP14's.
- All of DESIGN 10.1's listing is in `src/epoch/inputs.rs`, as DESIGN 3.1
  places it, `EpochInputs`, `TipView`, `ChainStatus` and `DegradedPolicy`
  included: they are plain records, and the events that carry them are
  WP14's and WP15's.

### W12-3 — stated where the design is silent

- **`members` does not look at whether the topic is live.** It gives the
  active entries that list the topic, in ascending key order, also for a
  topic that has ended or has no entry. Liveness needs the epoch, which
  `members` is not given; the install intersects a node's topics with the
  live ones first (DESIGN 9.4, steps 2 and 4) and then asks for the members
  of what is left. A test holds this
  (`members_does_not_ask_whether_the_topic_is_live`).
- **A narrowing with nothing observed permits every key**, and `permits`
  is not the whole of a publisher's standing: the snapshot's policy has to
  authorise the key as well (appendix B, D15). That conjunction is the
  state's (`publisher_standing`, DESIGN 6.5), not this package's.
- **A narrowing does not depend on the order of what it observed, nor on a
  state being observed twice.** The design asks for independence from how
  the sequence is split among polls; the stronger property holds and is
  tested, and it is what lets two readers that saw the same confirmed
  states in different batches compare their maps for equality.
- **`NarrowingAccumulator` holds the narrowings and no epoch.** Appendix B
  2.6 comments its content as "epoch, narrowings" and gives it `new()` with
  no argument and no accessor for an epoch. The reader keeps one
  accumulator for each epoch it has prepared (DESIGN 11.4) and knows which
  is which. The type derives `Clone`, `Debug` and `Default`.
- **`current()` hands out the map the accumulator holds, shared, and the
  next observation changes a copy** (`Arc::make_mut`). A map the state was
  given in a `TipView` is therefore never changed under it, two calls with
  no observation between them give the same allocation, and a poll that
  observes nothing copies nothing.
- **The digest is hashed as the layout is written.** No preimage is built
  outside the tests: the layout is the size of the snapshot, and hashing it
  needs no second copy of the registries in memory. The tests collect the
  same writes into a vector, which is where the 405 bytes of the design's
  vector are compared.
- **Memory.** An accumulator's map has one entry per topic whose policy the
  chain confirmed a state of since the cutoff, and an entry's list only
  shrinks after the first restricted state. Both are bounded by what the
  chain confirms within one epoch, and by the datum reader's bounds on one
  list (W10-3).

### W12-4 — files changed beyond the plan's list

The plan lists `src/epoch/inputs.rs` and `src/chain/snapshot.rs`. Also
changed: `src/epoch/mod.rs` and `src/chain/mod.rs` (the two modules, their
re-exports under `pubsub_node::epoch` and `pubsub_node::chain`, a line each
in the module documentation) and `src/lib.rs` (documentation only). The
crate root has no new alias, as after WP11.

### W12-5 — tests first, tests beyond the plan's list, and what was shown to fail

- **First.** The tests were written before the bodies and run, in a copy
  of the source outside the checkout, against bodies that answer nothing:
  `topic_live` false, `members` and `node_keys` empty, `observe` doing
  nothing, `permits` true, no digest, no count, an accumulator that keeps
  nothing. Of the 48 tests of that run 39 failed. Three of the nine that
  passed were the tests that a publisher key of another length, a topic
  entry under a name and a name among a node's topics leave a snapshot
  without a digest, which a function that gives no digest satisfies; each
  got a control beside it (the same entry with 32 bytes, or under an
  identifier, has a digest) and then failed as well. The six that still
  pass against such bodies need nothing of them: an accumulator that has
  observed nothing is empty; a topic ending at the first epoch, and a
  topic the snapshot does not hold, are not live; with nothing observed
  every key is permitted; the order of the observed states does not
  matter; and the test that counts how often the generated snapshots have
  a place for each kind of change, which is about the generator. Each of
  the first five fails under at least one of the single changes below,
  except the first, which only a `new()` that is not empty would fail.
- **Beyond the list**: the layout written a second time in the tests, from
  raw bytes with its own sorting and its own copy of the tag, compared
  with the digest over generated snapshots whose keys and identifiers
  share all but their first or their last byte; three vectors beside the
  design's, computed outside the crate (one in which no byte of a field
  repeats, with no pending change, a node with no topic, a topic
  restricted to nobody and the first and the last epoch as ends; the empty
  snapshot; one node and no topic entry); "changing any one field" as 23
  named kinds of change, each made to the design's vector at three places
  and, in the property, wherever a generated snapshot has a place for it,
  with a test on a fixed run of 512 generated snapshots that every kind is
  made at least 64 times; the cases the layout's counts and marker bytes
  are there for (a topic moved from one node's list to the next, an open
  topic against one restricted to nobody, an active entry against a
  withdrawing one); a snapshot with no layout, by each of its four causes;
  the count at the end of 32 bits; `topic_live` as a property around the
  end and at both ends of the range; `members` as a property against a
  loop over the entries; the narrowing as the conjunction over every
  observed state, with `PublicationPolicy::authorises` as the reading of
  one state; removal and listing again followed by any further states;
  independence of order and repetition; through the accumulator, that a
  map handed out is not changed afterwards and that every map taken on
  the way is that of the observations up to there.
- **Shown to fail**, one change at a time in a copy of the source outside
  the checkout, each run against the tests of the two files: 28 changes
  to `inputs.rs` and 76 to `snapshot.rs`. Every one fails at least one
  test. They are: each comparison, each condition and each branch of
  `topic_live`, `members`, `node_keys`, `observe` and `permits` changed,
  dropped or inverted; in the layout, each field dropped, integers
  written little-endian, neighbouring fields exchanged, every marker byte
  dropped or exchanged, every count dropped, every list written
  descending, the lists inside an entry not written, every key and
  identifier written as held, the tag dropped, replaced or written
  without its length, the deployment written with a length; the digest
  field hashed, the hash taken of nothing; the count narrowed to 16 and
  to 8 bits, wrapped and saturated; the accumulator keeping the latest
  state only, the first only, one kind only, one topic for all, copying
  on every call, starting over while a map of its is held elsewhere.
- **What the round changed.** A node count written as the topic count
  failed the property against the second writing of the layout and no
  example: the three vectors had as many nodes as topics. The fourth
  vector was computed and added for it. An accumulator that starts over
  when a map it handed out is still held failed the split property and no
  example: the example compared one field of the last map and now
  compares the whole narrowing. One entry of the list of changes as first
  written added a function nothing calls and changed no behaviour, and
  one did not compile; each was replaced by the change it was meant to
  be, and both then failed tests.
- **After the review** (`analysis.md`, Addendum 13, F75): the property
  that insertion order does not change the digest compared the digests of
  two snapshots filled in different orders. A snapshot's maps and sets
  keep no insertion order, so the two are equal values and any function
  gives them one digest: against bodies that answer nothing the property
  failed only because it also asked for a digest to be there. It now
  compares the digest of the snapshot filled in the second order with
  SHA-256 over the layout as the tests write it from the first. Eight
  single changes, in a copy of the source outside the checkout, were run
  against the property as it was and as it is: a digest of zeroes; the
  node entries, a node's topics, the topic entries and a topic's
  publishers each written descending; the retention dropped; the node
  count written as the topic count; the layout cut after the deployment.
  As it was it passed all eight. As it is it fails all eight. The
  ascending order was held before by `the_digest_is_sha256_over_the_layout`
  and the vectors, so the 104 changes above each failed a test then too.

## WP16 — Devnet file chain

Starting commit `8451444`. New code only (`src/chain/devnet.rs`); nothing the
prototype profile or the experiments run was touched, the pin digests are
unedited, and no dependency was added. The file format, the block hash, the
identifier of a transaction and the waiting times of the lock are the
design's. What follows is where the design is silent, where its two
documents differ, and three places where what it says was not built as
written (W16-1, W16-2, W16-5). The review of the package (`analysis.md`,
Addendum 16, F92 to F98) changed how a lock left behind is removed, what
a writer removes when it lets go, where the lock's time comes from and
how `init` writes; W16-6, W16-7 and W16-10 say what is built now and what
was built first. The check of those fixes (Addendum 17, F99 and F100) changed
no code: it added one test, for a rule of the lock that none held, and the
fifth file to the list in the module's documentation (W16-6, W16-10).

### W16-1 — the chain's model is the module's own, not a `MemoryChain`

- **Design**: `DevnetChain { /* dir, genesis, read offset, MemoryChain */ }`
  (appendix B 2.7); "`MemoryChain` (tests, and inside `DevnetChain`)"
  (DESIGN 3.1); "`MemoryChain` is the same model without a file" (DESIGN
  11.5).
- **Built**: `DevnetChain` holds a model of its own (`Ledger` in
  `src/chain/devnet.rs`): for each line the block's slot and hash, and for
  a transaction that took effect its content and the credentials of what
  it spent; beside them the outputs spent, the outputs created and the
  identifiers applied. `MemoryChain` is not used outside the tests.
- **Why**:
  - A block's hash on the file chain is over the parent's hash and the
    line. `MemoryChain` computes its own, over the parent's hash and the
    block's content (ADR 0054, difference 14), and has no way to be given
    one. The design's vector is of the first kind.
  - `took_effect(height)` has to say whether the line's transaction took
    effect. `MemoryChain` does not say which of the transactions pushed to
    it did.
  - A line that is not a record has no `MemoryTx`, and a record that
    misstates its identifier has one whose identifier `MemoryChain` would
    take as given.
  - Changing `MemoryChain` to carry these is a change to
    `src/chain/memory.rs`, which is WP13's and outside this package's
    files, for behaviour only the file chain has.
  - The property of the plan compares the file chain with `MemoryChain`.
    With one inside the other it would compare a model with itself in
    everything but the parsing. As built, the two are written
    independently and the property is a check of both.
- **What agrees**: heights, slots, which transactions took effect, the
  transactions answered for any watched set and range, and the views a
  `RegistryIndex` builds from them. The property holds this over generated
  histories (W16-10). Hashes differ, as ADR 0054 says.

### W16-2 — a line that is not a record is a block with nothing in it

- **Design**: "a line is at most 256 KiB" (DESIGN 11.5); the plan's test
  list has "an over-long line is rejected". Neither says what a reader
  does with a line of the file that is longer, or with one that is not
  hexadecimal, or whose bytes are not a record.
- **Built**: such a line is a block, with no transaction, at the slot of
  the block before it. Its hash is over the parent's hash and the line as
  it stands, whatever its length. A writer does not write one:
  `submit` refuses a transaction whose record a reader would not accept
  (the line is longer than `MAX_LINE_LEN`, or a datum is longer than
  `MAX_DATUM_LEN`) with `ChainError::Io` of kind `InvalidInput`, and
  nothing is written. "Rejected" is therefore two things: refused on
  writing, and without effect on reading.
- **Why a block and not an error**: line *n* is block *n* in every
  process. A reader that stopped at a line it cannot read would stop every
  process of the devnet for good, since the log is never rewritten, and
  one stray write would do it. A reader that left the line out would give
  the lines after it other heights than their writers were told. Every
  process reads the same bytes by the same rule, so all still agree on
  every block and hash.
- **Why the slot of the block before**: a line that is not a record states
  no slot. Nothing is read out of a line that failed any part of the
  check: a line that is a record but for one item gives no slot either.
- **A line longer than the limit is never held.** It is hashed as it is
  read and its content dropped once it passes the limit, so a line of any
  length costs a reader the memory of the limit. The length of a line is
  checked before its hexadecimal form is decoded, and nothing is sized
  from a count or a length the bytes state.

### W16-3 — one record has one line

- **Design**: "the lowercase hex of one CBOR value with definite lengths".
  It does not say whether an integer may be written longer than it has to
  be, whether upper case is read, nor how an output's `index` relates to
  its place.
- **Built**: a line is a record only if it is, character for character,
  the line the module writes for the record it reads as: lowercase, every
  integer and every length in its shortest form, definite lengths, nothing
  after the value. An output's `index` is its place in the list, from 0,
  and a line whose outputs are numbered otherwise is not a record. An
  input's index fits 32 bits, as `OutputRef::index` does. Every other line
  is a block with nothing in it (W16-2).
- **Why**: the identifier of a transaction is over the CBOR of its content
  "as a record writes it", and a block's hash is over the line. If two
  lines read as one record, two readers written to the design could
  disagree on whether the second form's identifier matches, and a
  transaction could be written a second time under another hash. With one
  form, what a reader accepts is exactly what a writer produces, and the
  check is one comparison after the lenient decoding the library does.
- **`DevnetOutput` has no index field** (appendix B 2.7 gives it none):
  the place is the index. `OutputRef`, not appendix B's `OutRef`, is the
  type of an input: it is the one `src/chain/types.rs` has.

### W16-4 — the limit of an inline datum

- **Design**: none. `tasks.md` leaves the bound to this package: the datum
  reader bounds nesting and the number of values and not the length of its
  input (W10-3).
- **Built**: `MAX_DATUM_LEN` = 16 KiB. A record with a longer datum is not
  a record (W16-2), on reading and on writing. The datum is measured where
  it lies in the decoded line, before it is copied.
- **Sized from**: a decoded datum holds about 128 bytes for each byte of a
  small input (W10-3), so about 2 MiB at the limit. The index decodes one
  datum at a time. Without a limit of its own a datum could be the 128 KiB
  a line's limit leaves, and reach the most a decoded datum holds at all
  (12.8 MB and its byte strings). A transaction of a Cardano network is
  itself at most 16 KiB by the protocol parameters in force, so no datum
  such a network carries is refused.
- **What a reader holds** is stated in the module's documentation: 48
  bytes for a line with no transaction in effect, and for one that took
  effect its content and the references of what it spent and created.
  That grows with the file, which only whoever can write the devnet's
  directory can grow.

### W16-5 — which transactions take effect

- **Design**: a transaction spending an already spent input is skipped; a
  transaction whose `tx_hash` does not match its content is skipped.
- **Built**, in addition: **a transaction with the identifier of an earlier
  one that took effect is skipped.** `tasks.md` left this to the package.
  Under the two rules of the design a record with no input, written a
  second time whole, would take effect twice and create the same output
  references twice. `MemoryChain` gives no effect to such a transaction
  (ADR 0054, difference 13), and the file chain now does the same; the
  property compares the two on generated histories that write records a
  second time. Only a transaction that took effect counts: one that was
  skipped because its record misstated its identifier takes effect when a
  later record states it rightly.
- **A record that misstates its identifier is still a record.** Its slot
  counts for the block and for every block after it (rule 3 of the
  module), and its transaction is skipped. The design says "skipped" of
  the transaction, and the record is well-formed. A line that is not a
  record states no slot (W16-2); the two cases are told apart by whether
  the line is a record's line, not by whether its transaction takes
  effect.
- **A transaction may spend an output that no transaction created.** The
  devnet has no genesis outputs and runs no script; the double-spend rule
  is about outputs spent, and an output never created can be spent once.
  The credentials a transaction "touches" by spending are those of the
  outputs earlier transactions created, as on `MemoryChain`.
- **A height or a range above the tip is `ChainError::Unavailable`**, in
  `block_at`, in `transactions` (an `upto` above the tip) and in
  `took_effect`, as on `MemoryChain` (ADR 0054, difference 15): an empty
  answer would read as if the chain had those blocks and nothing was in
  them. Height 0 is the chain before any line: `block_at(0)` is slot 0
  with a hash of zeroes, and `took_effect(0)` is false.

### W16-6 — appending

- **An unfinished last line.** The design has a final line without its
  `"\n"` as "not yet a record". A writer that stopped inside its write
  leaves one, and it would never become one: the next writer's line would
  be joined to it. **Built**: a writer that finds the file ending in an
  unfinished line writes `"\n"`, its own line and `"\n"` in the one write.
  The unfinished line is then a block (a record if it happens to be one
  whole, otherwise by W16-2) and the writer's line is the block after it:
  the height `submit` returns is the tip's plus two.
- **The lock's time is the operating system's, behind a seam.** The age of
  a lock file is its modification time against the system clock, and the
  waiting is real time. The `WallClock` a chain is opened with says which
  slot a writer is in and nothing else: with a manual clock or a clock
  driven by the log, a lock's age read from that clock would never pass,
  or pass at once. The lock has a clock of its own instead (`LockClock`,
  private to `src/chain/devnet.rs`): the time a file's modification time
  is compared with, a time that never goes back for how long a writer has
  waited, and the pause. `open` gives a chain the operating system's. The
  tests give a scripted one, on which time passes only in a writer's
  pause, by the length of the pause, and the test says what another
  process does during a pause (review finding F94; as first built the
  lock read the system clock and slept directly, and three lock tests
  had outcomes that rested on real time). The three waiting times are
  held by what a writer does: 500 pauses of 10 ms and then
  `ChainError::Unavailable`; a lock ten seconds old removed with no
  pause, one a millisecond younger after one pause, one five seconds and
  10 ms old at the 499th. That a writer waits, and that
  `ensure_block_after` looks again under the lock, is shown by the holder
  writing its line and letting go during a pause, with no thread and no
  sleep. The lock files of these tests are written at whole seconds,
  which every file system keeps. One test dates lock files an hour to
  either side of the operating system's clock: a chain as it is opened
  removes the earlier, and the later is not left behind to that clock.
  No writer waits in it. The tests with
  several writers in threads use a clock on which no time passes, so that
  no writer gives up, or the operating system's, and assert on what was
  written.
- **How a lock left behind is removed.** The design has "a lock older
  than 10 s is stale" and does not say how it is removed. To look at the
  file's age and to remove the file by its path are two steps. As first
  built, a second writer that had seen the same lock left behind could
  remove the lock the first had just taken, and both then appended as if
  each held it: more than one tick for one request, and a height returned
  that was another writer's line (F92). **Built now**: a writer that
  finds a lock left behind creates a second file, `chain.lock.break`,
  with `create_new`. Holding it, the writer looks at the lock file's age
  again and removes the lock file; then it removes `chain.lock.break` and
  tries for the lock like every other writer. A writer that finds
  `chain.lock.break` there leaves the lock alone and tries again after
  its pause. A writer that cannot remove the lock file (a failure other
  than that the file is gone) removes `chain.lock.break` all the same and
  answers `ChainError::Io`: a turn that stayed open for such a failure
  would stop every writer after it, by the second limit below (F99). The
  directory so has a fourth file for a moment, which DESIGN 11.5 does not
  list, and a fifth while `init` runs (W16-7). The module's documentation
  lists the five in one place (F100).
- **A lock file holds its writer's token** (the process, a count within
  it, and the time), and a writer lets go by removing the lock file only
  if it still holds that token. As first built it removed whatever was at
  the path, which for a writer whose lock had been taken for left behind
  was the next writer's lock (F93).
- **What the lock gives, and the two limits that remain.** It orders the
  writers that keep to it. (1) A writer held up for ten seconds or longer
  inside its append is taken for gone: its lock is removed, and its line
  can be written beside another writer's. Each line is still written
  whole, by one write to a file opened for appending, and every reader
  reads the file the same way, so the chain stays one chain; what can be
  lost is the height a writer was told. If such a writer lets go in the
  instant in which its lock is being removed, between a look at the file
  and its removal in either process, the next writer's lock can be
  removed with it. (2) `chain.lock.break` is never taken for left behind.
  A writer that stops between creating and removing it, which is a few
  system calls and only while a lock left behind is there, leaves it; from
  then on a lock left behind stays and writers give up with
  `ChainError::Unavailable`, whose text names both files, until
  `chain.lock.break` is removed by hand. To remove that file by its age
  would be the same two steps one file further out. A devnet that stops
  and says why was chosen over one in which two writers can hold the
  lock. The module's documentation states both limits. A lock whose time
  lies in the future, or cannot be read, is not taken for left behind. A
  failure to create the lock file other than that it is there is
  answered at once, as `ChainError::Io`.
- **`ensure_block_after` looks twice.** It reads the log and returns if
  the chain has a block after the slot or the writer's slot is not after
  it; then it takes the lock, reads again, and returns without writing if
  another process appended such a block meanwhile. Without the second look
  several processes asked at the same moment would each append a tick,
  which the plan's test forbids ("appends at most one tick").
- **A tick carries the writer's slot**, not the slot asked for plus one
  (appendix B 2.7). A writer whose clock reads a time before the genesis's
  start writes at slot 0.
- **`Durability::Sync`** flushes the log's data after the write
  (`sync_data`). `init` flushes the genesis whatever the durability: it is
  written once.

### W16-7 — `init`, `open`, and a log that is away

- **`init`** creates the directory if it is not there, writes the
  genesis under another name (`genesis.toml.<process>-<count>.new`) and
  flushes it, creates an empty `chain.log` with `create_new`, and then
  renames the genesis to `genesis.toml`. A `genesis.toml` is so there
  only whole and only with its log; of several calls at once the one that
  created the log makes the devnet; and a call that fails on the way
  removes what it created, so that a later call finds the directory as
  this one did (F95). As first built the genesis was created under its
  name before its content was written, and a failure after that left a
  directory that `init` refused for good and `open` could not read. What
  remains: a process that is stopped between creating the log and the
  renaming leaves the file under the other name and an empty
  `chain.log`, for which `init` refuses the directory until it is removed
  by hand. `init` refuses, and writes neither file, when the directory
  has a `genesis.toml` (the plan's test)
  **or a `chain.log`**: a log without a genesis is the rest of a devnet,
  and a new genesis beside it would give its lines other times. It also
  refuses a slot length of 0 and a number above 2^63 − 1, which a TOML
  file cannot hold. The refusals are `ChainError::Io` (`AlreadyExists`,
  `InvalidInput`).
- **`open`** reads the genesis (at most 4096 bytes; `format = 1`, the two
  numbers, no other key; a slot length of 0 is refused by the slot clock)
  and the log once. Anything else in the genesis is
  `ChainError::Malformed`; a directory with no genesis or no log is
  `ChainError::Io` of kind `NotFound`, with the path in the message.
- **A log that is away is an error, on reading and on writing.** No append
  creates `chain.log`. The devnet scenario in which the chain becomes
  unavailable (`degraded_hold`, appendix E) moves the file away and
  expects the source to answer with errors until it is back; a writer
  that created a new log would start a second chain under the first
  one's genesis.
- **A log shorter than it was when last read is `ChainError::Malformed`.**
  A log replaced by another of at least the same length is not noticed:
  the reader continues at its offset. The module's documentation states
  it. The log is read again from that offset, by its path, on every
  question (`tip`, `block_at`, `transactions`, `took_effect`), which is
  a handful of system calls when nothing was appended.
- **The clock anchor** is slot 0 at the genesis's `system_start_unix_ms`
  with its slot length.

### W16-8 — where the design documents differ, and which was followed

Where `DESIGN.md` and appendix B differ, `DESIGN.md` wins.

- `open(dir, clock, durability)` and `Durability` are DESIGN 11.5's;
  appendix B 2.7 has `open(dir, clock)` and always `sync_data`.
  `Durability` is defined in `src/chain/devnet.rs` and re-exported from
  `pubsub_node::chain`. DESIGN 14.9 uses the same type for recovery
  persistence; WP35 takes it from here or moves it, and this package
  leaves that to it.
- A transaction has `signers`, and its identifier is over `[inputs,
  outputs, signers]` (DESIGN 11.5); appendix B 2.7 has neither.
- A transaction whose identifier does not match is skipped (DESIGN 11.5);
  appendix B 2.7 does not have the rule.
- The tests are unit tests in `src/chain/devnet.rs`, the file the plan
  lists. Appendix B names `tests/chain_devnet.rs` and a variant that
  spawns the writers as child processes. The writers are threads, each
  with its own `DevnetChain` on the directory: a handle shares nothing
  with another but the files, so a thread with its own handle is what a
  process is to the lock and the log, and a child process needs a binary
  that a later package builds (WP29's `devnet tx`).
- ADR 0061, which DESIGN 11.5 says states the devnet's lack of signatures,
  is WP29's and does not exist yet. The module's documentation states it.

### W16-9 — files changed beyond the plan's list

The plan lists `src/chain/devnet.rs` and `src/chain/mod.rs`. Also changed:
`src/lib.rs`, documentation only (the `chain` entry of the crate's module
list names the devnet chain as the one part of `chain` that reads and
writes files). `src/chain/mod.rs` said "Nothing here performs I/O"; it now
says that only `devnet` does. Public under `pubsub_node::chain`:
`DevnetChain`, `DevnetGenesis`, `DevnetTx`, `DevnetOutput`,
`devnet_tx_hash`, `Durability`; under `pubsub_node::chain::devnet` also
`MAX_LINE_LEN` and `MAX_DATUM_LEN`. The crate root has no new alias.

### W16-10 — tests first, tests beyond the plan's list, and what was shown to fail

- **First.** The tests were written before the bodies and run against
  bodies that answer nothing: an identifier of zeroes, an empty line, a
  reader that refuses every line, `init` and `open` that fail, a chain
  with no block. Of the 65 tests of that run 62 failed. The three that
  passed need nothing of such bodies: no line with a count larger than
  its bytes is read (nothing is read); a record made from a transaction
  states the identifier the transaction has (both are the zeroes); what
  reads as a record has that line (nothing reads). Each fails under at
  least one of the single changes below. Two tests were split in two
  afterwards for their length and one was added (below): 68.
- **The plan's list, and the test for each**: the block-hash vector
  (`the_first_block_s_hash_is_the_design_s_vector`, and line by line in
  `line_n_is_block_n_and_its_hash_is_over_the_block_before_and_the_line`);
  the `devnet_tx_hash` vector, pinned here
  (`a_transaction_s_identifier_is_the_pinned_vector`: two inputs, two
  outputs (one with a token and a datum, one with neither), one signer;
  its identifier `7c6b5e51…d2a9`, its line and its block hash, computed
  outside the crate;
  and the transaction with nothing in it, `258de03b…ebb6`); a partial
  last line (`a_last_line_without_its_end_is_not_yet_a_block`); slots
  (`slots_never_decrease`, and as a property); a double spend
  (`a_double_spend_is_skipped_and_its_line_is_a_block`); a misstated
  identifier
  (`a_transaction_whose_identifier_is_not_its_content_s_is_skipped`); an
  over-long line (`a_line_longer_than_the_limit_is_a_block_with_nothing_in_it`
  on reading, `a_transaction_too_long_for_a_line_is_not_written` on
  writing, `a_line_at_the_limit_is_read_and_a_longer_one_is_not` at the
  limit); writers (`several_writers_write_whole_lines`: four writers,
  each its own handle, twelve lines each; every line is a record and each
  writer was told the height its line has; and
  `writers_the_lock_does_not_order_still_write_whole_lines`: six writers
  of twenty lines each with every lock file taken for left behind at
  once, so that they append at the same time); a stale lock
  (`a_lock_left_behind_is_removed`, and with eight writers that find it
  together
  `writers_that_find_a_lock_left_behind_together_write_one_after_another`);
  one tick at most
  (`asked_for_a_block_the_chain_appends_one_tick_at_the_writer_s_slot`,
  `of_two_processes_asked_for_one_block_one_appends`,
  `of_many_processes_asked_at_once_one_appends`,
  `a_process_that_waited_for_the_lock_looks_again`,
  `of_processes_that_find_a_lock_left_behind_together_one_appends_the_block`);
  `init` (`init_refuses_an_existing_genesis`); the two properties
  (`a_history_read_through_the_file_is_the_history_in_memory`,
  `two_readers_of_one_file_agree_block_by_block`).
- **The first property.** A generated history is a sequence of lines:
  ticks, records of transactions, records that misstate their identifier,
  records written a second time, double spends, lines that are no record,
  with slots that go back as well as forward. The transactions pay to and
  spend at the registries of a generated deployment, with node and topic
  datums among them, so that the views are not empty. The history is
  written through two handles in turn and read by a third opened
  afterwards; the same history is pushed to a `MemoryChain`, a record as
  a block of one transaction and every other line as an empty block.
  Compared are the heights, the slot of every block, which lines took
  effect (against the test's own model of the rules as well), the
  transactions answered for six watched sets over generated ranges, and
  the views, the unread outputs and the node outputs of a `RegistryIndex`
  fed from each. Hashes are not compared (ADR 0054, difference 14).
- **The second property.** The bytes of a generated log are written in
  generated pieces, which cut lines anywhere. One reader follows the file
  after every piece and one opens it at the end. The follower never has a
  block for part of a line, both have the same block at every height, and
  the hashes and slots are those of the reading rules written a second
  time in the test.
- **That the generator reaches the cases** is a test of its own
  (`the_generated_histories_reach_the_cases`): of a fixed run of 256
  histories at least 64 have a line that is no record, 128 a slot below
  the one before, 64 a misstated identifier, 80 a record written again,
  96 a double spend, 48 a transaction that only spends at a registry, 64
  a node entry in the view, 56 a topic entry and 24 no view at all. The
  run has 112, 234, 116, 158, 175, 107, 136, 113 and 57.
- **Beyond the list**: the record reader over lines that are almost
  records, each with the reason it is refused for (named cases over the
  tick's and the pinned transaction's line: a byte more or less, each
  count and each length off by one, each integer in a longer form, upper
  case, indefinite lengths, a count far beyond the bytes); every record
  read back from its line, every line that reads written back the same,
  and any one character of a line changed, as properties; every part of
  a transaction in its identifier (18 changes to the pinned one); a datum
  and a line exactly at their limits and one beyond; the log split at its
  line ends whatever the size of the reads; a line hashed whole and kept
  to its limit; `init` and `open` over each refusal of W16-7; a
  transaction written a second time; what a transaction touches by
  spending, and that it spends only what was created before it; ranges;
  a writer's slot, before the genesis's start too; a writer that counts
  other writers' lines; a submitted double spend; an unfinished line
  ended by the next writer; `Durability::Sync` writing the same bytes;
  the lock held, let go, left behind, and let go when the append fails;
  a writer with nothing to append taking no lock; a log that is away and
  one that became shorter; the chain as a `dyn ChainSource`.
- **Shown to fail**, one change at a time in a copy of the source outside
  the checkout, each run against the 68 tests of the file with the
  shrinking of failed properties switched off: 101 changes. 99 fail at
  least one test. They are: the tag dropped from the identifier and the
  identifier over four items; an input's two items exchanged, an output
  numbered 0, no datum written as an empty one, the signers reversed, a
  quantity not written; the format and the kind renumbered; each check of
  the record reader dropped or moved by one (the line's length, the one
  form, the format, the bytes after the value, the count of a tick's and
  of a transaction's items, an output's place, the datum's length); both
  limits changed; the slot not the greatest so far, and 0 for a line that
  is no record; each of the three conditions of taking effect dropped,
  "all inputs unspent" as "any"; what a transaction applied, spent,
  created and spent where, each not recorded; a range without its lower
  end, without its upper end, of the wrong length; every output answered,
  spending not seen, every transaction answered; each field of an
  answered transaction emptied or changed; the hash without the parent
  and without the line; an unfinished line not reported; the kept line's
  limit moved and dropped; a line's length without its end; the lock
  never given up on, given up on at once, never and always taken for left
  behind, not removed, not exclusive; each of the three waiting times
  changed; the genesis's format, length and anchor not checked or
  changed; `init` without each of its refusals, overwriting a genesis,
  making no log, making no directory; `open` without reading; a
  transaction stamped with slot 0; `took_effect` at height 0, without
  reading, true of every block; a shorter log accepted, the offset not
  kept, the log read from its start each time; the record not checked
  before it is written; an append without the lock and without reading
  under it; an unfinished line not ended, a line without its end, the
  height of a line after an unfinished one; `tip`, `block_at` and
  `transactions` without reading; a range above the tip answered;
  `ensure_block_after` without its first look, without reading first,
  with a writer behind the slot, with each comparison moved by one,
  without the second look, without the lock, at the slot after the one
  asked for; height 0 not a block; a block looked up one off; another
  network; another anchor.
- **The two that pass.** An append that is not flushed under
  `Durability::Sync`: what the flush changes is what is on the disk after
  the machine stops, which no test of this crate can see. An append that
  would create the log: it reads the log first, under the lock, and that
  fails when the log is away, so the write is reached only if the log is
  taken away between the two; the test that the lock is let go when the
  append fails is what holds the behaviour that can be seen.
- **What the round changed.** A tick that states four items and has
  three, and a transaction that states five and has four, were refused
  for being written another way and not for their count: two changes to
  the counts passed. Both lines are now among the cases, with the reason.
  `ensure_block_after` without its first look, and without reading
  before it, passed: either way the second look under the lock gives the
  same file. The difference is that the lock is taken, so a test was
  added in which the lock is held and a writer that has nothing to
  append is not kept waiting
  (`asked_for_a_block_it_need_not_append_a_writer_does_not_take_the_lock`).
  Three changes as first written did not compile or matched no text;
  each was replaced by the change it was meant to be and then failed
  tests. The 101 were run again after these additions and after the lock
  tests were rewritten without elapsed time (W16-6); the counts above
  are of that run.
- **After the review** (`analysis.md`, Addendum 16). The file has 80
  tests (68 before). What the paragraphs above say of the lock and of
  `init` is of the code as first built; the 101 changes were not run
  again, since the copy they were made in is deleted, and the lock and
  `init` are rewritten. The tests of the lock no longer set a real
  modification time against the real clock nor order their events with
  sleeps: they run on a scripted clock (W16-6), and
  `the_waiting_times_are_the_design_s`, which compared the three
  constants with themselves, is replaced by tests of what a writer does
  with them. New are: a lock another writer is removing is left to that
  writer; the lock's age is looked at again in the writer's turn; a
  writer that removed a lock left behind holds the lock, with its token
  in the file; a writer removes no lock but its own; a turn that was not
  ended is ended by no other writer; a lock dated ahead is not left
  behind; a lock that cannot be created is an error at once; the chain's
  lock goes by the operating system's clock; eight writers, and eight
  processes asked for a block, that find one lock left behind together,
  100 rounds each; writers the lock does not order; an `init` that fails
  leaves nothing behind (a `chain.log` that is a link to no file, on
  Unix); of several `init` at once one makes the devnet.
- **The new tests were not written before the fix**, because they need
  the scripted clock, which the code as first built had no place for.
  They were shown to fail against the first behaviour put back behind
  the seam, in a copy of the source outside the checkout, since deleted.
  A lock left behind removed by its path with no second file: the
  example with another writer at the lock fails in every run (9 of 9),
  and one of the two tests with eight writers in 7 of 9. A writer that
  removes whatever is at the lock's path: `a_writer_removes_no_lock_but_its_own`
  fails. The genesis created under its name: `an_init_that_fails_leaves_nothing_behind`
  fails. A line appended in two writes: the test with writers the lock
  does not order fails in 6 of 6 runs, and no other test does.
- **Shown to fail after the review**: 34 single changes to the lock and
  to `init`, each run against the 80 tests. 31 fail at least one test:
  the three above and the line in two writes; no second look in the
  turn; the turn's file not looked for; the turn not ended; no lock file
  after a removal; a lock file that is there taken; a lock that is its
  writer's taken for another's; no token written; one token for all
  writers of a moment; `>= stale` as `>`; a lock dated ahead taken for
  left behind; no pause; `>= give_up` as `>`; giving up at once, and
  never; each waiting time changed (10 ms as 11, 5 s as 6, 10 s as 11
  and as 9); every failure to create the lock file waited out; a file
  that is gone an error where a writer removes one; the operating
  system's clock read as the Unix epoch, and as a day ahead; no second
  look under the lock for a block; `init` leaving the genesis under its
  other name on failure, taking a log that is there, not looking for a
  genesis, copying the genesis and keeping the other name.
- **The three that pass.** The operating system's lock clock with a time
  waited that stands still, and with a pause that does not wait: what
  they change is how long a writer really waits, which no test asserts
  on. `init` not removing the log it created when the renaming of the
  genesis fails: no test can make that renaming fail, since what would
  stand in its way is found by the look for a genesis before it. Three
  of the changes hung the run in place of failing it before the scripted
  clock counted a writer's rounds (no pause; no token written and a lock
  taken for another's, after which no lock is let go and writers in
  threads wait without end); with the count they fail.
- **After the check of the fixes** (`analysis.md`, Addendum 17, F99). The
  34 changes had none to what a writer does when it cannot remove a lock
  left behind, and no test held it. Three such changes passed the 80
  tests, so "the three that pass" above were six: the turn not ended when
  the removal fails (the failure answered before `chain.lock.break` is
  removed); the failure not answered, the writer going on as if the lock
  were removed; the failure answered as a turn another writer has, and
  so waited out. The first is the one that matters: it leaves
  `chain.lock.break` behind, after which no writer removes a lock left
  behind (W16-6, the second limit). The file has 81 tests. New is
  `a_turn_is_ended_when_the_lock_left_behind_cannot_be_removed` (Unix
  only): at the lock's place is a directory last written ten seconds
  ago, which is there to `create_new`, is left behind by its age and is
  not removed as a file is. The writer's turn answers `ChainError::Io`
  and leaves no `chain.lock.break`; a writer that comes for the lock has
  that answer with no pause and writes nothing; and once the directory
  is out of the way a lock left behind is removed like any other. The
  code is unchanged and the test passes against it. Each of the three
  changes was made in the file, run against the 81 tests and the file
  restored and compared with a copy kept outside the checkout: each
  fails the new test and no other, the first at the file of the turn
  and the other two at the answer. A fourth change passes still: a
  failure to remove `chain.lock.break` not answered. The writer created
  that file a moment before, in the same call, and a test has no place
  between the two to put anything in the way of its removal.
