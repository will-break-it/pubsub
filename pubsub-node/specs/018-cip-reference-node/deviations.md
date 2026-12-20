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
- **Built by WP09, and replaced by WP31** (W31-1): forwarding happened
  after `accept` returned `Ok` and said that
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
- **The five limits this form had, all closed by WP31** (W31-1 to W31-4).
  They are kept here by number because W09-12 and W09-13 and the ledger
  refer to them; none describes the code any more.
  1. A message the store did not record was delivered again every time it
     arrived. Now it is delivered once and its next copy is refused:
     `a_first_content_the_store_cannot_hold_is_delivered_and_forwarded_once`,
     `a_message_below_a_full_stream_is_delivered_once`.
  2. Contents for one sequence number that the store did not record were
     each a first content. Now the second is reported against the first
     and a third is refused:
     `contents_below_a_full_stream_are_held_to_the_pair`.
  3. The ceiling of two contents ended with the last body of a slot. Now
     it outlasts the bodies: `the_ceiling_outlasts_the_bodies_of_a_slot`,
     `the_ceiling_holds_when_other_publishers_fill_the_topic`.
  4. A message the store had let go of crossed the mesh again once a
     store could record it. Now it is refused where it is replayed:
     `a_message_whose_body_the_share_took_is_dropped_where_it_is_replayed`,
     `a_message_whose_body_the_share_took_stays_dropped_when_the_store_has_room`.
  5. A new message the store could not record was not forwarded. Now it
     is forwarded once, whoever published it:
     `a_new_message_the_topics_share_evicts_is_forwarded_once`,
     `among_equal_streams_a_new_message_is_forwarded_whichever_key_is_lowest`,
     `a_new_message_no_store_keeps_reaches_every_node_once`.
  What remains bounded after WP31 is W31-3 and W31-4, and is narrower
  than any of the five.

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
  authorised publisher grows it (and until WP31 closed limit 1 of W09-9,
  so did any linked peer). The design has the runtime set `NotificationsOnly` (appendix E,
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
  how is settled here (after the review; `analysis.md`, F96):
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
- **After the review** (`analysis.md`, Addendum 17, F97): the property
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

## WP15 — Core epoch engine II: tip narrowing, chain status, degraded mode

Starting commit `ebd47b0`. The package has no ADR of its own: it builds the
second half of ADR 0052's decision, and records its corrections there, in
"Where the design documents differ, for WP15", beside WP14's (`tasks.md`,
the note on WP15). In short:

- **W15-1** — the hold of an ended epoch is bounded from the end slot in
  every phase, not only in `Overrun` (DESIGN 9.3): a running node whose
  clock jumps past the bound stops at once, and `max_hold_epochs = 0`
  stops it at the end slot. An epoch installed after its end slot is
  under the same rule in the transition that installs it: held, or
  stopped with its dial pass not sent (added after the review of WP15).
- **W15-2** — a bound the slots cannot express is never reached (checked
  arithmetic over values from the chain), so the node holds without end.
- **W15-3** — inputs sent again for a prepared epoch replace the
  narrowings held for it, a tip view's among them; the install puts in
  force the narrowings held for the epoch; a tip view's narrowings for an
  epoch that is neither current nor prepared are not kept. A tip view
  replaces a prepared epoch's narrowings whole (of two maps in a view the
  later is kept) but is folded into the current epoch's, topic by topic,
  so a view that omits a topic or narrows it less restores nobody within
  the epoch (DESIGN 9.6 says "replaced"; folding was added after the
  review of WP15, so that the sticky narrowing of DESIGN 17 does not rest
  on the reader alone).
- **W15-4** — `SnapshotDiverged` stops a node that is in its epoch; for a
  prepared epoch it lets that epoch go with its narrowings (the reader
  sends the status instead of rebuilt inputs, DESIGN 11.7 step 4.5), and
  the node holds or stops at its end as if nothing had been prepared; for
  an unknown epoch, or the current one of a stopped node, it is stored
  only (corrected after the review of WP15).
  Only `ParameterUnreadable` and `ScheduleInconsistent` run `advance`.
- **W15-6** — `ParameterUnreadable` or `ScheduleInconsistent` naming an
  epoch lets go the prepared epochs from that one on, with their
  narrowings, so the node does not derive a topology for an epoch the
  reader cannot read (CIP l.645; a gap in DESIGN 9.5); `unreadable` keeps
  the greatest epoch named, so a report of an earlier epoch does not
  undo one of a later (corrected after the review of WP15).
- **W15-5** — `recovery::on_authorisation_changed` (DESIGN 9.6) is not
  called: it does not exist yet, and comes with the package that builds
  recovery in the state.
- **W15-7** — a stop tells no peer (D10: a stopped node sends nothing);
  its peers keep their links with it until their own next install, and
  their sends on them are dropped. Recorded in ADR 0052 after the review
  of WP15 and kept, since a `Terminated` would not give the peer a link
  it could use within the epoch.
- `Stopped { since }` is the slot of the stop, as DESIGN 9.3 says, and not
  the end slot of appendix B 2.11.

No code the prototype profile or the experiments run was changed: the two
events are ignored in streams mode and every new path is behind the
snapshots mode; the pin digests are unedited. No dependency was added.

## WP16 — Devnet file chain

Starting commit `8451444`. New code only (`src/chain/devnet.rs`); nothing the
prototype profile or the experiments run was touched, the pin digests are
unedited, and no dependency was added. The file format, the block hash, the
identifier of a transaction and the waiting times of the lock are the
design's. What follows is where the design is silent, where its two
documents differ, and three places where what it says was not built as
written (W16-1, W16-2, W16-5). The review of the package (`analysis.md`,
Addendum 20, F114 to F120) changed how a lock left behind is removed, what
a writer removes when it lets go, where the lock's time comes from and
how `init` writes; W16-6, W16-7 and W16-10 say what is built now and what
was built first. The check of those fixes (Addendum 21, F121 and F122) changed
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
  process does during a pause (review finding F116; as first built the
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
  that was another writer's line (F114). **Built now**: a writer that
  finds a lock left behind creates a second file, `chain.lock.break`,
  with `create_new`. Holding it, the writer looks at the lock file's age
  again and removes the lock file; then it removes `chain.lock.break` and
  tries for the lock like every other writer. A writer that finds
  `chain.lock.break` there leaves the lock alone and tries again after
  its pause. A writer that cannot remove the lock file (a failure other
  than that the file is gone) removes `chain.lock.break` all the same and
  answers `ChainError::Io`: a turn that stayed open for such a failure
  would stop every writer after it, by the second limit below (F121). The
  directory so has a fourth file for a moment, which DESIGN 11.5 does not
  list, and a fifth while `init` runs (W16-7). The module's documentation
  lists the five in one place (F122).
- **A lock file holds its writer's token** (the process, a count within
  it, and the time), and a writer lets go by removing the lock file only
  if it still holds that token. As first built it removed whatever was at
  the path, which for a writer whose lock had been taken for left behind
  was the next writer's lock (F115).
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
  this one did (F117). As first built the genesis was created under its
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
- **After the review** (`analysis.md`, Addendum 20). The file has 80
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
- **After the check of the fixes** (`analysis.md`, Addendum 21, F121). The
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

## WP17 — Follower and address book

Starting commit `289288d`. New code only (`src/chain/follower.rs`,
`src/chain/address_book.rs`, `src/network/directory.rs`);
`src/network.rs` was moved to `src/network/mod.rs` unchanged. Nothing the
prototype profile or the experiments run was touched, the pin digests are
unedited, and no dependency was added. The package has no decision record
of its own; what it decides about reading the chain is recorded here and
summarised in ADR 0054 ("The follower"). `follower_loop` is not built: it
needs `Event` and the node's queue and is WP18's.

The design's step list (DESIGN 11.7) is built as written except where an
entry below says otherwise. Four things it leaves open were decided
(W17-1 to W17-4), and in six places what it says was not built as written
(W17-5 to W17-10).

### W17-1 — registries that make no snapshot make the epoch `ParameterUnreadable`

- **Design**: step 4.4 is "Build or reuse the snapshot for `c0`" and says
  nothing of a build that fails. `build_snapshot` answers
  `SnapshotError::Schedule` (the parameters at the cutoff state no
  schedule) or `SnapshotError::NoDigest` (the registries hold more than a
  digest can count: a list longer than 2³² − 1, a key that is not 32
  bytes) (W12-1).
- **Built**: either is `Status(ParameterUnreadable { epoch })` for the
  epoch, at every poll for as long as it is so, and the pass over the
  epochs ends there. No inputs are given, and the cutoff's registries are
  read again at the next poll.
- **Why**: both are answers of the confirmed chain at a final cutoff, the
  same for every node that reads it, and neither changes by asking again.
  The node has to stop at the end of the epoch it is in and say why, which
  is what the core does with this status. `ScheduleInconsistent` would
  say that two readings of the schedule differ, which is not the case.
  `Unavailable` would say that asking again helps. A status of its own
  would be a change to `ChainStatus`, which is WP12's, for a case the
  operator acts on in the same way: the deployment's registries cannot be
  read at that cutoff.
- **Held by** two tests through `step`. No chain a test can write has
  registries that make no snapshot (`build_snapshot` fails only for a
  schedule no datum that decodes states and for more entries than a
  digest counts), so `FollowerCore` holds the function it makes a
  snapshot with as a private value, set to `build_snapshot` by `new`,
  and the tests put one in its place that answers either error.
  `registries_that_make_no_snapshot_make_the_epoch_unreadable`: the
  status at each of two polls, no keys and no inputs, nothing said of the
  next epoch though its cutoff is final, and both epochs given once a
  snapshot is made.
  `an_epoch_given_before_whose_registries_make_no_snapshot_any_more_has_diverged`:
  the status and `SnapshotDiverged` at every poll after a rollback. (The
  first run had a test of the private function that names the status,
  which compared its answer with the constant it returns; it is removed.)

### W17-2 — a topic left with no entry is narrowed to nobody

- **Design**: step 2 feeds "each prepared epoch's accumulator"; appendix B
  2.9 says "every winning topic entry the transaction created". Neither
  says what is observed for a topic that a transaction leaves with no
  entry, which `Applied::policies` reports as `None` (ADR 0054,
  difference 22).
- **Built**: `None` is observed as `PublicationPolicy::Restricted` with an
  empty list. After it the epoch's narrowing permits no key on the topic,
  whatever is observed later.
- **Why**: an entry that went away after the cutoff authorises nobody.
  Observing nothing would leave every publisher of the epoch's snapshot
  permitted for the rest of the epoch, which is the reading that fails
  open; a revocation by removal has to hold as one by a shorter list
  does. Held by `a_topic_left_without_an_entry_is_narrowed_to_nobody`,
  and by the property over generated policy changes, which include
  removals.

### W17-3 — the follower puts no bound on the node outputs an index holds

- **Design**: silent. The index keeps every unspent output at the node
  registry whose datum decodes, entry or not (ADR 0054, difference 9),
  and `node_outputs()` counts them.
- **Built**: no bound. The follower holds two indexes (at the horizon and
  at the last cutoff read) and copies the horizon's once for each range
  that brings transactions, twice when the range is fetched again
  (W17-4). A range with no transaction for the index copies nothing.
  `FollowerCore::registries()` hands out the horizon's index, so that a
  status view can show `node_outputs()` and `unread()`.
- **Why**: an index that left outputs out past a bound would hold other
  outputs than an index without the bound, or with another. Which output
  of several with one key is the entry depends on all of them (rule N),
  so two such readers could build different snapshots, and then refuse
  each other's links. A bound would have to be the protocol's to be one
  every reader applies. A follower that stopped reading at a bound could
  be stopped by anyone who pays for that many outputs, and so could every
  node of the deployment at once. What bounds the outputs is what the
  ledger asks of whoever creates one, and the validator, which is to
  refuse an output that is no registration
  (`docs/contract-requirements.md`). Held by
  `node_outputs_that_are_no_entries_are_held_and_do_not_stop_the_reader`:
  300 outputs that are no entries are held, the entries are read and the
  epoch is given.
- **Left open**: a first poll reads the chain from its start in one
  range, so the source answers with every transaction at the watched
  credentials at once, and the follower holds them until a cutoff is read
  (W17-6). For a devnet that is the log. For an indexer reader it is a
  question of how a range is asked for, which is WP37's.

### W17-4 — a range is fetched again when what is watched changes, twice at most

- **Design**: step 2, "first the parameter script alone until the
  registries are known, then all three credentials"; ADR 0054, "What is
  watched, and when".
- **Built**: a range is fetched with `index.watched()` and applied to a
  copy of the index. If the copy watches other credentials afterwards, it
  is dropped and the same range is fetched with those. If the second
  copy's credentials differ from what the second fetch asked for, the
  answer is refused as one that cannot be the chain (W17-5) and nothing
  is applied. The follower's own index is replaced only by a copy whose
  fetch asked for what it watches.
- **Why**: a source asked for the parameter script alone leaves the
  registries' outputs out of the very transaction that names the
  registries, and the index would never be given them. The registries of
  an index do not change once read, so a second fetch settles it; a
  source whose two answers for one range name different registries has
  given two different chains. Held by
  `the_range_that_names_the_registries_is_fetched_again_with_them` (the
  two fetches and what each asked for; the entries created beside the
  parameters are read),
  `with_one_script_for_all_three_a_range_is_fetched_once` and
  `a_source_whose_two_answers_for_one_range_differ_is_not_followed`.

### W17-5 — what a source may not answer

- **Design**: step 5, "Any `ChainError`: emit `Status(Unavailable)` and
  return". `RegistryIndex::apply` answers `OutOfOrder` for transactions
  out of the chain's order; what the follower emits for it was left to
  this package (`tasks.md`, the note from WP13).
- **Built**: an answer that cannot be the chain is treated as a source
  that did not answer: `Status(Unavailable)` with the reason, nothing of
  the range applied, and the next poll asks again. That is: transactions
  out of the chain's order; a transaction of a block outside the range
  asked for; a transaction in a slot before the horizon's, after the new
  horizon's, or before that of the transaction before it; a block of
  another height than asked for; a new horizon in a slot before the last.
- **Why**: the follower takes a cutoff as final when a confirmed block
  lies after it. That holds only if everything read later is in a later
  block and in no earlier slot. A source that breaks this could put a
  registration before a cutoff whose snapshot was given already, and the
  node would hold a snapshot no other node builds. The source is a file
  or an indexer and is not trusted to keep the chain's order. One test
  for each case; in each the follower reads the range once the source
  answers properly.

### W17-6 — the transactions kept are those after the last cutoff read

- **Design**: the follower holds the "ingested transactions"; the cursor
  index is advanced by applying those with `slot ≤ c0`, and an epoch's
  accumulator is made "by replaying ingested transactions after `c0`"
  (appendix B 2.9, step 4.6). Nothing is ever dropped from the list.
- **Built**: a transaction is dropped from the list when the cursor
  applies it. The list holds the transactions in a slot after the cutoff
  the cursor stands at, each with the policy states it confirmed.
- **Why**: the design's list grows with every transaction the deployment
  ever had, for as long as the node runs. The cursor only moves forward,
  so a transaction it has applied is never applied again, and an epoch's
  accumulator is made when the cursor stands at the epoch's cutoff, from
  exactly the transactions the cursor has not applied. What is given up:
  an epoch behind the last one read cannot be prepared (W17-7), which the
  design could not do either, since its cursor does not go back. The
  list still grows while no cutoff can be read.

### W17-7 — which epoch a status names, and which epochs a poll looks at

- **Design**: step 4, "For each epoch `e` from `epoch_at(wall_slot)` to
  `+ prepare_ahead`"; `ParameterUnreadable { epoch: e }` on a `ViewError`
  at the cutoff; `ScheduleInconsistent { epoch: e }` if
  `cutoff_slot(P_c0, e) ≠ c0`.
- **Built**, where the design is silent or does not hold:
  - *The parameters cannot be read at the horizon*, so there is no
    schedule and no `e`. The status is `ParameterUnreadable` for the epoch
    after the last one given, or epoch 0 if none was. The core stops at
    the end of its epoch for any epoch after its own, and this one always
    is. "The last one given" is the greatest epoch whose inputs were ever
    given, also when that epoch has been let go since (W17-8). The status
    is given after the epochs given before a rollback were looked at
    again (W17-8), and not when one of them ended the pass with a status
    of its own.
  - *The wall clock is before the schedule's first epoch*:
    `epoch_at(wall_slot)` is `None`. The first epoch is then the first of
    those ahead: with `prepare_ahead` 1 it is prepared, with 0 nothing
    is. A node started before its deployment's first epoch would
    otherwise have no inputs when that epoch starts.
  - *`cutoff_slot` or the schedule gives the epoch no cutoff, no start or
    no end*: `ScheduleInconsistent`. The design has no status for a
    schedule that does not place an epoch.
  - *The cutoff lies before one already read*: `ScheduleInconsistent`.
    Under one schedule cutoffs do not decrease, so the schedule at the
    horizon has moved under an epoch already read, and the registries at
    the earlier cutoff are no longer held (W17-6). A follower that never
    read at the later cutoff gives such an epoch, so here two followers
    of one chain can differ for one epoch: one has its inputs and the
    other has none and says why. Neither holds a snapshot the other
    would not build. It takes a schedule that is moved and moved back
    inside one epoch, which a validator that holds a change of the
    parameters to `min_notice` does not allow.
    `a_cutoff_that_moved_back_is_not_read_from_the_registries_of_a_later_slot`
    holds both followers.
  - *An epoch behind one already read or given*, which the follower is
    asked for when the clock it is told goes back: passed over, with no
    status. The node is past it.
  - *The beacon refuses the epoch*: a nonce source that cannot be asked
    is `Unavailable` and ends the poll; `BeaconError::Schedule` is
    `ScheduleInconsistent`; `TestBeaconOffDevnet`, `NonceSourceMissing`,
    `DescriptorMismatch` and `MarginBelowFloor` are `ParameterUnreadable`:
    the parameters name a beacon this node cannot take randomness from.
    Each case that a chain can reach has a test through `step`
    (`a_nonce_source_that_does_not_answer_is_the_chain_being_unavailable`,
    `a_beacon_whose_ledger_epochs_have_no_number_for_the_epoch_makes_it_inconsistent`,
    `a_deployment_with_the_test_beacon_off_a_devnet_has_no_epoch`,
    `the_ledger_nonce_beacon_without_a_nonce_source_has_no_epoch`).
    Nothing produces `DescriptorMismatch` or `MarginBelowFloor` yet
    (WP38): their mapping is held by the test of `without_randomness`
    only.
  - *The slot the beacon is asked at* is the epoch's start slot (step
    4.4). With the ledger beacon that slot chooses the ledger epoch whose
    nonce the randomness is derived from, so another slot of the epoch
    would give another topology for an epoch that ends on a ledger epoch
    boundary. Held by `the_randomness_is_that_of_the_slot_the_epoch_starts_at`.
  - A status that names an epoch is given at every poll for as long as it
    holds, and the pass ends at that epoch: the epochs after it are not
    looked at.
- **Why**: each is a case the step list reaches and has no answer for.
  The statuses are the three the design has; none was added.

### W17-8 — confirmed history that changes

- **Design**: step 1 compares the hash of `block_at(ingested_height)`
  with the stored one; on a difference it emits `DeepRollback`, discards
  everything but "the digests of epochs already pushed" and continues
  from height 0. Step 4.5: if the rebuilt `(digest, eta)` differs, emit
  `SnapshotDiverged`, "Otherwise emit `Inputs`".
- **Built**:
  - *How it is noticed.* Also when the source's tip is below the horizon:
    `block_at` of a height above the tip is `Unavailable` on both chains
    built so far, and a chain that got shorter would be reported as a
    source that is away, for as long as it stays shorter. And when the
    source says so itself (`ChainError::DeepRollback`), which the design
    declares and gives no meaning in the step list.
  - *What is kept.* For each epoch given, its snapshot and randomness,
    not the digest alone: the keys of those snapshots are what
    `SnapshotKeys` is made of, and they are not withdrawn by a rollback.
    The addresses and the keys last given, and the beacon with the nonces
    it has read (ADR 0053), stay as well
    (`the_beacon_keeps_the_nonces_it_has_read_also_when_the_chain_is_read_again`).
    So do the narrowings last given for each epoch (below). The
    parameters read at the horizon do not: they are those of the chain
    that was replaced
    (`after_a_rollback_to_a_chain_with_no_deployment_an_epoch_given_is_measured_where_it_was_read`).
  - *The narrowings of an epoch given again.* The inputs given again
    carry the narrowings of the chain as it is now. A node that is in the
    epoch drops them with the inputs (DESIGN 9.2: an index at or below
    its current one) and takes narrowings from a `Tip` only (9.6). So the
    narrowings last given are kept while the chain is read again, and
    when the epoch is given again with other narrowings, a `Tip` comes
    after the inputs, in the same poll, also when a later epoch ends the
    poll with a source that does not answer. It names every epoch
    followed that has been looked at again since the rollback; one not
    yet looked at again is left out, as what narrows it on the chain as
    it is has not been read, and the core keeps the narrowings it holds
    for an epoch a `Tip` does not name (DESIGN 9.6). Without it a revocation that only the replacing
    chain confirms after the cutoff was not applied by a node that ran
    through the rollback, for the rest of the epoch, and a narrowing that
    chain does not hold stayed. Held by
    `a_revocation_confirmed_by_the_chain_that_took_the_place_reaches_an_epoch_given_before`,
    `a_narrowing_the_chain_no_longer_confirms_is_taken_back_from_an_epoch_given_before`,
    `narrowings_that_a_rollback_leaves_as_last_given_are_in_no_view_of_the_tip`,
    `one_view_of_the_tip_follows_the_inputs_given_again_and_names_every_epoch`,
    `an_epoch_given_again_is_in_a_view_of_the_tip_though_a_later_one_ends_the_poll`,
    `after_a_rollback_the_narrowings_are_those_of_the_chain_as_it_is`, and
    the property `a_node_in_an_epoch_holds_the_narrowings_of_the_chain_as_it_is`:
    over histories in which blocks after the cutoff are replaced, a node
    that takes the inputs once and narrowings from the views of the tip
    holds what a follower that reads the chain for the first time gives.
  - *After `SnapshotDiverged` the inputs are given.* The design gives
    nothing. A node that has the epoch prepared and is not in it yet
    would then enter it with the inputs of a chain that no longer exists;
    the core acts on `SnapshotDiverged` only for the epoch it is in. With
    the inputs given after the status, the core replaces the prepared
    entry, and a node in the epoch has stopped at the status before.
  - *Other randomness is divergence too*, with the same snapshot: the
    design's `(digest, eta)`.
  - *An epoch given before that cannot be prepared any more* (W17-1,
    W17-7) has its status and `SnapshotDiverged`, at every poll. The
    design's step 4 stops at the status and never reaches 4.5.
  - *Epochs the wall clock has left.* The design looks again at the
    epochs from `epoch_at(wall_slot)` on. A node that could not prepare
    the next epoch is still in the one before (`max_hold_epochs`), and
    that one would be neither compared nor narrowed after a rollback.
    Every epoch given before is looked at again, in its order, before
    those of the window. One that cannot be prepared any more is said to
    have diverged, once, and is let go, with no status that asks for it
    to be prepared: the epochs after it are then read as by a follower
    that never gave it, so that two nodes do not differ by what one of
    them gave before. After an epoch is let go the same poll goes on to
    the epochs of the window
    (`after_an_epoch_that_is_over_is_let_go_the_poll_goes_on_to_those_ahead`).
    An epoch behind those given before the rollback is passed over, not
    given for the first time
    (`after_a_rollback_an_epoch_behind_those_given_before_is_passed_over`).
  - *Where an epoch given before is looked at.* At the cutoff the
    parameters at the horizon give it, as any epoch, with two exceptions
    in which they give none and nothing the epoch was derived from has
    changed. (a) The schedule at the horizon is anchored at a later epoch,
    once an announced change of the epoch length is in force (rule P5),
    and has no start for the epochs before its anchor
    (`ScheduleError::BeforeAnchor`). Such an epoch, which the wall clock
    has always left, was said to have diverged and let go, though its
    snapshot and randomness were what they had been; a node still in it
    stopped at once. (b) The parameters cannot be read at the horizon at
    all, so there is no schedule. Then no epoch given before was looked
    at, and a node in an epoch that the chain as it is no longer holds
    was never told: it ran to the end of its epoch, and installed and ran
    an epoch it had prepared from the replaced chain as well. In both
    cases the epoch is now read at the cutoff its snapshot was read at,
    where the parameters have to place it as they did; the same snapshot
    and randomness give the inputs again, anything else is the divergence
    it is for any epoch. In (b) there is no window, so each epoch given
    before is looked at in its order, and the wall clock has left it once
    it is past the end the epoch was given with; no epoch that was not
    given is looked at, and the status of W17-7 follows. A schedule that
    has a start for the epoch and no cutoff is no such case: it places
    the epoch elsewhere than it was given, and the epoch is
    `ScheduleInconsistent` and has diverged. Held by
    `an_epoch_the_schedule_no_longer_places_is_measured_at_the_cutoff_it_was_read_at`,
    `an_epoch_the_schedule_no_longer_places_has_diverged_if_its_cutoff_reads_otherwise`,
    `an_epoch_given_before_that_the_schedule_knows_and_gives_no_cutoff_has_diverged`,
    `after_a_rollback_to_a_chain_with_no_deployment_an_epoch_given_is_measured_where_it_was_read`,
    `an_epoch_given_before_that_reads_as_it_did_is_given_again_though_the_horizon_cannot_be_read`
    and
    `after_a_rollback_to_a_chain_with_no_deployment_the_running_epoch_has_diverged_first`.
- **Left open, for WP38**: an epoch given before that lies after the
  window (the clock went back as well) is not looked at until the window
  reaches it. A prepared epoch that has diverged and has no inputs to
  take its place (the chain as it is holds no snapshot for it) stays
  prepared in the core, which acts on `SnapshotDiverged` only for the
  epoch it is in (DESIGN 9.5) and installs a prepared epoch also when
  stopped (9.3, step 1). The follower says `SnapshotDiverged` for that
  epoch at every poll from the moment the pass reaches it, so the node
  stops once it is in it; a core that dropped such a prepared epoch
  would not enter it at all. That is the core's (WP15), and the
  hardening of the deep rollback is WP38's. The follower takes a
  rollback from the source's word and from one hash; a source that lies
  about either is WP38's (`CrossChecked`).

### W17-9 — the snapshot keys

- **Design**: `SnapshotKeys`, "node keys of the snapshots in use", emitted
  with `Inputs` in step 4.5.
- **Built**: the union of `node_keys()` over the snapshots of the epochs
  the follower follows; given only when the set differs from the one
  given last; and before the `Inputs` that change it, so that the book
  knows a snapshot's keys by the time the core can act on the snapshot.
  The follower cannot know which snapshots the core has in use, so it
  follows the epochs given up to a count of `prepare_ahead + 1 +
  EPOCHS_KEPT_BEHIND` (4) and lets the oldest go beyond that. Those are
  also the epochs whose narrowings a `Tip` carries.
- **Why 4 behind**: a core holds an epoch that ended for
  `max_hold_epochs` (default 1) when the next is not prepared, and a
  revocation has to reach it there. The count is a constant and not the
  core's setting, which the follower is not given; a deployment that
  sets `max_hold_epochs` above 4 needs it raised, and WP18, which has
  both, is where that is seen. (WP18's review found that it does not:
  the epoch a core holds is the last one given, which is never the one
  let go. W18-10.)
- **When it is made**: where the epochs followed change, when an epoch is
  given and when one is let go, and not at every poll: the union is made
  over every key of every snapshot followed. For an epoch let go it is
  made after the epochs ahead were looked at, so that a key of a snapshot
  given in the same poll is not taken back in between, and also when the
  source ends the pass there
  (`the_keys_of_an_epoch_let_go_are_taken_back_though_the_source_ends_the_poll`).

### W17-10 — the addresses

- **Design**: `Addresses`, "every winning node entry at the horizon",
  emitted "if changed".
- **Built**: the entries whose 32 bytes are a key the node accepts
  (`parse_public_key`, as the snapshot does: no session can be
  authenticated to another), active and withdrawing alike, an entry with
  no endpoint with an empty list. Compared with the map given last, which
  is empty before anything is given: a deployment with no node entry
  gives no `Addresses`. While the parameters cannot be read at the
  horizon there is no view and so no saying which outputs are entries;
  the addresses stay as last given, by the design's "nothing already
  pushed is withdrawn". After a rollback they are given if they differ
  from the last given, not from nothing.

### W17-11 — where the design documents differ, and which was followed

DESIGN 11.7 was followed where appendix B 2.9 differs:
`FollowerCore::new` takes the nonce source and `step` does not;
`FollowerOutput::SnapshotKeys` exists; the transport's trait is
`PeerDirectory` with `endpoints` and `is_registered`, not
`AddressResolver` with `resolve`; the book has `replace_horizon` and
`set_snapshot_keys`, not `replace`. Appendix B's step 4.3 names two of
the four `ViewError`s; DESIGN's "any `ViewError`" was built, and
`RegistriesChanged` and `ImmutableFieldChanged` are in the test with the
other two. The outputs of one poll are in the design's order: a deep
rollback's status, `Addresses`, `Status(Healthy)`, `Tip`, and then for
each epoch its statuses, `SnapshotKeys` and `Inputs`.

The nonce source is held behind a lock of the follower's own, so that the
beacon can be built again over the same source when the chain read again
after a rollback names another beacon. `beacon_for` takes the source by
value.

### W17-12 — files changed beyond the plan's list

The plan lists `src/chain/{follower,address_book}.rs`,
`src/network/directory.rs` and `src/network/mod.rs`. Also changed:
`src/chain/mod.rs` (the two modules and their names), `src/lib.rs` (the
name `PeerDirectory`, and documentation), and
`src/chain/follower/tests.rs`, the follower's tests in a file of their
own for their length. Public under `pubsub_node::chain`: `FollowerCore`,
`FollowerConfig`, `FollowerOutput`, `AddressBook`; under
`pubsub_node::chain::follower` also `EPOCHS_KEPT_BEHIND`. Public at the
crate root: `PeerDirectory`. `FollowerConfig::poll_interval` is not read
by the follower: it is the setting of whoever drives it (WP18). The
follower logs nothing; what it found is in its outputs.

### W17-13 — tests first, tests beyond the plan's list, and what was shown to fail

- **First.** The tests were written before the bodies and run against
  bodies that answer nothing: a `step` that returns no output, a book
  that knows nobody, `unbuildable` and `without_randomness` with one
  answer for every error. Of the 66 tests of that run (10 of the address
  book, 56 of the follower) 65 failed. The one that passed,
  `a_new_book_knows_nobody`, needs nothing of a body; it fails under one
  of the single changes below, a book that takes everyone for
  registered. Seven tests were added afterwards (below): 73.
- **The plan's list, and the test for each**: inputs only when the
  horizon has passed the cutoff and the randomness is ready
  (`inputs_wait_for_a_block_after_the_cutoff`,
  `inputs_wait_for_the_randomness`,
  `the_inputs_are_the_epoch_s_slots_randomness_and_snapshot_at_the_cutoff`);
  `ensure_block_after`
  (`the_chain_is_asked_for_a_block_once_the_wall_clock_is_past_the_cutoff`:
  not at the cutoff's slot, at every poll after it and with the cutoff,
  and not once the block is there); the confirmation depth
  (`nothing_is_read_above_the_confirmation_depth`,
  `a_rollback_within_the_confirmation_depth_changes_nothing`);
  `ParameterUnreadable` for each `ViewError`
  (`an_epoch_whose_cutoff_has_no_readable_parameters_is_unreadable`, the
  four of them, each with the test's own index reading that error at the
  cutoff and none at the horizon); `ScheduleInconsistent`
  (`parameters_at_the_cutoff_that_place_the_epoch_elsewhere_are_inconsistent`);
  a shared cutoff (`epochs_that_share_a_cutoff_share_one_snapshot`: three
  epochs under the ledger beacon, given in two polls, one allocation, and
  `epochs_with_cutoffs_of_their_own_have_snapshots_of_their_own`); the
  property (`narrowings_do_not_depend_on_where_the_polls_fall`: one
  follower polls where a generated history says, a second once at the
  end, and both give what the test folds from the history); `Addresses`
  only on change (`addresses_are_given_when_they_change_and_not_otherwise`);
  `SnapshotKeys`
  (`the_snapshot_keys_are_those_of_the_snapshots_given_and_go_with_them`);
  a deep rollback with unchanged content
  (`after_a_deep_rollback_that_changes_nothing_the_inputs_are_given_again`)
  and with changed content
  (`after_a_deep_rollback_that_changes_the_snapshot_the_follower_says_so`);
  `Unavailable` (`an_unavailable_source_withdraws_nothing`, for the tip,
  a block and the transactions; the block asked for and the nonces have
  a test each); the union
  (`a_key_is_registered_if_the_horizon_or_a_snapshot_holds_it`, and the
  property `the_book_answers_from_the_two_parts_it_was_given`).
- **Beyond the list**: one test for each case of W17-1 to W17-10 that
  the list does not name, and a second property,
  `a_follower_reads_the_confirmed_chain_and_nothing_else`: over generated
  chains that grow and roll back within the confirmation depth, with a
  poll after every move, the horizon, the addresses, the registries and
  the snapshot of every epoch given are those an index of the test's own
  reads from the chain, each epoch is given once and only after its
  cutoff is final, and no rollback or failure is reported. The
  expectations of the follower's tests are computed apart from it, by a
  `RegistryIndex` and `build_snapshot` of the test's own over the chain.
  No test reads a log, and none waits on time: the clock is a
  `ManualClock`, or the slot is told.
- **Shown to fail.** 54 single changes were made to a copy of the two
  files outside the checkout, one at a time, and the tests of the module
  run against each: the confirmation depth ignored; a cutoff taken as
  final at its own slot; the block asked for at the cutoff's slot, never,
  always; addresses given at every poll, or not remembered; no second
  fetch, one fetch at most, three; no entry observed as an open policy;
  epochs kept as they were across a rollback; divergence by the digest
  alone, by the randomness alone; the cutoff not checked against the
  parameters there; a shorter chain not taken for a rollback; the
  horizon's hash not compared; a reported rollback taken for a source
  that is away; the keys of the last epoch only, not given before the
  inputs, not given when an epoch is let go; each of the six checks of a
  source's answer left out; live epochs not narrowed; an epoch given with
  no narrowing; the cursor stopped a slot early; the registries at a
  cutoff read again for every epoch; one epoch more before the anchor;
  a beacon's schedule error and a snapshot with no digest each given the
  other status; epochs the
  wall clock has left not looked at, or kept when they cannot be read; an
  unreadable horizon that always names epoch 0, or keeps the parameters
  it had; an epoch behind not passed over; a cutoff before the cursor
  read all the same; no epoch let go, none kept behind; a `Tip` at every
  poll, or its last state not kept; the list of transactions not
  shortened, or kept across a rollback; the beacon never built again;
  and for the book: the horizon alone, the snapshots alone, both
  required, everyone registered. 49 failed a test at once. Five passed,
  and each was looked at:
  - a horizon at height 0 exempted from the comparison of hashes, or
    not: the exemption was code no test needed and no chain built so far
    tells apart, and it was removed. The removal is in commit `463a91c`,
    whose subject names tests only: a follower whose horizon is at height
    0 asks `block_at(0)` at every poll from that commit on. The branch is
    not rewritten to split it out;
  - a new horizon's slot not checked when its block holds no transaction:
    `a_horizon_with_nothing_in_it_in_a_slot_before_the_last_is_refused`
    was added;
  - a cutoff before the cursor read all the same: the test of it reached
    the same status by another path. The change gives a snapshot of a
    later slot's registries under an earlier cutoff;
    `a_cutoff_that_moved_back_is_not_read_from_the_registries_of_a_later_slot`
    was added (W17-7);
  - the horizon's block asked for again when nothing is confirmed: the
    answers are the same, the question is one more.
    `a_poll_that_finds_no_new_block_reads_nothing_again` now holds the
    questions of such a poll;
  - the epoch the cursor was moved for not kept: an epoch behind one that
    was read and refused was then called inconsistent.
    `an_epoch_behind_one_that_was_read_and_not_given_is_passed_over` was
    added.

  The four that remained were run again and each fails the test named. A
  55th change, the book's copies made books of their own, does not
  compile: `AddressBook` is `Clone` by being a handle.
- **Added after the first run of the code**, for a rule the first tests
  did not have: the three tests of an epoch the wall clock has left
  (W17-8), and `a_deployment_with_no_node_entry_gives_no_addresses`
  (W17-10).
- **The two properties' cases.** 128 cases for the narrowings and 48 for
  the confirmed chain, set in the file: a case of the second reads its
  chain again from the start after every move, and at the default of 256
  the test ran for more than two minutes.
- **After the review** (`analysis.md`, Addendum 23, F131 to F140). The
  follower had 63 tests at the review and has 82. Three rules were
  changed, each with tests written first that failed against the code as
  it was: the narrowings of an epoch given again reach a node in it in a
  `Tip` (W17-8; six tests and a property, `387082e`); an epoch before the
  schedule's anchor is read at the cutoff of its snapshot (W17-8; two
  tests, `2e13038`, narrowed to that one error by `c8b7d7b`, one test);
  an epoch given before is looked at again when the horizon has no
  parameters (W17-8; three tests, `06daa8c`). The snapshot keys are made
  where the epochs followed change (W17-9; one test, `c9a9930`). Tests
  were added for rules that held and that a single change broke with
  every test passing (`67ddd63`): the slot the beacon is asked at, the
  nonces kept across a rollback, a beacon schedule error through `step`,
  the poll that goes on after an epoch is let go, and an epoch behind
  those given before a rollback passed over. The function that makes a
  snapshot became a private value that a test replaces, so that W17-1 is
  held through `step` (`6718a46`). Each single change the review named
  now fails a test. For the change of `06daa8c` six single changes were
  run against the 82 tests, the file restored after each: the parameters
  kept across a rollback; the status naming the epoch after the last one
  followed instead of the last one given; an epoch never taken as left,
  always taken as left; the status for the horizon given also after an
  epoch ended the pass; an epoch given before not read at its cutoff
  when the horizon has no parameters. Each fails at least one of the
  three new tests.

## WP18 — Shell: `Node::from_parts`, slot ticker, follower loop; first end-to-end test

Starting commit `c975e70`. `src/node.rs` is refactored so that `Node::new`
and the new `Node::from_parts` share `Node::start`; `Node::new` keeps its
signature and its behaviour, the tests of the prototype shell pass
unchanged, the experiments do not use `Node`, and the pin digests are
unedited. One dependency changed: tokio's `test-util` feature, for the
tests only (W18-8). The package has no decision record of its own; what it
decides is recorded here and summarised in ADR 0062 ("The shell's
constructor, as built").

The three signatures of the design (DESIGN 6.4, 11.6, 11.7) are built as
written. What the design leaves open about them was decided (W18-1 to
W18-3), the constructor checks more than the design asks (W18-4), and the
node has two getters the design does not list for it (W18-5).

### W18-1 — the slot ticker: what a period is, and which slots are told

- **Design** (11.6): "Pushes `Event::SlotTick` once per slot, never more
  often than every `min_period` (100 ms by default; 20 ms on a devnet)."
- **Built**: the ticker reads the wall clock once in each `min_period` and
  pushes the slot the clock is in when that slot is later than the last
  one it pushed. It pushes the slot it starts in at once.
- **Why a reading in each period, and not a wait until the next slot**: a
  wall clock need not move as the runtime's timers do. A devnet's may
  follow its chain log and a test's is set by hand, so a time to the next
  slot worked out from one reading is wrong for both. A slot is told at
  most one period after it began.
- **Which slots**: each slot once at most, and only a slot after the last
  one told. A slot shorter than the period, or a clock that jumps, is told
  as the one slot the clock is in then: the slots between are not told.
  The engine takes the greatest slot it was told (`handle_slot_tick`), so
  it needs no tick for a slot that was passed over; the note from WP14
  ("a `SlotTick` for each slot") holds in that sense. A clock that is set
  back tells nothing until it is past the last slot told.
- **A clock that read ahead**: the engine never goes back, so one reading
  of a slot far ahead, once told, is the node's slot until the clock is
  past it or the node is started again. Meanwhile the node installs each
  epoch it is handed, since its start is before that slot, and stops it
  at once, since its end is too; its chain reader reports `Healthy`. The
  ticker cannot undo a slot it told. It logs `wall_clock_behind` (warn)
  when the clock first reads a slot before the last one told and
  `wall_clock_caught_up` when it no longer does, once each. A wrong
  clock is not in the threat model of DESIGN 17; what the runtime does
  about one is WP28's (W18-10).
- **The period**: a period below one millisecond, zero included, is read
  as one millisecond (`epoch::SHORTEST_TICK_PERIOD`); a ticker with no
  wait would never yield. The default is a constant,
  `epoch::DEFAULT_TICK_PERIOD` (100 ms), which the caller passes: the
  signature has no default of its own. Which period a devnet uses is the
  configuration's (WP25).

### W18-2 — the follower loop: when it polls, what it pushes, how it ends

- **Design** (11.7): "`follower_loop` runs `step` on the blocking pool
  every poll interval and maps `Inputs`, `Tip`, `Status` to the three
  events and `Addresses`, `SnapshotKeys` to the book."
- **When**: the first poll is made at once; the next begins one poll
  interval after the last one ended, so two polls never run together and
  the time between two starts is the interval and the time a poll took.
  Each poll is told the slot the wall clock is in, read just before it. An
  interval below one millisecond is read as one millisecond
  (`chain::follower::SHORTEST_POLL_INTERVAL`).
- **What**: every output of every poll, in the poll's order (the note
  from WP17). A status that holds over many polls is pushed at each of
  them; the loop compares nothing, and the state takes a status it holds
  as that one. The documentation of `Event::ChainStatus` said "pushed
  when that changes"; it now says what is built.
- **A poll that panics**: the follower and its source are moved into the
  blocking task and are lost with it. The loop logs it, pushes
  `ChainStatus::Unavailable` once, with the reason
  `chain::follower::READER_STOPPED`, and ends. The node then holds its
  epoch for as long as its settings say and stops, as with any reader
  that is away. The design does not say; the alternatives were to end
  without a word, which leaves a status that says `Healthy` for ever, or
  to bring the node down, which is the runtime's to decide (WP28). A poll
  that is cancelled is the runtime going, and nothing is pushed.
- **The log**: the follower logs nothing (W17-12), so the loop tells the
  operator: a trouble when it begins and not at each poll, the end of all
  trouble, and each epoch whose inputs were read (`epoch_read`; the
  engine's `epoch_prepared` is for the inputs it keeps, and it may drop
  what the loop read). The texts name no requirement. A source's own text for `Unavailable` may change from poll
  to poll for the same trouble and is not compared.
- **`ChainError::RangeTooLarge`** still reaches the node as `Unavailable`
  through the follower; WP38 changes that, and this package leaves it.

### W18-3 — the chain module and the epoch module each name the node's events in one function

DESIGN 3.1 and 11.7 say "the chain module does not depend on `Event`", and
DESIGN 11.7, the file list of 3.1 and the plan put
`follower_loop(queue: EventQueue, ..)` in `src/chain/follower.rs`. Both
cannot hold. The signature and the place were followed: `follower_loop`
and the private `hand_over` it calls are the only code under `src/chain/`
that names `Event` or `EventQueue`; `FollowerCore`, its outputs and
everything else of the module do not, which is what the sentence protects
(the follower is tested without a node or a runtime).

The same holds for `epoch`. DESIGN 3.1 heads its list "Dependency
direction (no cycles)", `event` names `epoch` (`ChainStatus`,
`EpochInputs`, `TipView`), and DESIGN 11.6 and the file list of 3.1 put
`slot_ticker(queue: EventQueue, ..)` in `src/epoch/clock.rs`. The place
was followed, so `epoch` and `event` name each other: `slot_ticker` is
the one function under `src/epoch/` that names `Event` or `EventQueue`,
and the clocks, the schedule and the beacons do not. Before this package
`src/epoch/clock.rs` named only `chain::{ClockAnchor, Slot}`.

### W18-4 — what `Node::from_parts` refuses beyond what the design asks

DESIGN 6.4 gives the constructor one sentence ("Spawns the event loop and
the mailbox producer only"). It is built so, and it checks its parts
first. Every check comes before the node registers on the network, so a
refusal leaves no registration and no task; each refusal has a test that
registers the identity afterwards.

- **The signer's key is the identity** (`NodeError::IdentityMismatch`), as
  in `Node::new`. ADR 0062 left the question to this constructor.
- **The strategies were built for the identity**
  (`NodeError::StrategyIdentityMismatch`). The selection and the
  acceptance each hold the identity they were built for
  (`CipStrategyParams::self_id`) and gate an edge and draw the picks with
  it, not with the node's. Both strategy traits have an accessor,
  `built_for()`, `None` by default; `Selection` and `UnifiedAcceptance`
  answer it, and a set whose selection or acceptance answers another
  identity than `self_id` is refused. A selection secret of another node
  cannot be seen and is not checked. From the review (W18-10).
- **No value of `max_hold_epochs` is refused.** W17-9 left this package
  the choice between refusing a hold above
  `chain::follower::EPOCHS_KEPT_BEHIND` (4) and raising the constant, on
  the ground that the follower narrows an ended epoch for four epoch
  lengths only. The package first refused
  (`NodeError::HoldBeyondReader`); its review showed that the ground does
  not hold, and the refusal and the error are gone (W18-10). The engine
  takes every value: a hold whose end no slot can express does not end
  (ADR 0052). While the reader cannot read the chain a node that holds
  is told of no revocation, and this setting alone bounds that time
  (W18-10).
- **The signer signs with the identity key**
  (`NodeError::SignerNotEd25519`). `into_cip` checks that the identity is
  a valid Ed25519 key and cannot see the signer (ADR 0062, "Not checked";
  `analysis.md`, F39 and F40). The constructor asks the signer for one
  signature and verifies it with `Ed25519Verifier` under the identity
  key. What is signed is a link message of the node to itself in its own
  deployment (`Terminated`, a topic of zeroes, epoch 0), under the link
  handshake's domain tag: no other node accepts it, since a link message
  is signed for one recipient, and the node never sends it. No new domain
  tag was added: `cip/tags.rs` holds the set to the design's.
- **The verifier verifies Ed25519 signatures**
  (`NodeError::VerifierNotEd25519`). Two questions: it takes the
  signature of the first test vector of RFC 8032 (section 7.1), and
  refuses the same signature over other bytes. That rules out the
  prototype's verifier and one that takes or refuses everything. It does
  not prove a verifier sound, and the documentation says so. The design's
  `verifier` field was kept, and not replaced by the crate's own
  verifier, so that a caller can wrap it (to count, to cache); a wrapping
  verifier has a test.
- The order is: the signer's key, the strategies' identity, what
  `into_cip` refuses (`NodeError::Profile`), signer, verifier, then the
  registration (`NodeError::Network`).

`NodeError` gained the three variants. Their messages name no
requirement.

### W18-5 — two getters on `Node`

`Node::epoch_status()` is appendix B 2.12's accessor, given to the node
here: the end-to-end tests wait on it, and the status view (WP26) reads
it. `Node::epoch_context()` is not in the design's list for `Node`. It
returns the epoch the node is in with its randomness, which
`EpochStatus` does not carry, and is what "the next epoch has a different
η" is asserted on. A node of the prototype profile reports the idle phase
and the epoch of its nonce, as its state does. With `epoch_status` read
outside the tests, the lint expectation WP14 left on
`NodeState::epoch_status` is gone, as are the two allowances on `CipParts`
and `into_cip`.

### W18-6 — `NodeParts` has the fields that exist

As DESIGN 6.4 says of this package: `profile`, `self_id`, `network`,
`signer`, `verifier`, `strategies`, `fanout_strategy`, `epoch`, `recovery`
and `notifications`. `restored`, `persistence` and `local_signers` come
with WP26 and WP35. `from_parts` takes the parts apart by name, so a field
added later does not compile until the constructor uses it. The
documentation of `recovery` says that `DeliveryRecord::Both`, the default,
keeps every accepted message for as long as the node runs (W09-12), which
the in-process tests want and the runtime must not keep (WP28).

### W18-7 — the end-to-end tests: two clocks, moved by hand

- **Plan**: "tokio time paused, a manual clock, waits on getters".
- **Built** (`tests/common/cip.rs`): the wall clock is a `ManualClock`
  every node and the chain read, moved a slot at a time; the runtime's
  clock is paused. After each move the harness lets one second of runtime
  time pass (`World::settle`), in which every ticker reads the clock and
  every follower polls several times. On the current-thread runtime a
  paused clock does not advance while a blocking task is outstanding, so
  a wait ends only when every poll under way has ended and every task is
  idle: the tests do not depend on the machine's speed and none waits in
  real time (the eight take about three seconds together in an
  unoptimised build). A wait on a getter (`World::until`) moves the
  wall clock by a slot between two looks and is bounded in slots.
- **The chain**: the devnet chain in a temporary directory, each node
  with a handle of its own on the same log and one more for the test,
  which submits; or one `MemoryChain` behind a lock that every node's
  source shares, on which the harness pushes a block in each slot, since
  that chain makes none when asked. Two of the plan's tests run on both.
- **The deployment**: slots of a second, epochs of 20 slots from slot 20,
  the deterministic beacon with a lead of 2 slots and a cutoff margin of
  3, a confirmation depth of 0, `prepare_ahead` 1, a pick count and an
  admission budget of 3. With five or six nodes the small-topic rule
  makes the topology the complete graph, which is what "the full mesh"
  is asserted as: every node holds an active link with every other, in
  both directions, and nothing else.
- **"Re-forms the links"** is shown by a node that leaves without a word
  in epoch 0: the others keep their link with it to the epoch's last
  slot, and in epoch 1 hold a request to it that is not answered and no
  link, while the four that run form their mesh again. Without it the
  mesh of epoch 1 would look like the mesh of epoch 0 carried over.
- **"Revokes a publisher"**: the topic lists two node keys; the owner
  takes one off after the cutoff of epoch 0 and before that of epoch 1.
  From the next slots the revoked key's message is accepted by no node,
  its own among them, while the other key's goes through; the same holds
  in epoch 1, whose snapshot has the changed policy.
- **A message a test expects to be refused** is put in both ways: with
  `Node::publish` at every node, and with `Node::send` from a member to
  every other, which is how a peer with a link would hand it over
  (W18-10).

### W18-8 — files changed beyond the plan's list

The plan lists `src/node.rs`, `src/epoch/clock.rs`,
`src/chain/follower.rs`, `tests/common/cip.rs` and
`tests/cip_in_process.rs`. Also changed:

- `Cargo.toml`: a dev-dependency on tokio with `test-util`, for the paused
  clock the plan asks the tests to use. `Cargo.lock` did not change: the
  feature adds no crate.
- `src/error.rs`: the variants of W18-4.
- `src/state.rs`: the three lint allowances of W18-5 removed, nothing
  else.
- `src/event.rs`: the documentation of `Event::ChainStatus` (W18-2).
- `src/epoch/mod.rs`, `src/chain/mod.rs`, `src/lib.rs`: the names and the
  documentation. Public: `epoch::slot_ticker`, `epoch::DEFAULT_TICK_PERIOD`,
  `epoch::SHORTEST_TICK_PERIOD`, `chain::follower_loop`,
  `chain::follower::SHORTEST_POLL_INTERVAL`,
  `chain::follower::READER_STOPPED`, and at the crate root `NodeParts`.
- `src/chain/follower/tests.rs` and `src/chain/follower/tests/driven.rs`:
  the loop's tests, in a file of their own beside the follower's.
- `src/state/tests/mod.rs`: a comment that said no constructor exists.
- `src/strategies/connection/mod.rs`, `src/strategies/acceptance/mod.rs`
  and the two policies beside them: the accessor `built_for()` of W18-4,
  from the review. It changes nothing for a node of the prototype
  profile, which does not ask.
- `tests/common/mod.rs`: the module `cip`.

### W18-9 — tests first, tests beyond the plan's list, and what was shown to fail

- **First.** Each part's tests were written before its body was kept and
  run against a body that answers nothing. The ticker (a ticker that
  pushes nothing): of 12 tests 11 failed; the one that passed,
  `the_default_period_is_a_tenth_of_a_second`, reads a constant. The loop
  (a loop that returns at once): of 10 tests 10 failed. The constructor
  (no check, a state left in the prototype profile, both questions
  answered "no"): of 14 unit tests 12 failed; the two that passed are the
  prototype node's and the registration the network itself refuses. The
  end-to-end tests against the same constructor: 8 of 8 failed. The body
  of `from_parts` existed when its tests were written and was put aside
  for that run; the ticker's and the loop's did not.
- **The plan's list, and the test for each** (`tests/cip_in_process.rs`):
  `five_nodes_reach_the_full_mesh_in_epoch_0_from_a_devnet_chain` and
  `.._from_a_chain_in_memory`;
  `a_message_published_at_one_node_reaches_all_with_the_same_hash_over_a_devnet_chain`
  and `.._over_a_chain_in_memory` (the hash is also computed in the test
  from the message's fields with `cip::message::preimage` and SHA-256,
  and the signature verified under the publisher's key);
  `the_next_epoch_has_other_randomness_and_forms_the_links_again`;
  `a_policy_change_at_the_tip_revokes_a_publisher`;
  `a_node_registered_after_the_cutoff_takes_part_from_the_next_epoch`.
  The existing `Node::new` tests are untouched and pass.
- **Beyond the list**:
  `a_message_that_is_not_signed_as_the_cip_says_reaches_nobody`; the
  ticker's tests (`src/epoch/clock.rs`: at once, once per slot, within a
  period, a jump, slots shorter than the period, a clock set back, one
  reading per period, the period given, the shortest period, and the
  property `the_slots_told_are_the_new_greatest_readings`); the loop's
  (`src/chain/follower/tests/driven.rs`: the events in the poll's order
  against a follower polled by hand, the book and not the queue, the poll
  times, the interval, the shortest interval, the wall slot told, a
  source that does not answer, a status at every poll, a poll that
  panics); and the constructor's (`src/node.rs`, `from_parts`: in no
  epoch and fed by the network alone, nothing taken from the registry
  events, two nodes that enter the epoch they are handed and link, one
  test for each refusal of W18-4, the two questions on their own, and a
  node of the prototype profile).
- **Shown to fail.** Single changes, each run against the tests and the
  file restored after: the loop dropping `Tip` fails the revocation test;
  dropping `Status` fails both mesh tests; keeping `Addresses` from the
  book fails the late-registration test; dropping `SnapshotKeys` fails
  two of the loop's unit tests (no end-to-end test tells the two parts of
  the book apart: every key of a snapshot in them is also on the chain at
  the horizon); the constructor registering before its checks fails the
  refusal tests; the verifier asked one question fails two. Two changes to the tests'
  set-up: without the policy change the revocation test fails, and with
  the registration two slots before the cutoff the late-registration
  test fails. The loop's and the ticker's tests were run 30 times and the
  end-to-end tests 10 times without a failure.

### W18-10 — what the review of the package changed

- **The hold is not bounded by the constructor.** The follower lets an
  epoch go by count and not by time: it keeps `prepare_ahead + 1 +
  EPOCHS_KEPT_BEHIND` of the epochs it gave and lets go of the one with
  the smallest index. It gives epochs in their order from the one the
  wall clock is in and stops at the first it cannot give, and the state
  installs an epoch it holds as soon as that epoch has started, in every
  phase. So a node that keeps epoch E past its end has been given no
  later epoch that has started, E is the greatest index the follower
  follows, and E's narrowings go on being given for a hold of any
  length, by every poll that reads the chain. (The one exception is a
  state that let go of the inputs of E+1 because it held more than
  `MAX_PREPARED`, which takes a `prepare_ahead` of 4 or more: with 4,
  and a cutoff that lies four epoch lengths or more before its epoch,
  a poll made in E+1 gives the inputs of E+5 before the state is told a
  slot of E+1, and the state, which holds those of E+1 to E+4, lets go
  of E+1. It keeps E until E+2 starts, one epoch length, which is
  within the count. Test, of the state:
  `a_fifth_prepared_epoch_before_the_next_has_started_costs_the_next_one`.
  An earlier text of this entry said 5 or more.) The other way an epoch
  is let go,
  one the chain no longer holds as given, comes with `SnapshotDiverged`,
  which stops the node.
  `NodeError::HoldBeyondReader` and its check are removed; under
  `DegradedPolicy::Stop` the check refused a setting that is never read.
  What no count of the follower's helps: a poll that cannot read the
  chain gives no narrowings for any epoch, and a reader that has ended
  (W18-2) gives none again. A node keeps its ended epoch through both,
  with the publication policies it knew last, and `max_hold_epochs` is
  the only limit on that time; `u64::MAX` is none. DESIGN 9.5 states no
  bound and none is built. The hold is the time a node may act on
  policies it cannot refresh, and the configuration is told so (the
  note for WP25 in `tasks.md`).
  Tests: `the_last_epoch_given_is_narrowed_for_as_long_as_no_later_one_is_given`
  (the follower, an epoch kept for more than six epoch lengths while the
  randomness of the next cannot be read, and a revocation in a view of
  the tip) and the long and the endless hold in
  `the_node_acts_on_the_epoch_settings_of_its_parts`.
- **Strategies built for another identity are refused**
  (`NodeError::StrategyIdentityMismatch`, W18-4). The constructor took a
  set built with another node's identity: in a topic large enough for
  the gate to apply, such a node admits requests that fail its own gate,
  refuses ones that pass it, and asks peers whose check of its key
  fails. In the small topic of the end-to-end tests there is no gate and
  nothing showed. Test:
  `strategies_built_for_another_identity_are_refused` (the whole set,
  the selection alone, the acceptance alone).
- **The ticker says when the clock is behind the slot it told** (W18-1).
  A node whose clock read ten epochs ahead for a moment stayed stopped
  through the epochs that followed, with a reader that reported
  `Healthy` and no word from the ticker. The ticker now logs when the
  clock goes behind the last slot told and when it has caught up. What
  it decides is a pure step (`Told::read`), tested by example and by
  property. Not done: telling a slot far ahead only once a second
  reading confirms it. That would filter a wrong reading shorter than
  one period and nothing longer, the case the review ran among them
  (150 ms at a period of 100 ms or less), and it would delay every
  honest jump by a period; the remedy is the runtime's (WP28 note).
- **The property of the ticker draws repeated readings.**
  `the_slots_told_are_the_new_greatest_readings` drew its readings from
  all of `u64`, where two seldom coincide, and caught `>` slipped to
  `>=` in 8 of 20 runs. Three readings in four are now below 8; it
  catches the slip in 20 of 20.
- **The loop's record of inputs read is `epoch_read`** (W18-2), no longer
  the engine's `epoch_prepared` under another target and with other
  fields.
- **The end-to-end tests hand hostile messages over a link.** Every
  message the tests expected to be refused was put in with
  `Node::publish` at each node, so only the path of a local publication
  was run. `Node::send` from a member now puts a message on the receive
  path of every other node (`tests/cip_in_process.rs`,
  `send_to_the_others`): a message with another message's signature and
  one signed by its publisher's key over the prototype's bytes, each
  handed over by a node that holds a link with every other (none takes
  it, and each gives up its link with the node that handed it over,
  which is the receive path's rule for a signature that does not verify
  over a link); a message of a publisher the tip revoked, handed over by
  that publisher (refused, and no link is given up); a message signed as
  the CIP says, handed over by a node that is registered and holds no
  link (refused, and taken when its publisher publishes it); and a
  message of epoch 0 handed over again in epoch 1 (not taken twice). The
  test that publishes a forged message everywhere also publishes one
  signed over the prototype's bytes, which its comment named and its
  body did not have. Shown to fail, each a single change to the receive
  path alone, under which the tests as they were all passed: without the
  topic and publisher checks the revocation test fails, without the
  signature check the new test fails, and with a message taken from a
  peer that holds no link the late-registration test fails.
- **Tests first** (W18-9). The review could not run the stub of
  `from_parts` again, and found by changes of its own that the listed
  tests fail when the behaviour is broken. The order of the two commits
  stands as declared: the constructor with its unit tests, then the
  end-to-end tests the plan lists. Of what the review added, the
  refusals and the long hold were run against the code before the
  change and failed; the ticker's notes were written with their tests
  and then shown to fail under two single changes.
- **The module `epoch` names the node's events in `slot_ticker`**, which
  W18-3 recorded for `chain` and `follower_loop` only. Recorded there
  now, and in ADR 0053.
- **A link in the documentation of `NodeParts::verifier`** had a target
  that repeated its label, which `cargo doc` warns of; it has none now.
- **The verifier and the epoch settings of the parts reach the state.**
  No test showed it: with the crate's verifier or the default settings in
  their place every test passed. Tests:
  `the_node_asks_the_verifier_of_its_parts` (a wrapping verifier that
  counts is asked for a peer's link and for a peer's message) and
  `the_node_acts_on_the_epoch_settings_of_its_parts`. Each fails against
  the change it is for.

## WP31 — Stream tracker, chain checks, gap reporting

The package has no ADR of its own. ADR 0058 decided the tracker; this
section has what was built where the design documents differ from one
another, are silent, or could not be built as written.

### W31-1 — forwarding follows every acceptance

- **Design** (14.3): "Forwarding happens after `accept` returns `Ok`".
- **Built**: that. `Accepted::Delivered` has `late` and `conflicts_with`
  and no `recorded`; `record_and_fanout` forwards every accepted message;
  the events `publication_not_sent` and `message_not_forwarded` are gone
  with the function that logged them. The standing is not asked a second
  time before forwarding (W09-7 stands).
- **Why it ends**: a node accepts a message once. While it holds the body
  the store knows the hash; whatever the store kept, the stream's track
  knows the position, and where the node needs it the hash (W31-3). A
  track is removed only at an epoch install, when its topic has ended for
  the node and nothing accepted on it would still be held (W31-6), or
  under W31-2, and links are cleared at an install, so no copy sent in one
  epoch arrives in the next. Within an epoch a node therefore accepts, and
  sends on, a message at most once.

### W31-2 — which stream makes room for a new one

- **Design** (appendix D 3.2, step B): when the topic has
  `max_streams_per_topic` tracks, "first remove the track with no held
  body, no missing range and the lowest head; if none qualifies" drop for
  `stream_limit`.
- **Built**: a track may go only if, at the last epoch install, it had no
  missing range and the store held no body of its stream, and nothing has
  been accepted on it since. Among those the lowest head goes first, then
  the lowest publisher key. If fewer may go than it takes, none goes and
  the message is refused (`StreamLimit`): a refusal changes nothing.
- **The node's own stream** (review of WP31, `analysis.md`, F154): the
  stream of the node's own key is not held to the limit and never makes
  room. It is tracked beside the streams the limit allows, one more track
  per topic, whether a publication or a peer brought its first message.
  As first built, a publication of the node's own was refused like any
  first message, so as many other publishers as the limit, each with a
  body or a gap, kept the node from publishing, and from learning its own
  head through catch-up, which the publication gate of DESIGN 14.6 waits
  for. A topic above its limit by that one track takes a new stream only
  if two tracks may go.
  `the_nodes_own_stream_is_tracked_beyond_the_limit_and_makes_no_room`,
  `a_topic_that_cannot_make_room_for_a_new_stream_keeps_every_stream`.
  The keys of `local_signers` (DESIGN 8.4) are a later package's; whether
  their streams are exempt as well is for that package to say.
- **Reason**: the design's rule removes a track at any moment, and with it
  the node's only knowledge of the messages of that stream whose bodies
  the store did not keep. A copy of such a message still in flight is then
  the first message of a new stream: accepted again, forwarded again, at
  every node where the same happened. With a new stream arriving for each
  removal a message no store keeps could go round a cycle of links for as
  long as that lasted, which is the loop W09-9 was built to end. A track
  that was idle at the last install and is still idle has no copy in
  flight: links were cleared at that install.
- **Consequence**: a topic at its limit takes no new stream until the next
  install, though idle streams exist. Under the default limit (65,536
  streams per topic) that needs as many authorised publishers.
- **What it leaves**: W31-4, the third case.

### W31-3 — what the node remembers of a position without its body

- **Design** (14.1): "Equivocation evidence. The in-memory map
  `(stream, sequence) → (hash, hash)` is pruned when both bodies have
  expired or the floor has passed the sequence, and holds at most 16
  entries per stream (lowest sequence dropped first)."
- **Built**: each track has that map, with these differences.
  - An entry holds the first content and, if there is one, the second. It
    is made for every position with two contents, and for a first content
    that the store's slot does not record once it is inserted (a body
    larger than a bound, below a full stream, or the one its topic's share
    takes at once).
  - Where a track has an entry for a position, the entry and not the
    store's slot says which contents were accepted there.
  - A second content whose first the store's slot does not record is
    accepted, delivered, reported and forwarded, and its body is not put
    in the store. It lives in the entry only.
  - An entry is let go when the floor passes its position, at the install
    of the epoch in which the later of its bodies would have expired, or
    as the lowest of more than sixteen. The later of the two is the later
    of the expiry the entry had and the one of the content that joins it
    (review of WP31, `analysis.md`, F147): as first built, a first content
    that lived in the entry only lost its expiry to the second's, which
    is the earlier where the topic's retention was lowered in between.
    `a_pair_outlives_a_second_content_accepted_under_a_shorter_retention`.
  - The floor passes every position of a stream whose topic ended for the
    node (W31-6), so the entries of such a stream go with the end. What
    was accepted there stays accepted; a second content for it is refused
    as settled.
- **Reason**: limits 1, 2 and 5 of W09-9 are about messages the store
  never records. With no hash kept for them, a returning copy and a
  different content for the same position look the same to the node. It
  could refuse both, and then the second of a pair of conflicting
  publications would be dropped unseen wherever the first was not kept; or
  accept both, which is limit 1 again. The body of such a second content
  stays out of the store because a slot that recorded the second without
  the first would take a third for the second, and the parent-hash checks
  would compare neighbours against one content of two.
- **Bound**: sixteen entries of two hashes and an epoch index per stream.

### W31-4 — what a node no longer knows

Three cases remain in which a node has less than the design's table
(14.2: "`Accepted` (same sequence, different hash): second content:
accept, `Equivocation`; third: `Excess`") would have. In each the node
refuses or accepts once; in none does a message circulate or is one
delivered twice within the life of a track.

1. **A first content the store recorded and a byte bound took later.**
   The track knows the position is accepted and has no entry for it (an
   entry is made on acceptance, and the store recorded this one). Every
   further content for the position is refused as settled: the same
   message, and also a second content, which is then neither delivered,
   reported nor forwarded by this node.
   `a_message_whose_body_the_share_took_stays_dropped_when_the_store_has_room`.
   Closing it means an entry for every accepted position, which is the
   unbounded record the design rules out; making the entry on eviction
   means the store telling the tracker of every body a byte bound takes,
   which was not built.
2. **Beyond sixteen positions of a stream.** The same, for the lowest
   positions of a stream of which more than sixteen have an entry.
   `the_contents_of_at_most_sixteen_positions_are_remembered_without_a_body`.
3. **A stream that made room, or whose topic stayed ended for the node
   beyond its retention.** Its track is gone. A message of it that
   arrives later is the first of a new stream: refused while there is no
   room, accepted once when there is, though the node had accepted it
   before. Where the store still holds the body it is a duplicate as
   ever. `a_message_of_a_stream_that_made_room_does_not_circulate`,
   `a_message_the_store_did_not_keep_is_not_accepted_again_when_its_topic_is_back`
   (its last lines).
   As first built this case held for every topic that ended, from the
   install that ended it, and did more than the paragraph said: see
   W31-6.

### W31-5 — the tracker's types

- **Design** (appendix D 2.5) gives `MissingRange` the fields `attempt`,
  `asked`, `hint` and `reported`, has `advance` create the track, passes
  the whole configuration, and has `raise_floor` public.
- **Built**: `MissingRange { last, declared, parked }`. The four fields
  belong to the requests for a range, which WP33 and WP34 build; `parked`
  is the one thing this package has to say of a range the node is not
  asking for, and its reason. `StreamTrack::begin` creates a track and
  `advance` moves one. The limits a track needs are `TrackLimits`, three
  numbers read from the settings. `raise_floor` is private: the three
  rules that raise the floor are the track's own. `TrackEvent` has a
  fourth case, `Parked`, for a range the node stops asking for and keeps.
- **Added bounds**: `epoch_heads` holds at most 256 entries
  (`MAX_EPOCH_HEADS`), the oldest let go first. The settings bound
  neither the longest retention nor the extra epochs of the horizon from
  above: a horizon of more than 256 epochs is never reached, and the
  window and the count bound the track all the same.
- **The count after a fill** (review of WP31, `analysis.md`, F152). A
  fill strictly inside a range makes two of it, which the appendix does
  not count: its count rule runs in `advance` only, and a window of 1024
  can then hold 512 ranges of a stream. As first built the count rule ran
  after a fill too and gave up the lowest range. That let any linked
  peer make a node give positions up. In the review's run a stream was
  met at sequence number 2000 and the peer brought every other message
  of the window: 448 ranges were given up, the record of given-up ranges
  forgot all but 64, and 384 genuine messages were refused as settled
  from then on. **Built now**:
  a fill gives nothing up. A message strictly inside a missing range of
  a stream that has `max_gaps_per_stream` ranges does not fit
  (`StreamTrack::fill_fits`) and is refused with `DropCause::GapLimit`,
  a cause DESIGN 8.3 does not list; its position stays missing. A
  message at either end of a range fits always, so a range is still
  filled from its ends, and a stream at its limit is filled completely
  by messages that arrive in order.
  `a_message_inside_a_missing_range_is_refused_where_it_would_make_one_range_too_many`,
  `every_other_message_of_a_range_gives_nothing_up`.
  **For WP34**: a run recovered into a stream at its limit has to be
  applied from an end of the range it lies in (the last message first
  for the highest chunk of a range), or its first message is refused and
  the rest with it.
- **What is left of that exposure, by the design's own rule.** Messages
  that arrive above the head in ascending order with one position
  skipped each time reveal one range each, and `advance` gives up the
  lowest of more than `max_gaps_per_stream` (appendix D 2.5); the record
  of given-up ranges forgets the lowest of more than as many (DESIGN
  14.2), and a forgotten position is settled. A peer that brings 1, 3,
  5 and so on of a stream the node has not seen, ahead of the peers that
  bring the rest, therefore still makes the node refuse the earliest of
  the others. Refusing the message that reveals one range too many would
  stop the stream's head instead, against the CIP's "continue delivering
  newer messages"; not forgetting is the unbounded record the design
  rules out. Not changed. It is the departure DESIGN 14.2 states
  (feedback item 15), with one thing the design does not say: a peer
  that is not the publisher can bring it about. Carried to the note on
  WP39.
- **A stream that ends** (`StreamTrack::end`, W31-6): the floor is raised
  past the head for `TopicEnded`, and the declared ranges are returned in
  place of events, since a range the application was not told of is
  given up without a report there.
- **`held_until`**: the epoch at whose install the last message accepted
  on the stream expires, or would have. It is what keeps the track of an
  ended topic (W31-6).
- **The horizon** may raise the floor to one above the head. Every
  position is then settled or given up, and the next message of the
  stream advances the head as before.
- **The allowance** (14.1) is a field of the track: it exists for the
  streams the node tracks and is full for a stream it meets.

### W31-6 — `on_epoch_installed`, `on_tick`, `on_authorisation_changed`

- **Design**: `on_epoch_installed(state, previous, current)`, "called by
  area B at the end of its install" (appendix D 3.8); `tasks.md` placed it
  at the end of `install_epoch`.
- **Built**: `on_epoch_installed(state, current)`, called from `advance`
  after the install and after the check that stops a node whose epoch has
  already ended. `advance` discards the effects of an install that stops
  the node (its dial pass); called inside `install_epoch`, the
  notifications would go with them. `previous` has no reader in this
  package (it selects the restore, WP35) and is left for the package that
  reads it.
- **Steps of 3.8 built**: evict what expired; name the subscribed topics
  to the store; end the topics no longer subscribed (a final report for
  each declared range, the bodies kept: DESIGN 14.1, "No purge on
  revocation or topic end", over the appendix's `purge_topic`); review
  the standings; the horizon rule; and one step the appendix does not
  have, marking the tracks that may make room (W31-2). **Not built, being
  later packages'**: clearing requests and serving budgets and starting
  catch-up rounds (WP32 to WP34), restore and persistence (WP35).
- **The tracks of an ended topic** (review of WP31, `analysis.md`, F141).
  DESIGN 14.4 says to finalise the gaps and keep the bodies; it does not
  say what becomes of the tracks. As first built they were dropped at
  the install that ended the topic. A topic subscribed again within its
  retention was then met anew while the store still held its bodies: the
  next message of a stream began a track that took every earlier
  position for missing, the application was told of a gap for messages
  it had received, the gap could never close because a copy of a held
  body is a duplicate before the track is asked, and once the bodies had
  expired the same messages were accepted and delivered a second time.
  **Built now**: each stream of an ended topic ends. Its declared ranges
  are reported with `TopicEnded`, every missing position is given up, and
  the floor passes the head. The track stays while the store holds a body
  of the stream and until the last message accepted on it would have
  expired, whatever the store kept; at the first install after that with
  the topic still ended it goes. A topic that comes back before finds
  what was accepted accepted, and takes a message for a position that
  was given up, late. `a_topic_subscribed_again_knows_what_it_accepted`,
  `a_position_missing_when_its_topic_ended_is_taken_late_when_the_topic_is_back`,
  `a_stream_with_no_body_is_tracked_through_its_retention_after_its_topic_ended`.
  A track of an ended topic counts among the streams of its topic and
  may make room like any idle one once the topic is back.
- **A track that goes is logged** (review of WP31, F151): one
  `stream_untracked` event for each, with the topic, the publisher, the
  head and the cause, `made_room` or `topic_ended`, from the state
  transition. A later second acceptance of a message of that stream can
  be traced to it.
- **`on_tick`** declares the gaps whose grace period has ended and keeps
  the tick. Scheduling requests is WP34's.
- **`on_authorisation_changed`** parks and unparks. It purges nothing
  (DESIGN 14.1 over appendix D 3.9) and there are no requests in flight
  to abandon yet. It is called from `handle_tip_view` when the narrowings
  held for the current epoch differ from those held before the view, and
  from `on_epoch_installed`. A range that was not yet declared is parked
  without a notification; when its grace period ends the application is
  told of the gap and, with it, that the node is not asking.
- **The store at an install**: `evict_expired` and `set_subscribed_topics`
  had no caller before this package. Bodies now expire, and a topic's
  share follows the subscriptions of the epoch.

### W31-7 — the parent-hash checks

- **Design** (appendix D 2.6): `check_edges(store, stream, q, hash,
  parent)`.
- **Built**: `check_edges(store, message, hash) -> EdgeReport { conflicts,
  check }`. The edge below is checked if the store's slot at the sequence
  number before holds a hash; sequence number 0 is checked against the
  zero parent. The edge above is checked only if the store's slot records
  the message itself, each body held at the next sequence number against
  the hashes of this slot. A conflict of the message itself is always
  returned; one of a successor is returned the first time
  (`mark_conflict_reported`). `check` is `Conflict` if a checked edge
  fails, reported before or not; `Verified` if both edges were checked;
  else `Incomplete`.
- **Consequence of W31-3**: a second content that is kept out of the store
  is checked against what precedes it and not against what follows.

### W31-8 — the order of what the application is told

- **Design**: 14.3 has "`Notify(Delivered)`; chain-check notifications;
  `Notify(Equivocation)`"; appendix D 3.2 has the equivocation before the
  chain conflicts and the gap notifications last.
- **Built**, following 14.3: the delivery, each chain conflict, what
  changed in the stream's gaps, then the equivocation. `GapUpdated.chain`
  is the check of the message that filled the range.

### W31-9 — the acceptance allowance

- **Design** (14.1): "A received message that finds the bucket empty is
  dropped with `DropCause::RateLimited` before it is recorded".
- **Built**: a message a peer brought is refused if the allowance at the
  current tick is less than the message's accounted size (payload plus
  256 bytes), which is what "empty" has to mean for a bucket in bytes.
  The check comes after the checks of content and position and before
  room is made for a new stream, so a refusal changes nothing; a
  duplicate takes nothing from the allowance. Sources other than a
  publication are all held to it, recovery among them ("recovered at the
  permitted rate"). The tick is the last one the slot clock told; a state
  that was never told one is at tick 0, where every stream has its
  capacity and regains nothing.
- **The reserve for a stream's past** (review of WP31, `analysis.md`,
  F142, and the check of its fix, F155 and F156; not in the design). The
  design has one allowance per stream, and every message a peer brings
  draws on it, also one for a given-up position below the floor. A node
  that met a stream late has the whole of its history as given-up
  positions, so a linked peer that replayed fifteen old messages of the
  largest payload, each genuine and each accepted late and sent on, had
  the stream's new messages refused as `RateLimited`, and one more per
  tick kept it so; the replay being forwarded, at every node downstream
  that met the stream late as well.
  **Built**: where the node knows a message to be of its stream's past,
  the message is accepted only if the allowance covers it and
  `ACCEPT_HEAD_RESERVE` more, half the capacity, a constant of the
  implementation like the two of DESIGN 14.1. That is a message for a
  position given up, one for a gap the application was told of, and a
  second content for an accepted position. A message above the head of
  its stream, the first of a stream, and one for a gap still in its grace
  period may use the whole allowance. What a stream publishes now, at up
  to the rate the allowance regains, is therefore not held up by the
  positions the node gave up or declared missing; the burst a replay of
  those can take is half the capacity.
  `old_messages_leave_half_the_allowance_to_the_head_of_the_stream`,
  `a_fill_leaves_the_reserve_once_its_gap_is_declared`.
- **Why a gap in its grace period is not held to the reserve** (F156).
  As first built (`23f18db`) every message at or below the head left the
  reserve, and a message that arrives after its successor is such a
  message. Fourteen messages of the largest payload from one peer, each
  pair in the wrong order, 921,088 bytes and within the capacity, had
  four refused, with no peer at fault: under the reordering of a mesh
  the burst a stream could deliver was seven such messages and not the
  fifteen of DESIGN 14.1, and a refused message is not sent again by
  dissemination. A gap in its grace period is messages in transit by the
  design's own definition (14.2), so its fill is taken as the stream's
  present. A node whose `gap_grace_ticks` is zero declares every gap at
  once and so holds every such message to the reserve.
  `a_burst_that_arrives_out_of_order_has_the_whole_allowance`, in three
  orders.
- **What the reserve does not cover**: two cases in which genuine old
  messages still take the allowance of new ones. Neither is closed, and
  both are **a decision for the owner**.
  1. *The grace period of a stream met late* (F156, the price of the
     bullet above). A node that meets a stream late by a new message has
     the `backfill_window` positions below it as one suspected gap. For
     `gap_grace_ticks` ticks, two under the default settings, a peer that
     replays those positions has the whole allowance: fifteen of the
     largest payload at once and one for each further tick, and the new
     messages of those ticks are refused. The tick that declares the gap
     ends it. The setting has no upper bound, so an operator who raises
     the grace period raises this with it. The other choice is the one
     first built, which halves the burst of every stream under
     reordering.
  2. *A stream whose present the node has not met* (F155). The node
     knows a stream's past only below its own head. Old messages that a
     peer brings in ascending order to a node that is new to the stream,
     or whose head is behind them, are above the head and are taken for
     the stream: sixteen take the whole allowance, and then one of the
     largest payload per tick is accepted while every new message of the
     tick, of the largest payload or of four bytes, is refused
     (reproduced for twenty ticks). It ends with the first new message
     that is accepted, one that arrives before the old one of its tick:
     the head is then where the stream is, the rest of the replay was
     given up, and the reserve holds. Until then it lasts as long as the
     peer has history to bring.
     `a_stream_met_from_its_beginning_is_held_up_until_a_new_message_is_accepted`
     asserts both halves. Both messages are genuine and above the head,
     and nothing the node holds tells them apart. A remedy needs
     something the design does not have: a share of a stream's allowance
     for each link, which costs a record per stream and link and takes
     from the burst one honest peer can deliver; or a rule on the
     message's timestamp, which the publisher signs and which the CIP
     gives no consensus meaning and forbids relying on for ordering. Not
     built.
- **Consequence for recovery**: a recovered message is for a declared
  gap or a given-up position, so recovery proceeds while the allowance
  is above its half, and waits while a stream publishes at the full rate
  from an allowance below it. All of the above is carried to the note on
  WP39 beside feedback item 25.
- **A refusal takes nothing from the allowance**, whatever the refusal:
  `a_refused_message_takes_nothing_from_the_allowance`, and the
  fingerprint of `assert_dropped_unchanged`, which holds the whole track.

### W31-10 — files changed beyond the plan's list

- `src/state.rs`: `record_and_fanout` forwards every acceptance; the
  lint expectation on `publisher_standing` went with its first reader
  outside the tests.
- `src/recovery/store.rs`: `accounted_size` is visible to the crate, one
  word.
- `src/state/tests/cip_message.rs`: the tests of W09-9 turned round; its
  fixtures are visible to `cip_recovery.rs`; its fingerprint of a state
  has the tracks.
- `src/state/drop_cause.rs` (review of WP31): `DropCause::GapLimit`, tag
  `gap_limit`, the twentieth cause and one DESIGN 8.3 does not list
  (W31-5).
- `src/state/tests/mod.rs`: the new module.
- `src/recovery/types.rs`, which the plan lists, needed no change.
- `docs/decisions/0058-…`, `tasks.md` and this file.

### W31-11 — tests first, tests beyond the plan's list, and what was shown to fail

- **The tracker and the chain checks** were written with their tests and
  the tests were then run against bodies that answer a constant: 51 of the
  tracker's 60 fail, 14 of the chain's 16. The nine and the two that pass
  assert that nothing happens (a fill of a position that is not missing, a
  correct chain reports no conflict).
- **The acceptance point**: the tests of `state::tests::cip_recovery`
  and the turned tests of `cip_message` were run against the acceptance
  point of WP09 with the three new functions doing nothing. Of the 28 of
  `cip_recovery` written by then, 26 fail, and 14 tests of `cip_message`.
  The two that pass hold in that form too (a correct chain brings no
  conflict, since nothing reported one; a topic subscribed again knows
  the bodies it holds). Run against the implementation, four of the 28
  had a wrong expectation and were corrected, none by changing the code:
  the hashes of the chain vectors were mistyped; a late message at
  sequence number 0 also shows its successor's missing parent; an install
  through the fixture tells the clock first, which declares a gap the
  test meant to leave undeclared; and the horizon rule settles a position
  one install before a pair's later body would expire. The last became a
  test of its own. Two more were written after the implementation, for an
  install that stops the node and for a publisher the next snapshot
  leaves out: 31 in all.
- **Single changes**, ten, each against the tests of `state::tests`: the
  allowance not checked (2 tests fail); a second content always stored
  (2); an unrecorded first content not remembered (10); a given-up
  position not marked late (5); no track marked as free to go (2); the
  tip view not reviewing the standings (2); the tick not told (14); a
  settled position accepted (5); an ended topic keeping its tracks (2);
  nothing declared at once for a recovered message (1).
- **Beyond the plan's list**: the stream limit and which stream makes
  room; a publisher's standing lost at an install; a view for another
  epoch; a fill that names a wrong parent; a pair remembered as long as
  the later of its two.
- **The property** "every accepted message is notified exactly once" runs
  scripts of deliveries, publications, ticks and installs under five
  settings (the defaults, streams at their bound, a topic at its share,
  bodies larger than a share, positions given up) and checks at each
  step: an acceptance tells the application once and sends once on every
  other link; a refusal has no effect; no message is delivered or sent
  twice; at most two contents are delivered for a position, the second
  reported against the first. It verifies no signature, which costs more
  than the rest of a step. A test beside it counts what one script
  reaches.
- **A fixture writes the tick** into the state (`pass_ticks`) where a test
  of `cip_message` needs 255 ticks: told through the slot clock, they
  would carry the state past the end of its epoch.

### W31-12 — after the review: the tests that could not fail, and what was shown to fail

The review of WP31 (`analysis.md`, addendum 25) found tests of this
package that pass with the rule they are about removed. What was done:

- **"A refusal changes nothing"** was checked on the number of tracked
  streams and a track's gap report. The fingerprint now holds the whole
  track of the message's stream (floor, head, missing and given-up
  ranges, remembered contents, allowance, last expiry) and the tick.
- **The topic's retention** was 2 in the fixtures and so was the default
  of a topic that states none. The fixtures' nodes now give such a topic
  5 epochs (`UNSTATED_RETENTION`), and one test changes a topic's
  retention between two installs.
- **The store at an install** had a test for the eviction only. Two
  more: a topic's share follows the subscriptions of the epoch, and what
  expired leaves before the store is divided.
- **A late message delivered once** was asserted where the store held
  the late body, so the store refused its copy. One more example where
  it does not.
- **The tracker's properties** asserted the bounds of the remembered
  contents on a record that was always empty. Every position a script
  takes is now remembered, with an expiry and at random a second
  content; the first property also runs under a wide window, a high
  count and a long horizon, where more than sixteen positions come
  together.
- **Single changes**, twenty-one, each made in the checkout, run against
  `recovery::`, `cip_recovery`, `cip_message` and `cip_epoch` (305
  tests) and taken back: an ended track kept only with a body (2 tests
  fail); never kept (7); a stream that ends gives nothing up (5); a fill
  fits always (5); no reserve (1); `remember` replaces the expiry (2);
  the node's own stream held to the limit (2); the node's own stream may
  make room (1); a duplicate the store holds charges the allowance (1);
  a settled message charges it (11); the horizon from the default
  retention (2); the expiry from the default retention (14); the expiry
  of what is remembered from a constant (1); the store not told the
  subscriptions (2); the store divided before what expired leaves (1); a
  late message left in the given-up record (2); `make_room` removing
  before it knows there is room (2); the last expiry of a stream not
  recorded (1); and against the two properties of the tracker alone: the
  remembered contents not capped (fails, five runs of five), not let go
  at their expiry (1), not let go at the floor (2).
- **Counts**: 66 tests in `src/recovery/tracker.rs` (60), 43 in
  `src/state/tests/cip_recovery.rs` (31), 53 in `cip_message.rs` as
  before; 1713 in the library with all features (1695).

### W31-13 — a copy of a message whose body is not held is verified again

- **Design** (8.2): the fast path before the verifier is for a copy
  "whose hash is held and whose signature bytes equal the stored
  copy's".
- **Built**: that. Since W31-1 a message is forwarded whatever the store
  kept of it, so the copies of a message whose body no store keeps come
  back from the neighbours, and each costs a signature verification
  before the acceptance point refuses it as a duplicate or as settled.
  A linked peer can send such copies at will, as it can send any genuine
  message again once its body has expired.
- **Not changed** (review of WP31, `analysis.md`, F153, deferred). Two
  remedies were looked at. Keeping the verified signature beside the
  hashes a track remembers extends the fast path to sixteen positions of
  a stream, which covers the neighbours' copies and not a replay of
  anything older. Asking the track before the verifier, and refusing
  what is settled unverified, covers both, and lets a forged copy for a
  settled position go without the report that DESIGN 8.2 keeps the
  verification for. Which of the two, or a charge per refused copy on
  the peer that sent it, is a decision for the owner; nothing unverified
  is recorded either way.

### W31-14 — after the check of the review's fixes: the reserve

The check of the fixes (`analysis.md`, addendum 26, F155 and F156) found
the reserve of W31-9 too wide in one place and not wide enough in
another.

- **Changed**: a message for a gap still in its grace period uses the
  whole allowance. W31-9 has the rule as it now is, why, and the two
  cases the reserve does not cover, which are for the owner to decide.
- **Tests**, three through `apply`. Two failed before the change: a
  burst of fifteen in three orders, and a fill before and after its gap
  is declared. The third passed before and after: it holds the case
  that is not closed, old messages above the head of a node that has
  not met the stream's new ones, and what ends it.
- **Single changes**, four, each made to `decide` in the checkout, run
  against `cip_recovery` (46 tests) and taken back: no reserve (3 tests
  fail, 1 before); every fill with the whole allowance (1); a given-up
  position with the whole allowance (2); the reserve on a suspected gap
  and not on a declared one (2).
- **Counts**: 46 tests in `src/state/tests/cip_recovery.rs` (43); 1716
  in the library with all features (1713).

## WP32 — Recovery wire bodies and serving

The package has no ADR of its own. The four bodies are recorded under
ADR 0055, section "The four bodies of the recovery exchange (WP32)", as
that record asked. This section has the rest: what was built where the
design documents differ from one another, are silent, or could not be
built as written. Serving budgets are the subject of ADR 0059, which a
later package writes; W32-3 to W32-6 are what it has to take up. The
review of the package changed four of the entries below, and W32-9 says
which and why.

### W32-1 — the bodies under the one codec

- **Design** (appendix D 2.7): `encode_body(&RecoveryMessage)`, four
  `decode_*` functions and a `RecoveryDecodeError`. DESIGN 12 lists the
  four kinds under the wire codec.
- **Built**: DESIGN 12. Four types in `src/recovery/wire.rs` implement
  `WireBody`; `WireMessage` has four variants; errors are `WireError`.
  There is no `RecoveryDecodeError`.
- **Changed in `src/wire/mod.rs`** for it: the reader and the writers
  are visible in the crate; the reader has an array of bounded length, a
  byte string of bounded length, which is refused for its length before
  it is found truncated, and a field that is `null` or 32 bytes;
  `WireError::TooLarge` also counts messages, and its text says "is …,
  limit …" where it said bytes.
- **The decoder enforces what the CDDL states in comments**: `next` is
  present exactly in a partial response, and a range is not reversed and
  at most 64 long. Appendix D's decode rules list neither. A body that
  breaks one is refused at the session, so the core is not handed it by
  a peer; the core checks the range all the same (W32-5).
- **`after` and `next` are bounds, not keys.** They cross the codec as
  32 bytes and become a `PublisherId` without `parse_public_key`: a page
  may begin below any key, and WP33 begins one just below the node's
  own, which need not be a key. The publisher of a range request and of
  every embedded message is parsed.
- **Room for a list**: the lesser of the count it announces and the
  bytes behind its head divided by 174. A list holds 200 bytes for a
  message, so one request can be the input and a sixth of it. The plan's
  "limits enforced before allocation" holds; the allocation test's bound
  for the two response kinds is that, and not "the input and 18 bytes".
- **`MAX_HEAD_MESSAGES`** (128) is a constant; the appendix writes
  `2 * MAX_HEAD_PUBLISHERS`. A message's size in a response is computed
  from its fields and not by encoding it; a property holds the two
  equal.
- **An empty or busy response carries no message** (from the review).
  Appendix D 3.5 and 3.6 have this as the requester's first structural
  check (C1 and V1), after the response was read. It is built into the
  codec:
  the reader refuses such a response at the head of the first list that
  announces a message, after the list's own limit and before a message
  is looked for, as `BadValue` for the status, and `validate` refuses
  the same. So a peer cannot have a node read a quarter of a megabyte
  behind the status that means "ask again", and the requester's C1 and
  V1 cannot fail for a response that came over a session. A partial
  response without a message is a response (W32-6).
- **`validate` refuses for what the reader refuses for** (from the
  review). The rules of a list are stated once and applied in one
  order by both: the number of messages; the status; for each message
  the length of its encoding, the bytes of the response so far, and
  then its payload. Before, `validate` looked at the payload first and
  the two named different limits for a response that broke two.
  `to_wire` converts the messages of a response before it holds the
  body to its rules, so there a payload over the limit is refused for
  the payload whatever else the response breaks.

### W32-2 — one commit dropped the exchange everywhere

The commit of the bodies (`45c19a6`) has `Message::Recovery` and no
handler: every node dropped the variant as `recovery_disabled`. The
serving commit replaces that arm. Between the two the crate builds and
passes its gates, and a node in the CIP profile answers no request.

### W32-3 — the node's allowance is two halves that are kept apart

- **Design** (14.8): "half of the global bucket's capacity and refill is
  reserved for peers this node selected itself (links it dialled). Peers
  the node merely admitted share the other half."
- **Open in that**: whether a selected peer may also draw on the other
  half once its own is used up.
- **Built**: no. `ServeBudget` has two buckets for the node, each with
  half the capacity and half the refill, an odd byte going to the
  selected half. A request draws on the peer's own bucket and on the
  bucket of its class and on nothing else. So admitted peers cannot
  starve selected ones, which is the design's stated purpose, and
  selected peers cannot starve admitted ones either; what a node serves
  in total is bounded as before.
- **Not built**: appendix D 2.9's `refill(now)` over every bucket and
  its `last_refill`. Each bucket remembers the tick it was last brought
  up to and regains what it is owed when it is next drawn on. The
  levels are the same at every draw; no tick walks the map of peers.
- **A peer's bucket** is created full at the peer's first request that
  passed the checks, as the appendix has it, and is kept when the link
  goes: a peer that closes a link and asks for it again finds its
  allowance as it left it. The map holds peers that held a link in the
  epoch, which the node's selections and its admission budget bound, and
  is emptied at an install.

### W32-4 — which peers the node selected itself

- **Design** (appendix D 2.8, 4): a `LinkOrigin { Dialled, Admitted }`
  handed to `on_link_active` by the link handlers.
- **Built**: `on_link_active` is WP33's. Serving reads the set the link
  handshake already keeps, `NodeState::selected`: the `(topic, peer)`
  pairs a dial pass of the epoch picked. A peer in it for the request's
  topic draws on the selected half, any other on the admitted half. A
  peer that asked first and that a later dial pass also picks is a
  selection from then on, as the handshake has it.
- **Per topic**: a peer the node selected on one topic and admitted on
  another draws on the half of the topic it asks about. Its own bucket
  is one.

### W32-5 — the checks of a request

Appendix D 3.7, with these differences:

- **A node that keeps no store** drops all four messages as
  `recovery_disabled`: a node in the prototype profile. **A node in no
  epoch** drops a request as `not_participating`, the cause the message
  path has for it, and not as `epoch_mismatch`.
- **The subscription is checked**, before the link, and fails as
  `topic_not_subscribed`. The appendix says such a request "fails step 2
  (it holds no link there)", which rests on an invariant of the link
  handlers. Serving the bodies of a topic that ended for the node would
  be a fault of this module, so it checks.
- **A malformed range is dropped and nothing else** (`malformed_request`).
  The appendix strikes the peer. DESIGN 2.4 and 14.7 keep strikes for
  structurally invalid responses, the struck set is the requester's
  (WP33, WP34), and over a session the decoder refuses such a request
  before the core sees it.
- **A peer told `Busy` once in a tick** is not told again in it,
  whichever allowance the `Busy` is for: one that does not cover a
  request, or one that covers the request and not the first message of
  its answer (W32-6). In the first case the further request is dropped
  uncharged, as before. In the second it was looked up and stays
  charged, and what would be a second `Busy` is not sent. Both are
  dropped as `serve_budget_exhausted`. A request the allowance covers
  is answered in the same tick. As first built, a `Busy` for an answer
  was sent every time; the review found that against R12, "at most one
  `Busy` per peer per tick". **For WP33**: a requester with two requests
  at one peer may see one `Busy` and nothing for the other.
- **The order is fixed and pinned** (from the review): the epoch, the
  subscription, the link, the range. A request that fails more than one
  is dropped for the first.
- **A response** is dropped as `unsolicited_response`: the node sends no
  request before WP33, so none can answer one. The messages inside are
  not looked at.
- **Linked** means an `Active` entry for the topic and the peer in the
  upstream or the downstream map, of either kind.

Three causes are new in `DropCause`: `malformed_request`,
`serve_budget_exhausted`, `unsolicited_response`. `recovery_disabled`
came with the bodies.

### W32-6 — `serve_range` and `serve_heads`

Built as appendix D 2.9 states them, step for step, and:

- **No `size` parameter.** The exchange is the CIP profile's; a
  message's size is the length of its encoding there
  (`recovery::wire::embedded_size`).
- **The allowance is capped inside** at `MAX_RESPONSE_BYTES`, so that
  the functions hold to the limit whatever they are handed.
- **A catch-up request has the node look at 256 streams at most** (from
  the review; `MAX_HEAD_STREAMS_EXAMINED`, four times
  `MAX_HEAD_PUBLISHERS`, the node's own limit and no part of the
  exchange). The appendix passes over a stream that is not acceptable
  without counting it, so one request, which costs its sender 512 bytes
  of allowance, could have the node walk every stream of the topic, up
  to `max_streams_per_topic` (65,536): a node keeps the bodies of a
  publisher that lost its standing until they expire. The allowance in
  bytes did not bound the work a linked peer could draw. Now a page
  ends after 256 streams, included or passed over.
- **`next` is the last publisher the page dealt with**, included or
  passed over, and not the last it included as in the appendix. A page
  that ended before the streams did is `Partial` whatever it holds:
  fewer publishers than a page may, or none. The next request begins
  behind everything this one looked at. **For WP33 and ADR 0059**: the
  requester's check C6 ("`next` equals the last group's publisher")
  has to be "`next` is at or above the last group's publisher and
  above the request's `after`", and a partial page without a head is a
  page. A round over a topic with many streams the peer does not serve
  takes a page for every 256 of them; `catchup_max_pages` (256) covers
  `max_streams_per_topic` at its default and no more.
- **`next` may be the key of a publisher the node does not serve**
  (from the check of the fixes). A page that ended at a stream it
  passed over names that stream's publisher, so a linked peer learns
  that the node holds a body of that key on the topic, where a range
  request for the same stream is answered as if nothing were held
  (DESIGN 14.8). What it learns is a public key and no body: a key that
  stood as authorised on the topic when the node accepted the body, and
  so one the chain had. Left as it is and recorded. The next page has
  to begin behind what this one looked at, or a page without a head
  would be asked for again, and the node knows no bound there but the
  key it looked at last; how many pages come without a head says how
  many such streams there are, whatever a page names. **For ADR
  0059** to record.
- **A full page is partial only if a publisher is left**, where that is
  found within the 256 streams. The appendix stops "after
  `MAX_HEAD_PUBLISHERS` publishers" and calls a page that stopped early
  partial. A page of 64 publishers after which the topic has no stream
  the node serves is `Complete`: the requester is not sent for an empty
  page. If the node has looked at 256 streams and not reached the end,
  the page is `Partial` and the next one may be `Empty`.
- **`Busy` from the store is charged.** A request whose first message
  the allowance does not cover was looked up and costs
  `REQUEST_COST_BYTES`; the next one finds less, and soon the budget
  answers. `ResponseStatus::Busy` said "nothing was looked up"; it now
  says the response carries nothing. A page of heads is `Busy` when the
  first publisher the node would serve does not fit, whatever it passed
  over before. Such a `Busy` is sent once per peer and tick like the
  budget's (W32-5).
- **A reversed range is `Empty`** and a range longer than 64 is answered
  with at most 64 messages: the functions do not rely on the caller's
  check.

### W32-7 — files changed beyond the plan's list

`src/lib.rs` (re-exports and the crate's description of the module);
`src/state/drop_cause.rs` (four causes); `tests/wire_allocation.rs`
(the recovery kinds); `src/state/tests/cip_serving.rs` (new) and
`src/state/tests/{mod,cip_recovery}.rs` (the module's line; seven
fixtures made visible to the new file); `docs/decisions/0055-…md`; this
file; `tasks.md`. No dependency, `Cargo.lock` unchanged.

### W32-8 — tests first, and what was shown to fail

- **The bodies**: tests first. Against bodies that write and read
  nothing, 31 of the 35 tests then written failed (ADR 0055 has which
  four did not, and the two single changes tried on the reader).
- **Serving: the code was written before its tests**, against the rule
  of the plan. The tests were written from appendix D 2.9 and 3.7 and
  DESIGN 14.8 after it, and found one fault: a node in the prototype
  profile dropped a response as `unsolicited_response`, not as
  `recovery_disabled`. What shows that the tests can fail is the list
  below and not a run against stubs.
- **Single changes**, thirty-five, each made in the checkout, run
  against `recovery::serve` and `cip_serving` (70 tests) and taken back,
  the two files compared with their checksums after. Every one fails at
  least one test; twelve fail exactly one. Twenty to
  `src/recovery/serve.rs`: the top of a run never busy (4 tests fail);
  the top the body accepted last (3); a member's conflict not counted
  (2); no limit on a run (1); complete whatever the top (3); the
  conflicts not put in order (2); a range's allowance not capped (1);
  the heads not ordered by hash (2); no limit on the publishers of a
  page (2); a publisher that is not acceptable not passed over (4); the
  node's half not charged the cost of a request (14); one bucket for
  both classes (9); `Busy` every time (6); `clear` keeping the peers
  (2); a refill not capped (2); a page's allowance not capped (1); a
  full page partial with nobody left (1); `Busy` not remembered for the
  tick (6); an answer not charged to the peer (7); a run that takes the
  first body below and not the one named (4). Fifteen to
  `src/state/recovery.rs`: no check of the epoch (2); of the
  subscription (1); of the link (2); of the range (1); every peer of
  the admitted class (3); a range served whatever the standing (1); the
  heads likewise (1); a range answer not charged (3); a page of heads
  not charged (2); an install that keeps the allowances (1); only an
  upstream link (1); only a relay link (1); a pending link (2); a
  response dropped under another cause (1); the answer sent to another
  peer than the one that asked (13). A list of changes is a sample and
  not a proof.
- **Counts**: 36 tests in `src/recovery/wire.rs`, 50 in
  `src/recovery/serve.rs`, 20 in `src/state/tests/cip_serving.rs`
  through `apply`, 9 more in `src/wire/convert.rs`, 8 more in
  `tests/wire_allocation.rs` (20); 1831 in the library with all
  features (1713 before the package).

### W32-9 — what the review found

Eight findings (`analysis.md`, addendum 27, F157 to F164), all
confirmed and all resolved. Four changed what a node does; the entries
above have them where they belong.

- **Changed**: a catch-up request looks at 256 streams at most, and
  `next` is the last publisher dealt with (W32-6, F163); an empty or
  busy response carries no message (W32-1, F164); a `Busy` for an
  answer is sent once per peer and tick (W32-5, F162); `validate`
  names the limit the reader names (W32-1, F159).
- **Tests that could not fail**, each rule as it was and now with a
  test: a peer's class is that of the topic it asks about (W32-4,
  F157: every fixture selected on one topic); the order of the checks
  of a request (W32-5, F158: every refused request failed one check);
  a stream of a publisher the snapshot does not permit, of which the
  node holds bodies, is not served (F161: the tests had a publisher
  revoked at the tip, and a key of which nothing was held, which is
  answered `Empty` whatever the rule; that test is removed); the
  payload rule of `validate` (F159: the property drew four short
  messages at most).
- **Single changes**, twenty-nine, each made in the checkout, run
  against the tests named and taken back; every one fails at least one
  test. Six to `src/state/recovery.rs` against `cip_serving` and
  `recovery::serve`, each failing exactly the new test for it: the
  class read for any topic; the link before the subscription; the
  range before the link; the subscription before the epoch; the four
  checks reversed; a stream served unless revoked at the tip. Nine to
  `src/recovery/wire.rs` against the tests of the codec: no payload
  rule in `validate` (2 tests fail); no length rule (2); the payload
  first (2); the bytes of the response before the length (1); no
  status rule (3); the status rule in the reader alone (4); in
  `validate` alone (5); after the messages were read (2); an empty
  response that may carry messages (3). Eight to `serve_heads`: no
  bound (3); one stream more (3); one fewer (3); a stream passed over
  not named (4); a page that looked far enough busy (2); or complete
  (3); a busy page that names what it passed over (1); a full page
  that looks no further (2). Six to the rule of one `Busy`: a `Busy`
  for an answer always sent (2); never sent (2); not remembered (9);
  not remembered for a request (3); every answer told once (16); an
  answer's bytes not charged (6). The message of the commit names the
  last "a `Busy` that is not sent not charged", which it was not: that
  a `Busy` that is not sent stays charged is asserted by the test of
  the rule, level by level, and no single change was run for it. The
  changes the review itself had found to pass every test are among
  them and now fail: the class for any topic, the reorderings of the
  checks, a stream served unless revoked at the tip, and the payload
  rule deleted from `validate`. A list of changes is a sample and not
  a proof.
- **Counts**: 40 tests in `src/recovery/wire.rs` (36), 55 in
  `src/recovery/serve.rs` (50), 23 in `src/state/tests/cip_serving.rs`
  (20), 2 more in `src/wire/convert.rs`, 1 more in
  `tests/wire_allocation.rs` (21); 1845 in the library with all
  features (1831).
- **The check of the fixes** (`analysis.md`, addendum 28, F165 to
  F167) made three findings, all minor and all confirmed; it changed
  nothing a node does. The documentation of `next` on the two types of
  a catch-up response said "the last publisher of the page" and now
  says what F163 made of it. That a page may name a publisher the node
  does not serve is recorded in W32-6. The bound of 256 streams was
  tested on `serve_heads` alone and now has a test through `apply`,
  `a_catch_up_request_has_the_node_look_at_256_streams_whatever_it_holds`:
  300 publishers whose messages the node accepted, of which the next
  snapshot permits the one with the highest key; a partial page without
  a message, charged as a request, then the one head. Six single
  changes, each made in the checkout, run against the test and taken
  back, each failing it: no bound; one stream more; one fewer; a
  stream passed over not named; a page that looked far enough answered
  `Empty`; every stream served. 24 tests in
  `src/state/tests/cip_serving.rs` (23); 1846 in the library (1845).

## WP37 — Indexer-backed reader

Starting commit `289288d`. New code only, behind the `indexer` feature,
which is off by default (`src/chain/koios.rs`); nothing the prototype
profile or the experiments run was touched, and the pin digests are
unedited. One dependency was added, `ureq`, optional and enabled by the
feature alone. The package amends ADR 0054, and what was built against the
design is recorded there: the section "The indexer reader, as built" and
differences 23 to 38, and from the review of the package differences 39
to 45. What follows is what belongs to the package and not
to the reader.

### W37-1 — the endpoints and fields were not verified

- **Plan**: "First step, before any code: check each endpoint and field of
  DESIGN 11.8 against the Koios API documentation, correct the table and
  the fixtures" (T131); "Amend ADR 0054 with the verified endpoint list"
  (T132).
- **Done**: the documentation was not read. It is served by the Koios
  instances, and the machine the package was built on has no route to
  them. The table was checked against three second-hand sources (the
  change log of the query layer, the types of a published client library,
  a third party's copy of an older specification) and corrected in two
  places. ADR 0054 lists every request and field with what it rests on
  and what nothing read confirms.
- **What it means**: every endpoint and field is unverified, and is
  marked so in ADR 0054, at the top of `src/chain/koios.rs` and in
  `tests/fixtures/koios/README.md`. The fixtures are written by hand from
  the published shapes, not recorded. Every test runs against a stub
  that answers what the table says. The first run against an instance
  has to confirm each line and record the fixtures again: that is task
  T133a, open, which gates the first use on a testnet and comes before
  WP38's wiring is accepted.

### W37-2 — the tests were not written first

- **Plan**: "Tests first […], failing for the right reason before T131"
  (T130).
- **Done**: the reader was written, then its tests. They were then run
  against a reader whose bodies answer nothing (74 of 88 fail) and
  against 95 single changes, in a copy outside the checkout; ten changes
  passed every test and three failed generated properties only, and each
  has a test or a case now. ADR 0054, "How the tests were shown to be
  able to fail", has the record.

### W37-3 — files beyond the plan's list

- `src/lib.rs`: one sentence of the crate's documentation, which lists
  the modules that do I/O.
- `tests/fixtures/koios/README.md`: says what the fixtures are and are
  not, beside the `*.json` the plan names.
- `specs/018-cip-reference-node/tasks.md` and this file: the package's
  record, and notes at WP25 and WP38 on what they find built.

### W37-4 — the lock file is resolved for the crate's minimum Rust version

- **Design**: silent.
- **Built**: `Cargo.lock` was resolved with
  `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback`, so that every new
  entry declares a minimum Rust version of 1.83 or less. A plain
  resolution takes `idna_adapter` 1.2.2 and the `icu` crates at 2.4,
  which need 1.86 and 1.88, above the crate's 1.85 (ADR 0049). No
  package that was in the lock changed its version: 51 were added, and
  where a second version of a name came in with them (`syn`,
  `windows-sys`), the entries that depend on that name now state which.
  No 1.85 toolchain is installed here, so the build was not run with it.

## WP21 — Network seam reshaping and `PeerDisconnected`

Starting commit `4da4d46`. The package has no decision record of its own
(ADR 0056 is written in WP24); what it decides is recorded here. The
network module is split and its seam reshaped, `Node::start` and the
executor gain one step each, and the state gains one event. `Node::new`,
`NodeState::new` and the in-memory network keep their behaviour: the
integration tests under `tests/` are unedited and pass, the experiments
name neither the network nor the node, and the six pin tests pass with
their recorded digests. No dependency changed.

### W21-1 — the seam has the parts whose types exist

- **Design** (13.5; App C 2.2): `NetworkSender` is an enum of `InMemory`
  and `Tcp(tcp::TcpSender)` with four methods: `send`,
  `attach_session_policy`, `report_violation`, `flush_and_close`.
- **Built**: the enum with the variant `InMemory`, and `send` and
  `report_violation`. In the test build it has a second variant, `Probe`,
  a sender that keeps what it is asked (W21-7).
- **Why**: each of the other three needs a type of a later package, and a
  stand-in for it would be a stub. `TcpSender` is WP22's. The deadline of
  `flush_and_close` is the transport's `shutdown_flush` (App C 2.7.6),
  which comes with the transport's limits, and WP23 lists the method;
  `Node::shutdown` awaits nothing new until then. `attach_session_policy`
  takes a `SessionPolicy`, which DESIGN 3.2 places in
  `network/directory.rs` and the plan in WP24. The notes at WP22, WP23 and
  WP24 in `tasks.md` say what each finds.
- **Also built as designed**: `Inbound`; `Network::register` declared as a
  function that returns a `Send` future, with the allowance for `async fn`
  in the trait and the note that asked for the change removed;
  `NetworkHandle::inbound_window`; `NetworkError::Closed` and
  `IdentityMismatch`, which nothing returns until WP22 (`NotEncodable` was
  added by WP19). The in-memory network is in `network/in_memory.rs` with
  its send body unchanged (`analysis.md`, I3).

### W21-2 — the window: what a release is, and how the loop knows a frame

- **Design** (13.5): "the event loop calls `release_one` exactly once after
  applying each `Event::MessageReceived` that came from an
  `Inbound::Frame`". App C 2.9: "after `apply` returns for an
  `Event::MessageReceived`, call `InboundWindow::release_one` if a window
  exists", and 2.2: `release_one` is a "no-op if nothing is outstanding (an
  injected `Event::MessageReceived` did not pass through `admit`)".
- **Built**: DESIGN's rule, which is the one that holds where the two
  differ. The node's event queue carries with each event a mark of its
  own that says whether a frame the network delivered is behind it. One
  push sets the mark, `EventQueue::push_delivered_frame`, which is private
  to the crate, builds the message event itself and is called by the
  network's mailbox producer for an `Inbound::Frame` and by nothing else.
  `EventQueue::push`, which is all an application has, never sets it. The
  loop releases once after `apply` returns for a marked event, before it
  executes the event's effects, and looks at the kind of an event for
  nothing but `Shutdown`.
- **What that gives**: a message event that was put on the queue directly
  (`Node::events`) takes no place and gives none back, while frames hold
  places or not. The queue never holds more frames than the window has
  places.
- **As first built**, and until the review of the package (W21-10): App
  C's mechanism, a release for every message event. A message event put
  on the queue directly, applied while frames held places, gave one of
  those places back early, so the queue could hold one frame beyond the
  window for each such event. Only the node's own application could do
  that; DESIGN 2.5 lists the exact release among the corrections it
  adopted all the same.
- **The channel's item** is the event with its mark (`event::Queued`),
  and the consumer's end is `event::EventReceiver`. A queue is made with
  `EventQueue::channel`, which the tests of the slot ticker and of the
  follower loop now call where they built the channel themselves; what
  they read off it is the events, as before.
- **A release with no place taken** still does nothing: a network that
  delivered a frame without taking a place for it gets none back, and the
  window cannot grow.
- **A window of no place** would admit nothing, ever; `InboundWindow::new`
  reads zero as one, and a size above what the semaphore counts as that
  maximum, where tokio's semaphore would panic. The design is silent on
  both, and each has a test.
- **Waiting readers** are given their places in the order they asked
  (tokio's semaphore), which is the "FIFO-fair across sessions" of App C
  2.7.4. A reader that stops waiting has taken nothing.
- **What the window does not count**: `Inbound::PeerDisconnected`. The
  network that says it has to bound how often by other means.

### W21-3 — a session loss: what goes, what stays, and what is not told

- **Design** (7.4): remove every upstream and downstream link with the
  peer, on every topic, "without `Misbehaved` and without touching
  `admitted` or `refused_dials`; tell recovery (`on_peer_disconnected`,
  section 14.7)".
- **Built** (`state::link::handle_peer_disconnected`): the links go, in
  both maps and of every kind, a dial that is still pending among them.
  Nothing is emitted at all: no report, and no notice to the peer, which
  would have to open a session to be delivered. A state of the prototype
  profile ignores the event, as 6.2 says.
- **Also kept: the node's selections.** `selected` did not exist when the
  design was written (it came with the review of WP07). A request from a
  peer the node selected in the epoch spends nothing; were a session loss
  to drop the selection, that peer's own request, arriving before the
  node's next dial pass picks it again, would be charged to the budget or
  refused for capacity.
- **Why nothing the epoch fixed goes.** Whether a session ends is the
  peer's to decide, and anyone on the path between the two nodes can end
  it too: the event can be caused by a stranger, as often as it likes.
  With the admission dropped, peers could take turns through one node's
  budget within an epoch (ask, be admitted, drop the session, and the
  place is free for the next), which is what "counted as granted and not
  restored" (CIP, "Admission budget") rules out; and a peer whose session
  a third party cut would have to be admitted a second time and could be
  refused. With the refusal dropped, a peer that refused the node's dial
  would be asked again in the same epoch after ending its session. Each
  has a test, and each of the three was dropped in turn to see the tests
  fail (W21-8).
- **What the event gives a peer.** Nothing a `Terminated` for each link
  does not: the same entries go, and the same sets stay. It differs in
  that it covers every topic at once and needs no signature, and that is
  the network's to answer for (W21-4).
- **A pending dial goes with the session.** The request may or may not
  have reached the peer. A reply that arrives over a later session
  answers nothing the node holds and is dropped as unsolicited; the dial
  pass that follows asks again and the peer's answer to that one
  completes the link. Until then the peer may hold the link and the node
  not, and the node drops what the peer forwards over it (no link, no
  report).
- **Recovery is not told.** `Recovery` has nothing about a peer to forget
  until the requester of range recovery exists; `on_peer_disconnected` is
  that package's, and the handler is where it will be called.
- **No dial pass is made for it.** The links come back at the next pass
  the engine has scheduled (30 slots apart at most by default) or at the
  peer's request. A pass made at once would give a peer that cycles its
  session a way to make the node sign and send on demand.
- **The log.** One info record, `peer_disconnected`, with the peer and the
  number of entries dropped, and none when nothing was dropped: a peer
  that holds no link cannot fill the log by cycling its session.

### W21-4 — what the core needs of the network that says a session ended

For WP23, which builds the emission. The handler makes the event cheap:
everything it drops comes back by the handshake and costs no admission.
It is costly to leave out, and it has to be said at both ends of a
session or at neither. A node that drops a link which its peer selected,
while the peer keeps it, is not asked again, because the peer's dial pass
skips a link it holds, and has no reason to ask itself.

- **Order**: after every frame of the session that ended and before any
  frame of a later session with the same peer. Said late, it drops the
  links the new session's handshake just formed.
- **A frame that waits for a place** is one way to break that order. A
  reader takes its place in the window before it puts a frame in the
  mailbox, and the end of a session takes no place. A reader that is
  waiting in `admit` when its session ends, and delivers afterwards, puts
  a frame of the ended session behind the word that it ended; peers that
  keep the window full can hold a reader there for as long as they like.
  Applied in that order, a `Request` forms a link, and spends an
  admission if the peer is new, with a peer that has restarted and knows
  nothing of it; if the node selected that peer, its dial pass skips the
  link it holds. So a reader whose session has ended delivers nothing
  more: it gives up a frame it is waiting to deliver (`admit` takes
  nothing from a caller that stops waiting), and the network says that
  the session ended only once that reader has ended. Reasoned from the
  code; no network that reads sockets exists yet to run it.
- **The peer named** is the one whose session the network held, never one
  a frame names. The mailbox producer passes it on as given.
- **A session that is closed while another with the same peer goes on.**
  DESIGN 6.2 has the event for a session that "ended and was not
  replaced", and the plan's test for WP23 has it "delivered once when the
  last session ends and not on replacement". Two cases leave links that
  only one end holds, and nothing in the core repairs either before the
  epoch ends.
  - *Replaced in the same direction.* The peer had already seen the
    replaced session end, because it lost the connection or restarted,
    and dialled again before this node noticed. The peer's core was told
    and dropped its links; this node's is not told and keeps them. For
    the links this node selected it holds `Active` entries the peer no
    longer has: the dial pass does not ask again for a link it holds, the
    peer has no reason to ask for a link it did not select, and the peer
    drops what this node forwards and forwards nothing back.
  - *Closed as the duplicate of a collision.* P and H are honest, P's key
    is the greater, and P selected H on a topic over a session P opened.
    That session dies on H's side only (no frame arrives for
    `dead_after`, say). H's core is told and drops both halves of the
    link. H's next send to P opens a session of its own. P has not
    noticed that its session is dead and now holds two authenticated
    sessions, one opened by each side; `resolve_collision` keeps the one
    the smaller key opened, H's, and P closes its own as a duplicate.
    P's core is told nothing and is where the first case left this node:
    it holds a link H dropped, and H did not select P. Saying the event
    on a replacement in the same direction does not reach this case,
    since the two sessions run in opposite directions. (An earlier text
    of this entry said a collision is another matter, both sessions
    being alive and neither core having lost anything. That holds for
    two sessions opened at the same moment, and not for one the other
    end has already seen die.)
- **What the core needs**, then: to be told of the end of every
  established session its network closes or sees closed, a replaced one
  and the duplicate of a collision among them, before the next frame of
  the session that goes on. The other end sees the same session end and
  is told as well; both drop what they hold with each other, and the
  links form again at the next dial pass of whichever end selected them,
  free. In a collision the two ends say it at different moments, each
  with frames of the surviving session before and after; that they come
  to hold the same links in every such order is for WP23 to show by
  test. This is not the rule of DESIGN 6.2 and of the plan's test as
  they are worded.
- **Another way**, which leaves that rule as it is: the dial pass asks
  again, every so many passes, for the links it holds and selected. A
  peer that holds the link answers `Accepted` for free and a peer that
  dropped it forms it again. It repairs a link held at one end whatever
  made it so, and it changes the core's dial pass (DESIGN 7.1), so it is
  the owner's to choose.
- **Not decided here.** This package builds no emission. The note at
  WP23 states the cases; the decision and its record (ADR 0056) are that
  package's. The texts of `Inbound::PeerDisconnected`,
  `Event::PeerDisconnected` and `handle_peer_disconnected` say "and no
  other session with the peer took its place", after the design, and
  follow what is decided.

### W21-5 — which reports reach the network, and whom they name

- **Design** (7.2): the shell maps `Effect::Misbehaved` with the causes of
  checks 1a and 1c to `report_violation(peer)`.
- **Built**: the executor's arm for a report that
  `Effect::is_handshake_violation` marks (`emitter_not_sender`,
  `invalid_link_signature`) calls it once, after the `link_violation`
  record. No other effect does. A link severed over a published message
  with a bad signature is not reported: the peer may have forwarded in
  good faith a message it could not know to be forged, and the core has
  already given up the link.
- **Whom**: the peer of the report, which `state::link` sets to the
  identity the network delivered the message under, never to the emitter
  the message names. A peer that forwards or forges a message in another
  node's name is the one reported. Tests hold it at both ends: the
  handshake's tests for the effect, and
  `a_peer_that_breaks_the_link_handshake_is_reported_to_the_network` for
  the call.
- **An honest peer is not reported.** It sends link messages it built for
  this node in its own deployment, and those verify whatever epoch the
  two nodes are in: a message of another epoch fails check 2, which is
  not a violation.
- **The in-memory network** does nothing with a report
  (`InMemorySender::report_violation`): it has no session to end.

### W21-6 — where the design documents differ, and which was followed

- App C 2.2 has `attach_link_view(LinkView)` on the sender; DESIGN 13.4
  replaces it with `attach_session_policy`. Neither is built here (W21-1).
- App C 2.9 offers `Event::PeerDisconnected` to the area that owns the
  links, "if B takes it"; DESIGN 6.2 and 7.4 take it. Built.
- App C 2.2 comments `PeerDisconnected` as "TCP only"; the `Inbound`
  variant and the event say "a network that holds sessions".
- DESIGN 13.5 and App C 2.9 on the release: DESIGN's, since the review
  (W21-2).

### W21-7 — files changed beyond the plan's list

The plan lists `src/network/mod.rs`, `src/network/in_memory.rs`,
`src/node.rs`, `src/event.rs`, `src/state.rs`, `src/state/link.rs` and
`src/error.rs`. Also changed:

- `src/network/probe.rs`, new, compiled for the tests only: a network of
  one node whose other end is the test. The test delivers a frame as a
  reader would (taking a place in the window when there is one) or says
  that a session ended, and reads what the node sent and whom it
  reported. Its sender is the `Probe` variant of `NetworkSender`. Without
  it nothing could show that the loop releases, that the executor
  reports, or that a session's end reaches the state through the shell:
  the in-memory network has no window, takes no report and holds no
  session.
- `src/state/tests/cip_session_loss.rs`, new, and its line in
  `src/state/tests/mod.rs`.
- `src/state/tests/cip_link.rs`: the model of the interleaving property
  gains two steps, the session loss of a peer and of an outsider, and
  one fixture is made visible to the new file.
- `src/node.rs`, existing tests: the helper `parts` of the `from_parts`
  tests is generic over the network; one line of
  `a_node_without_a_listener_discards_a_notification_and_goes_on` reads
  the frame out of the `Inbound` its mailbox now holds. Nothing else of an
  existing test changed.
- `src/epoch/clock.rs` and `src/chain/follower/tests/driven.rs`, tests
  only, after the review: the tests of the slot ticker and of the
  follower loop make their queue with `EventQueue::channel` (W21-2).
- `src/subscription_registry/mod.rs`, after the review: an allowance for
  `async fn` in a trait that has none is removed (W21-10).
- `specs/event-loop-and-registry-contract.md`, after the review: two
  notes of what is built now.
- `specs/018-cip-reference-node/tasks.md` and this file.

### W21-8 — tests first, tests beyond the plan's list, and what was shown to fail

- **First.** The tests of each part were run against a body that does
  nothing before the body was kept. A handler that returns no effect and
  drops nothing: 9 of the 15 tests of `cip_session_loss.rs` failed, and
  the interleaving property of the handshake failed; the six that passed
  hold a handler back from doing too much, and each fails under one of
  the single changes below. A window whose `admit` and `release_one` are
  empty: 7 of 7 failed. A loop that never releases: 2 of 5 failed; the
  other three fail against a loop that releases too much. A producer
  that drops the end of a session: its test failed. An executor that
  reports nothing: both tests of the report failed. The window's type and
  bodies were written before its tests and put aside for that run; the
  other bodies did not exist when their tests were written.
- **The plan's list, and the test for each.** The in-memory network's
  existing tests: `tests/*.rs`, unedited. `InboundWindow`:
  `admit_waits_when_every_place_is_taken`,
  `release_one_gives_back_one_place_for_each_frame`,
  `release_one_with_no_place_taken_does_nothing`, and through the loop
  `the_loop_gives_a_place_back_for_each_frame_it_applies` and
  `a_message_event_put_on_the_queue_directly_frees_no_place`. Through
  `apply`:
  `a_session_loss_removes_the_peers_links_in_both_directions_on_every_topic`
  (two topics; a dialled, an admitted and a pending peer),
  `a_session_loss_reports_nobody_and_sends_nothing`,
  `a_session_loss_keeps_the_admissions_the_refusals_and_the_selections`,
  `the_next_dial_pass_asks_again_for_the_links_the_node_selected` and
  `the_dial_pass_the_slot_clock_brings_asks_again`,
  `a_peer_that_lost_its_session_is_granted_again_without_spending` (with
  the budget full, and another peer refused in between),
  `a_prototype_state_ignores_a_session_loss`.
- **Beyond the list.** Through `apply`:
  `peers_that_drop_their_sessions_do_not_free_the_budget_for_others`,
  `a_selected_peer_that_lost_its_session_is_not_charged_for_asking_again`,
  `a_peer_that_refused_the_dial_is_not_asked_again_after_a_session_loss`,
  `an_answer_to_a_dial_dropped_with_the_session_changes_nothing`,
  `a_session_loss_of_a_peer_the_node_holds_no_link_with_changes_nothing`,
  `a_node_in_no_epoch_is_not_changed_by_a_session_loss`,
  `the_next_epoch_starts_from_nothing_after_a_session_loss`, the property
  `one_peer_cycling_request_and_session_loss_spends_one_admission`, and
  the two steps of `any_interleaving_keeps_the_admissions_within_the_budget`.
  The window: `a_reader_that_stops_waiting_takes_no_place`,
  `places_are_given_in_the_order_they_were_asked_for`,
  `a_window_of_no_place_is_a_window_of_one`, the property
  `the_places_taken_and_free_add_up_to_the_window`. The seam: a check
  that does not compile unless a registration, and a node built over a
  network that is not named, are `Send`. The shell (`src/node.rs`):
  `the_mailbox_producer_turns_frames_and_session_ends_into_events_in_order`;
  `the_loop_gives_no_place_back_for_an_event_that_is_no_message`,
  `a_message_event_put_on_the_queue_directly_can_free_a_frame_s_place_early`
  (since the review
  `a_message_event_put_on_the_queue_directly_leaves_a_frame_its_place`,
  W21-10),
  `a_network_without_a_window_is_served_as_before`;
  `a_session_that_ends_takes_the_links_with_its_peer_until_the_next_dial_pass`,
  `a_peer_whose_session_ended_is_accepted_again_when_it_asks`;
  `the_executor_reports_a_handshake_violation_to_the_network_and_nothing_else`,
  `the_in_memory_network_does_nothing_with_a_report`,
  `a_peer_that_breaks_the_link_handshake_is_reported_to_the_network`,
  `a_peer_is_not_reported_for_what_is_no_violation_of_the_handshake`.
  34 tests in all; 1,860 pass where 1,826 did.
- **Shown to fail.** Single changes, each made in the checkout, run
  against the tests and undone; 31, and each fails a test or does not
  compile. The handler (16): the admission forgotten, with and without
  its count; the refusal forgotten; the selection forgotten; the count
  refunded; the upstream map left, and the downstream map; a pending
  dial kept; one topic only; every peer's links; a report emitted; a
  `Terminated` sent; a dial pass made at once; an epoch required; the
  prototype state acting; the CIP state ignoring. The window, the loop
  and the producer (10): a release for every event, none, two, one for
  the end of a session only; a release that does not look at the count;
  an `admit` that does not count; a permit given back when the reader
  returns; a window of zero left as zero; the end of a session dropped
  by the producer, or passed on with another peer. The report (4): every
  `Misbehaved` reported; the node itself reported; two reports for one;
  the report naming another peer than the one that delivered. The trait
  (1): with `async fn register` the check of `Send` does not compile.
  The window's and the shell's tests were run 50 times without a
  failure.

### W21-9 — the experiments and the seam

The instruction for the package says the prototype's network seam is
used by the experiments. It is not: no file under `src/experiments/`, nor
`src/bin/experiments.rs`, nor either experiments test names `Network`,
`NetworkHandle`, `InMemoryNetwork` or `Node`; the driver calls `apply` and
executes `Effect::Send` itself (DESIGN 13.5; App C 3). What the
experiments do share with this package is `apply` and `Event`: the new
event is one the driver never makes, a prototype state ignores it, and no
`Effect` was added. The pin passes with its recorded digests, and nothing
under `tests/` changed.

### W21-10 — what the review of the package changed

- **The release is exact** (W21-2). The loop released for every message
  event; DESIGN 13.5 has it release for the frames the network delivered
  and DESIGN 2.5 lists that among the corrections it adopted. The queue
  now marks those frames and the loop releases for them alone. Test
  first:
  `a_message_event_put_on_the_queue_directly_leaves_a_frame_its_place`
  (one frame holds a place; three message events put on the queue
  directly leave it taken; the frame frees it when it is applied) failed
  against the loop as it was, with the place given back early. It takes
  the place of the test that pinned the early release. The producer's
  test also reads the mark: set for a frame, not set for the end of a
  session.
- **The release comes after the transition.** No test held the order: a
  loop that released before `apply` passed them all, and its window
  would bound one frame fewer than it says. Test:
  `a_frame_holds_its_place_while_it_is_applied`, with a window of one and
  a verifier that reads the window when the state asks it about a link
  message's signature.
- **No event that is no frame frees a place.** The test of it applied
  four of the kinds an event can be. It now applies one of every kind
  that is no received message, the end of a session both as the network
  says it and put on the queue directly, and the shutdown last.
- **The upper bound of the window's size has a test**
  (`a_window_of_more_places_than_can_be_counted_is_one_of_as_many_as_can`).
  The size will come from an operator's configuration, and tokio's
  semaphore panics above its maximum.
- **Two tests of the window waited on the wall clock** for their limit
  (`admit_waits_when_every_place_is_taken`,
  `places_are_given_in_the_order_they_were_asked_for`). They run on a
  paused clock now, as the shell's tests do, where the limit is reached
  only when every task is idle.
- **Shown to fail**, each a single change made, run and undone (17): the
  upper bound of the size dropped; the release moved before `apply`; a
  release for every message event; a release also for an event of each
  of the twelve kinds that are no received message, one at a time; the
  public push setting the mark; the producer's push not setting it.
  Each fails a test.
- **An allowance that silenced nothing.** `SubscriptionRegistry` carried
  `#[allow(async_fn_in_trait)]` with the reason that it mirrors the
  allowance on `Network`, which this package removed. The trait has no
  `async fn` (its one method returns a `Send` future), so the allowance
  is removed and not reworded. The two control traits, which have
  `async fn` and are not the node's, keep theirs. The sketch in
  `specs/event-loop-and-registry-contract.md` that repeats the reason
  says what `Network` does now.
- **What the notes hand on** (W21-4, and `tasks.md` at WP22, WP23, WP24
  and WP34). A collision is not safe as the note for WP23 said; the case
  is stated beside the replacement in the same direction, with what the
  core needs and the other way to repair it. A frame that waits for a
  place can come after the word that its session ended; the notes for
  WP22 and WP23 name the path and ask for a test. The note that the
  session-loss handler does not tell recovery yet is now also at WP34,
  the package that adds the call, with the file it is added in.
- **Counts.** 36 tests of the package where there were 34: two added,
  one replaced, one extended. 1,862 pass where 1,860 did.

## WP26 — Local publish path and status

Starting commit `778a5d8`. The package has no decision record of its own.
The plan names ADRs 0060 and 0062 for the parts it touches: 0062 has a
paragraph on what the shell's constructor takes now, and 0060 is WP25's
and is not written yet (no file of that number is in the tree). ADR 0058
has a paragraph on what the package did to the tracker. What it decides
is recorded here. The review of the package changed several entries;
W26-12 lists what, and each entry below reads as the code is now. The
state gains two events, one effect, the publisher cursor and the status
view; the shell gains the two requests to publish and the two readings of
the status. `Node::new`, `NodeState::new` and the experiments keep their
behaviour: a prototype state answers the two new events with one refusal
and does nothing else, the driver ignores the new effect, nothing under
`tests/` changed but the fixture that builds a `NodeParts`, and the six
pin tests pass with their recorded digests. No dependency changed.

### W26-1 — a publication is exempt from the acceptance allowance, as designed; a limit of its own is a proposal for the owner

- **Design** (14.1): "Local publications are exempt" from the stream's
  acceptance allowance. The note under this package in `tasks.md` (from
  WP09, as WP31 rewrote it) says the same, and WP31 built it so.
- **Built**: the design's. A message that reaches the acceptance point
  from the node's own application (`PublishLocal`, `PublishSigned`
  whoever the publisher is, and `Event::Publish` of the CIP profile) is
  not held to its stream's allowance and takes nothing from it. Held by
  `the_nodes_own_publications_are_exempt_from_the_allowance`
  (`cip_recovery.rs`, WP31's test) and three tests of `cip_publish.rs`.
- **What the package first built, and why it is gone.** The first form
  gave every stream a second allowance of the same shape (1,048,576
  bytes, 65,792 a tick) for what the node's application publishes, and
  answered a publication beyond it `Rejected(Check(RateLimited))`. It
  followed a sentence of the package's instructions ("A local
  publication is trusted input from the operator, but its size and rate
  limits still apply") that is in no document of the feature. The review
  (`analysis.md`, F168) held that the package cannot be taken as
  conforming while it contradicts DESIGN 14.1 on a point the design
  states outright, and the design is not wrong here: the CIP leaves
  publication-rate limits to be defined (Acceptance criteria, item 5),
  and the design can be built as written. So the design stands and the
  allowance is removed (`b29ce1f`). The size limit of the sentence is
  the payload bound, which is checked (W26-3).
- **The proposal, for the owner.** The argument for a limit at the
  source is not answered by removing it. A node whose application
  publishes on a stream faster than the acceptance rate has every peer
  drop the excess as `RateLimited`, find a gap, and recover the messages
  at the permitted rate: the publisher is told `Accepted` each time,
  loads every peer's recovery, and gains nothing. A publication
  allowance apart from the acceptance allowance would refuse such a
  request where it is made, with a cause the application can act on, and
  leave the node free to publish while a peer replays its stream. If the
  owner wants it: the change is the reverse of `b29ce1f`, with DESIGN
  14.1 and 8.4 amended (a numbered local publication can then be refused
  for a cause other than the two-content cap), `rate_limited` among the
  codes a client retries, and the allowance asked before the message is
  signed (F171: the first form signed the message and refused it after,
  so a signer saw two signatures for one sequence number).
- **`rate_limited` at the local interface.** DESIGN 15.4 adds the code.
  With the exemption no request to publish is answered with it;
  `PublishRejection::code` still maps the cause, as it maps every cause
  of the message path.

### W26-2 — the answer is read off the message path's outcome

- **Design** (8.4 step 10; App E 2.4): `Accepted` when the batch holds a
  `Notify(Delivered)` for the hash, else `SequenceConflict`.
  `publish_signed` first repeats the checks and the signature
  verification and asks the store for the hash, and then calls
  `handle_publish`.
- **Built**: both requests call `publish_message`, the function
  `Event::Publish` calls, which since WP09 returns what became of the
  message (`Result<(), DropCause>`). `Ok` is `Accepted`;
  `Err(Duplicate)` is `Duplicate` with the sequence number and the hash;
  any other cause is `Rejected` with it. A cause that has an answer of
  its own is never wrapped: `NotParticipating`, `InvalidSignature` and
  `SequenceConflict` become the variants of those names, every other
  cause is `Check(cause)` (`From<DropCause> for PublishRejection`).
- **Why**: the delivery notification is not a sound witness. A
  publication the store does not record is accepted, forwarded and
  delivered (W31-1), but a message can also be delivered and the answer
  be wrong the other way: the design's rule answers `SequenceConflict`
  for every refusal of the acceptance point, among them the stream limit,
  a chain conflict and the allowance. The outcome says which. A signed
  message is also verified once, on the message path, and not twice; the
  test `a_local_publication_is_verified_once_on_the_message_path` counts
  the questions the verifier is asked.
- **`forwarded_to`** counts the `Send` effects of the batch whose message
  is the publication, as designed. It is the number of links of the
  topic, whatever the store kept (the F83 case:
  `a_local_publication_the_store_does_not_record_is_answered_with_its_links`).
- **`Duplicate` is the message path's**: a message the node accepted
  before, from a peer or from its application. The design asks the
  store; the acceptance point remembers hashes the store no longer
  holds, and its answer is the one a peer's delivery gets.

### W26-3 — the order of the refusals, and where `publish_signed` begins

- **Design**: `publish_local` asks profile, epoch, payload, key, the
  checks of 8.1, the cursor, in that order. `publish_signed` begins with
  the checks of 8.1.
- **Built**: `publish_local` as designed. `publish_signed` first asks
  the same three questions (`admit`): a prototype state answers
  `UnsupportedProfile`, a node in no epoch `NotParticipating`, a payload
  above `MAX_PAYLOAD_LEN` `PayloadTooLarge`; then the message path
  decides.
- **Why**: without the first, a prototype state would publish the
  message as `Event::Publish` does and DESIGN 6.2 says it answers one
  refusal. The second is what the message path would answer anyway. The
  third is the size limit of the instruction, asked before the codec
  refuses the message for the same reason under a name that says less.
- **A locally signed message that cannot be encoded** is
  `Check(MalformedForProfile)`, not the appendix's `Check("unsignable")`:
  `Check` carries a `DropCause` (DESIGN 8.4), and that is the cause the
  codec has for it. It cannot occur after the earlier steps.
- **No state changes on a refusal**, for either request: the property
  `a_request_to_publish_is_answered_once_and_a_refusal_changes_nothing`
  compares a fingerprint of the state before and after, and holds that
  the answer is the last effect and the only one of its kind.

### W26-4 — the publisher cursor, in its first form

- **Built**: `Recovery::cursors`, one `PublisherCursor { sequence, hash }`
  for each stream the node has published on in this process. It moves at
  the acceptance point, when a message from the node's application is
  accepted on a stream of a key the node signs with (the identity key or
  a local signer's), and it never moves back. `next_publication` reads
  and changes nothing: a sequence number is taken when the publication is
  accepted, so a refused request leaves the number for the next.
- **The hash is in the cursor** because the store may not hold the
  message (W31-1), and the next publication has to name it.
- **A signed publication under one of the node's keys moves the
  cursor.** An application that signs for itself and one that lets the
  node sign can share a stream without the node numbering over what the
  other published
  (`a_signed_publication_under_the_nodes_key_moves_its_stream_on`). A
  delivery from a peer does not move it: the head does, which
  `next_publication` reads when there is no cursor.
- **Without a cursor**: after the head, if the node knows exactly one
  message there; `OwnEquivocation` if it knows two; `CatchUpPending` if
  it tracks the stream and no longer knows the head's message by its
  hash; sequence 0 for a stream it knows nothing of. `SequenceExhausted`
  after `u64::MAX`, checked.
- **`CatchUpPending` is reachable already**, in that one case. The gate
  proper (a node that has not yet asked its peers what they hold of its
  stream) is WP33's, as the plan says. Until then a node that restarts
  and publishes before a peer has brought it its own stream begins again
  at 0, and its peers hold a second content there. That is the gap WP33
  and WP35 close; the first form cannot.
- **A message above the cursor blocks the next publication.** DESIGN
  14.6 has a known cursor "used as is". If a peer brings a message under
  the node's own key above the node's last publication (somebody else
  signs with the key), a publication numbered after the cursor is, or
  can be, a second content for a position the node knows to be taken,
  signed by the node itself; the CIP forbids a publisher that ("A
  publisher MUST NOT publish different signed content under the same
  sequence number on the same topic"). The first form did it, and once
  two contents were at the position every later request on the stream
  was refused `SequenceConflict` for as long as the node ran
  (`analysis.md`, F170). Now `next_publication` answers
  `OwnEquivocation` while the stream's head is above the cursor, and the
  node signs nothing. A second content at the cursor's own position does
  not block: the node continues its own chain. The way out without a
  restart is a signed message that continues the stream, handed in with
  `PublishSigned`: it moves the cursor to the head. Which of the two
  the node should continue from by itself is the catch-up's to decide;
  the note at WP33 in `tasks.md` says so, and that a cursor read back
  from a file (WP35) can meet the same block at start.
- **The track of a stream with a cursor stays.** The cursor outlives a
  topic's end, by design. The track did not, and the first publication
  after the topic was back began a new one, which took every position
  below it for missing: the node reported a gap on its own stream for
  messages it had published, and would have asked its peers for them
  (F172). `Recovery::end_topic` keeps the track of a stream the node
  published on in this process, as the cursor is kept. The status counts
  such a stream among the tracked streams also while its topic is not
  subscribed. The cost is one track for each topic and key the node ever
  published under, which is what the cursors cost.
- **No `Persist` effect** precedes the sends: `Effect::Persist` and the
  cursor file are WP35's.

### W26-5 — the keys a node signs with

- **Design** (App E 2.4): a builder `with_local_signers` on the state.
- **Built**: `CipParts::local_signers` (the plan's wording), taken by
  `into_cip`, which keys them by their public key. A signer whose key is
  the node's identity is dropped (the identity signer serves that key);
  of two for one key the first is kept; a key that is not an Ed25519 key
  is refused with `ProfileError::LocalKeyNotEd25519`, as the identity
  is.
- **The shell probes each local signer** as it probes the identity
  signer (ADR 0062): one signature over a link message the node never
  sends, verified against the key the signer names. A signer that names
  an Ed25519 key and signs with another, or with the mock, is
  `NodeError::LocalSignerNotEd25519(key)`. Without the probe every
  publication under that key would be signed, refused on the message
  path as `InvalidSignature`, and the operator told at the first request
  and not at start.
- **The streams of these keys are the node's own** to the acceptance
  point: tracked beyond the topic's stream limit, as the identity key's
  were (W31-2 left the local signers to this package), and never the
  stream that makes room for another
  (`a_stream_of_a_key_the_node_signs_with_makes_no_room`, added after
  the review: the rule at the epoch install had no test, F175).
- **Each key stands under the policy by itself**: a node whose identity
  may publish on a restricted topic and whose publisher key is not
  listed is refused for the one and not the other
  (`each_key_a_node_signs_with_is_held_to_the_policy_by_itself`).

### W26-6 — the status: typed values, and what differs from appendix E 2.7

- **Design** (15.5): `CoreStatus` is "a plain struct of typed values
  without serde"; the control layer turns it into the appendix's
  strings. The appendix's struct is of strings with serde.
- **Built**: DESIGN's. The fields are the crate's types: `PeerId`,
  `EpochPhase`, `Slot`, `EpochIndex`, `EpochRandomness`, `ChainStatus`,
  `LinkState`, `PublicKey`, `PolicyKind`, and the recovery state's own
  `RecoveryStatus`.
- **No `horizon_height`**: `chain` is the `ChainStatus` as the reader
  gave it, and `Healthy` carries the height.
- **`retention` is an `Option`**: a topic of the prototype profile
  states none.
- **`recovery` is `RecoveryStatus`**, the struct the recovery state
  already has, with the appendix's five counters and `struck_peers`,
  and not a second struct of the same fields.
  `outstanding_requests` and `struck_peers` are 0 until the requester
  (WP34) counts them; the streams, the declared gaps and the store's two
  counters are read.
- **`epoch` is the epoch installed last**, also in the phase `Stopped`:
  a node that has stopped says which epoch it was in, and its phase says
  that it takes no part. The appendix's comment ("None while idle") is
  kept for the idle phase.
- **`registered`** is, in the CIP profile, whether the node's own entry
  is active in the snapshot of the installed epoch
  (`EpochState::is_active_in_snapshot`). The appendix's formula
  (`!subscriptions.is_empty() || own key ∈ node_keys`) is true for a
  node whose entry is withdrawing, which the field's own comment says it
  is not. In the prototype profile, which has no snapshot: whether the
  node is a member of a topic.
- **`admissions_granted`** is `|admitted[T]|` in the CIP profile (DESIGN
  15.5) and the sum of the prototype's admitted counts of the topic in
  the prototype profile.
- **`revoked`** names keys only for a topic that has a narrowing at the
  tip: the listed keys of a restricted topic, the registered nodes of an
  open one, each asked through `standing_under`, so the status and the
  message check cannot disagree. Sixteen are named
  (`MAX_REVOKED_SHOWN`), in ascending order, and `revoked_total` counts
  all.
- **A link held in both maps is one link**, established if either entry
  is, as the appendix says. The first form of the merge was right; no
  test held it until a single change that let the pending entry win
  passed them all, and
  `a_link_held_in_two_entries_is_established_if_either_is` was added.
- **A prototype state has a status**: identity, the idle phase, its
  topics and links, no epoch and no recovery counters. `Node::status`
  is the same function for both profiles.

### W26-7 — the population range

- **Design** (15.5): per topic `population_in_range`. The range is the
  deployment profile's `population_min` and `population_max`, which the
  configuration (WP25) reads; no part of the state's construction named
  it.
- **Built**: `PopulationRange`, both ends included, constructed only
  with the lower end at or below the upper; `PopulationRange::ANY` is the
  range of a node that was given none. It is a field of `CipParts` and
  of `NodeParts`, and the state keeps it for the status alone: no
  protocol decision reads it. The note at WP25 in `tasks.md` says where
  the two settings go.

### W26-8 — the shell: the two requests and the two readings

- **The request is made when the method is called**, not when its
  future is first polled: the id is allocated, the waiter registered and
  the event queued before `publish_local` returns. Two requests made in
  an order are numbered in that order whichever future is awaited first
  (`requests_to_publish_are_taken_in_the_order_they_are_made`). The
  timestamp is read then too.
- **A node whose loop has ended answers `NodeStopped`**, at once and for
  requests already waiting. The appendix has the waiter's sender dropped;
  the map of waiters outlives the loop (the node holds it), so the loop
  task holds a guard that, when the task ends by any path, marks the map
  stopped and drops every waiter, and a request made after that is
  answered without being queued
  (`a_request_the_loop_no_longer_takes_is_answered_that_the_node_stopped`).
- **Request ids are the shell's.** `Event::PublishLocal` put on the
  queue directly (`Node::events`) carries the caller's id; if no waiter
  has it, the answer is dropped. An application uses the methods.
- **`watch_status`** subscribes, reads the status of that moment, and
  hands it to the channel, so a watcher starts from the status of its
  moment and not from the one the last watcher left
  (`a_later_watcher_starts_from_the_status_of_its_moment`). After each
  `apply`, while a receiver exists, the loop reads the status and
  replaces the value only if it differs (`send_if_modified`), so a
  watcher is woken by a change it can see and by nothing else.
- **The channel is never written under the state's lock.** Appendix E
  2.4 has the loop refresh the value "while still holding the lock", and
  the package built that. Writing a `tokio::sync::watch` value waits for
  every receiver that holds a borrow of it, so a watcher that held a
  borrow and called any getter of the node stopped the node for good on
  a runtime of more than one thread, which the binary's is; the shell's
  tests ran on one thread and could not see it (`analysis.md`, F174).
  The status is read under the lock, with the number of events the loop
  has applied, and offered to the channel after the lock is released
  (`StatusFeed`). Two readings, the loop's and a new watcher's, can then
  arrive out of order; the count says which is later, and an older one
  changes nothing
  (`an_older_reading_of_the_status_never_replaces_a_newer_one`).
  `a_getter_is_answered_while_a_watcher_holds_the_status` runs on two
  worker threads and holds a borrow across an event and a getter. What
  stays, and the rustdoc of `watch_status` says so: while a borrow is
  held the loop waits with the next status and applies no further event,
  and `watch_status` called by a caller that holds a borrow never
  returns. A watcher clones the `Arc` out.
- **The chain reader's status can show well for an instant.** The note
  from WP18 at the head of this package says that within one poll the
  follower pushes `ChainStatus::Healthy` and, an event later, the
  trouble the same poll found for an epoch. The status copies
  `epoch_status().chain` as it is, and a watcher is woken after every
  event that changes the status: twice in such a poll, first with
  `Healthy` (F183; read from the code, not reproduced with a follower).
  Not changed here: the order of the follower's events is WP17's, and
  the node cannot tell a reader that is well from one about to say
  otherwise. The note at WP27 says that the interface must not present
  one `Healthy` as the end of a trouble before the events of the poll
  have passed.
- **The cost while watched**: one status for every event. Per topic that
  is the links, and, for a topic that has a narrowing, one question for
  each key the policy names (the registered nodes of an open topic). A
  node nobody watches pays nothing. The note at WP27 says so: the
  interface that holds a watcher open for every connection decides
  whether that is acceptable or the status is computed on a timer.
- **`Node::stopped()`** resolves when the loop's task has ended by a
  panic, which is the one way a loop stops by itself today, and stays
  pending for a node that was shut down or dropped
  (`a_loop_that_ends_by_itself_is_told_to_whoever_awaits_it`). The first
  form left it to WP35, where a failed write-ahead write first stops a
  loop on purpose; its first reader is WP28 (T101, "a stopped event loop
  gives `StopReason::EventLoopStopped`"), which comes before WP35, and
  the guard the loop's task holds saw every end of the loop already
  (F169). WP35 has its failed write set the same flag; the notes at WP28
  and WP35 say so.
- **The getters of a stopped node answer, wherever the loop panicked.**
  A panic inside the transition is a panic with the state's lock held,
  and the lock is poisoned from then on. The getters and `watch_status`
  took the lock with `expect` and panicked in their turn, so a status
  request served between the stop and the exit would have taken its
  task with it (F185, from the check of the fixes). They read through
  the poison now (`Node::read_state`), as the loop's guard already did
  for the list of waiters
  (`the_getters_of_a_node_that_stopped_inside_a_transition_still_answer`,
  with a fan-out policy that panics in the transition). What they
  report is the state as that transition left it, and the event it was
  applying may be applied in part; the rustdoc of `stopped` says so.
  The loop still takes the lock with `expect`: it finds the lock
  poisoned only if a getter panicked while it read, and then the loop
  stops and `stopped` says so.
- **`NodeParts::persistence` is not added**, for the same reason; the
  parts added are `population` and `local_signers`.

### W26-9 — smaller differences

- **A request refused before the message path is logged** (F180):
  `publish_refused`, at info level, with the name of the cause, the
  request's id, the topic and the publisher. The message path logs what
  it drops itself (`message_dropped`), so every refusal has one record.

- **`Event::PublishLocal` carries the timestamp** (DESIGN 6.2), read by
  the shell, so the transition stays a function of its inputs.
- **The driver's arm is shared.** DESIGN 6.3 has the experiments driver
  gain an arm that does nothing; the lint against identical arms has it
  written as one arm with `Effect::Notify`, with the reason beside it.
- **The lint expectation on `epoch_status`** that the note from WP14
  names was already gone (WP18). The store's expectation of dead code
  now names its four readers; nothing was silenced.
- **The names of the test files** are `cip_publish.rs` and
  `cip_status.rs`, beside the other tests of the CIP profile's state.
- **The first commit's message names the refusal of a prototype state
  `NotCipProfile`.** Its name is `UnsupportedProfile`, as designed; the
  message is wrong and the history is not rewritten.

### W26-10 — files changed beyond the plan's list

The plan lists `src/event.rs`, `src/state.rs`,
`src/state/{publish,status}.rs`, `src/recovery/mod.rs`, `src/node.rs` and
`src/experiments/driver.rs`. Also changed:

- `src/state/recovery.rs` and `src/recovery/tracker.rs`: the acceptance
  point notes a publication, and the streams of the local signers are
  the node's own; the track has the readers the cursor and the status
  need (`head`, and the count of declared ranges).
- `src/state/epoch.rs`: `is_active_in_snapshot`.
- `src/profile.rs`, `src/error.rs`:
  `ProfileError::LocalKeyNotEd25519`,
  `NodeError::LocalSignerNotEd25519`.
- `src/lib.rs`: the public names (`CoreStatus` and its parts,
  `PopulationRange`, `PublishOutcome`, `PublishRejection`,
  `PublishBlocked`, `MAX_REVOKED_SHOWN`).
- `src/state/tests/{mod,cip_message,cip_epoch,cip_link,cip_recovery,connection}.rs`
  and `tests/common/cip.rs`: the new fields of `CipParts` and
  `NodeParts`, the new effect in the fixtures that name every effect,
  and fixtures shared with the new tests.
- `docs/decisions/0062-cip-profile-construction-and-core-accessors.md`:
  what the shell's constructor takes and checks now.

### W26-11 — tests, and what was shown to fail

- **Not written first.** The tests of this package were written beside
  and after the code they hold, not before it (as W37-2 records for its
  package). What stands in for the order is below: every behaviour the
  plan lists has a test, and each test was shown to fail by a change to
  the code. This breaks the plan's rule 2 and cannot be undone; whether
  the package is taken with it is the owner's to say (F182). The review
  found five single changes that passed every test all the same, which
  is the kind of hole the order is there to prevent; W26-12 has them
  closed, and its changes as a table that can be run again. The 33 of
  the first round below are a list in prose, as they were made: they
  were not kept, and making them again was not part of the review's
  fixes. Three of them ("the publication exempt again", "a publication
  charged to the acceptance allowance" and the three tests in
  `cip_publish.rs` the first names) are about the allowance W26-1
  removed.
- **Added**: 31 in `src/state/tests/cip_publish.rs` (one a property), 13
  in `src/state/tests/cip_status.rs`, 11 in `src/node.rs`, and two in
  `cip_recovery.rs` in place of one. 1,980 tests pass in the library
  where 1,924 did.
- **Every item of T095 has its test**: each refusal in its order with no
  state change (the property, and one test for each refusal); sequences 0
  and 1 with the parent named; a publisher key from the local signers;
  `NoLocalKey`; 65,537 bytes refused and 65,536 published; not taking
  part when idle and when stopped; `publish_signed` duplicate, bad
  signature and third content; the answer last; `forwarded_to` equal to
  the sends; a prototype state; the status of a known state with its
  links, members, bucket count, admissions, revoked keys capped at 16
  and the range; a watcher woken only by a change; and the F83 case.
- **Shown to fail.** 33 single changes, each made in the checkout, run
  against the tests and undone; each fails at least one test. The
  requests (13): the payload not asked; the key asked after the topic;
  `forwarded_to` zero; the answer first; the cursor ignored; the
  cursor not moved; the cursor moved by a peer's delivery; a refusal's
  cause not given its own variant; `publish_signed` without the three
  questions; the epoch not asked; the profile not asked; a duplicate
  answered as a refusal; the publication exempt again. The allowance and
  the keys (5): a publication charged to the acceptance allowance; the
  local signers' streams not the node's own; the identity signer kept
  among the local ones; a local key not checked; the local signers not
  handed to the state. The status (9): the bucket count of one member
  fewer; seventeen keys named; the pending entry of a link winning; the
  admissions counted as links; `registered` read off the subscriptions;
  the range without its lower end; `revoked_total` counting the keys
  named; the epoch shown only while running; an open topic naming no
  revoked key. The shell (6): a watcher woken by every event; the loop
  not refreshing; `watch_status` not refreshing; the waiters not closed
  when the loop ends; the answer not handed to its waiter; a local
  signer not probed.
- **One change passed every test at first** (the pending entry of a
  link winning, W26-6); the test that holds it was added and the change
  then failed.
- **One change hung a test** instead of failing it: with the answer not
  handed over, a test awaited it for ever on a paused clock. The tests
  of the shell now await every answer through a helper with a limit, so
  the same change fails.

### W26-12 — what the review of the package changed

Seventeen findings (`analysis.md`, addendum 29, F168 to F184). Fifteen
are confirmed and resolved or recorded, one is confirmed and left as it
is (F184, a commit message), and one no longer applies (F171, which was
about the allowance F168 removed). The tests of the review's fixes were
written first and seen to fail, except where the code was right and
only a test was missing.

- **Changed, in what a node does**: a publication is exempt from the
  acceptance allowance again (W26-1, F168); a message of the node's key
  above its last publication blocks the next (W26-4, F170); the track
  of a stream the node published on stays (W26-4, F172); the watched
  status is handed over outside the state's lock (W26-8, F174);
  `Node::stopped()` exists (W26-8, F169); a refused request is logged
  (W26-9, F180).
- **Tests added where the code was right** (F173, F175 to F179): a head
  the store kept no body of, as the parent and as a conflict; no cursor
  for a key the node does not sign with; a local signer's idle stream
  that makes no room; the exact bytes the status reports of the store;
  the admissions of a prototype state; the first of two signers of one
  key.
- **Records**: ADR 0058 has an "as built by WP26" paragraph and ADR
  0062 names the package (F181); the reader's status that shows well
  for an instant is in W26-8 and the note at WP27 (F183).
- **For the owner**: W26-1 (a limit on publications at the source, as a
  proposal) and W26-11 (the order of tests and code).

**Single changes, each made in the checkout, run against the tests
named and undone.** Every one fails the test in its row. The first five
are the review's, which passed all 1,980 tests before.

| File | Change | Test that fails |
|---|---|---|
| `src/recovery/mod.rs` | `next_publication` reads the track's memory of another position than the head (`contents(head + 1)`) | `cip_publish::a_head_the_store_did_not_keep_is_the_parent_or_a_conflict` |
| `src/state/recovery.rs` | `accept` notes a publication for any key (`own &&` dropped) | `cip_publish::a_signed_message_of_another_publisher_moves_no_cursor` |
| `src/state/recovery.rs` | `mark_displaceable` asks `is_own` with no local signers | `cip_publish::a_stream_of_a_key_the_node_signs_with_makes_no_room` |
| `src/recovery/mod.rs` | `cached_bytes` is the number of messages | `cip_status::the_recovery_counters_follow_what_the_node_accepts_and_declares` |
| `src/state/status.rs` | the prototype's admissions fold to 0; or are summed over every topic | `cip_status::a_prototype_node_reports_its_topics_and_links_and_no_epoch` |
| `src/state.rs` | `into_cip` keeps the last of two signers of one key (`insert`) | `cip_publish::into_cip_keeps_one_signer_for_each_publisher_key_and_refuses_a_key_that_is_none` |
| `src/state/recovery.rs` | `decide` holds a publication to the allowance | `cip_recovery::the_nodes_own_publications_are_exempt_from_the_allowance`, `cip_publish::a_spent_acceptance_allowance_does_not_keep_the_node_from_publishing` |
| `src/state/recovery.rs` | `record` charges a publication to the allowance | `cip_publish::a_local_publication_is_exempt_from_the_acceptance_allowance`, `cip_publish::a_signed_publication_is_exempt_from_the_acceptance_allowance` |
| `src/recovery/mod.rs` | the cursor blocks only for a head two above it | `cip_publish::a_message_of_the_nodes_key_above_its_last_publication_blocks_the_next`, and the property |
| `src/recovery/mod.rs` | `end_topic` keeps a track only while the store holds a body | `cip_recovery::a_stream_the_node_published_on_is_tracked_when_its_topic_has_ended` |
| `src/node.rs` | the loop's end tells nobody (`if false`) | `from_parts::a_loop_that_ends_by_itself_is_told_to_whoever_awaits_it` |
| `src/node.rs` | every end of the loop is told (`if true`) | the same |
| `src/node.rs` | `StatusFeed::offer` takes an older reading | `from_parts::an_older_reading_of_the_status_never_replaces_a_newer_one` |
| `src/node.rs` | `watch_status` does not mark the value seen | `from_parts::a_later_watcher_starts_from_the_status_of_its_moment` |
| `src/node.rs` | `watch_status` does not offer its reading | `from_parts::a_watcher_of_the_status_is_woken_only_when_the_status_changes`, and the one above |
| `src/node.rs` | the status is written under the state's lock (the code as it was) | `from_parts::a_getter_is_answered_while_a_watcher_holds_the_status` |

**The check of the fixes** (`analysis.md`, addendum 30, F185) made one
finding, minor and confirmed. The note at WP28 and a comment in the
test of `Node::stopped()` said that the getters of a stopped node still
answer, and the test stopped the loop with a sink that panics, which
runs after the state's lock is released. A panic inside the transition
poisons the lock, and every getter panicked on it. The getters read
through the poison now (W26-8). The test,
`from_parts::the_getters_of_a_node_that_stopped_inside_a_transition_still_answer`,
was written first and failed with `status: state mutex poisoned`; it
asks every getter, a watcher from before the stop and one from after,
and makes a request to publish after the stop. The single change is
the code as it was: with `expect` on the lock in `read_state` the test
fails. 15 tests of the shell (14); 1,988 in the library (1,987).

**Not held by a test**: that `watch_status` subscribes before it reads.
Reading first would let an event fall between the reading and the
subscription while nobody watches, and leave the watcher with a status
one event old until the next; two threads would have to meet in a few
instructions to show it. The comment in `watch_status` says why the
order is what it is.

**Counts**: 1,987 tests in the library where 1,980 were: eight added
(three of the shell, four in `cip_publish.rs`, one in `cip_recovery.rs`),
three of the allowance replaced by three of the exemption, and the one
test of WP31 back in place of the two that had replaced it. The six pin
tests pass with their recorded digests.

## WP33 — Catch-up and the publisher cursor

ADR 0059 is this package's record, and also takes up what WP32 left for
it (W32-3 to W32-6). This section has what was built where the design
documents differ from one another, are silent, or could not be built as
written, and what the package changed outside the files the plan lists.

### W33-1 — where it was built

- **Plan**: `src/recovery/{requester,mod}.rs`, `src/state/recovery.rs`,
  `src/state/publish.rs`, ADR 0059.
- **Built** there, and in six files more:
  `src/strategies/connection/{mod,selection}.rs` (W33-2);
  `src/cip/tags.rs`, where the tag of the offset is read now and the
  allowance for dead code is gone; `src/state.rs`, where the record
  point of the CIP profile is a function of its own
  (`accept_and_fanout`) that a peer's answer goes through like a
  delivery, and the documentation of `Effect::Misbehaved` names the
  answer; `src/state/link.rs`, where the end of a session also fails
  what the node asked the peer; `src/state/drop_cause.rs`, with one new
  cause, `malformed_response` (W33-8); and `src/recovery/config.rs`, in
  the documentation of five settings only.
- **`src/state/publish.rs`** changed in its documentation alone: the
  sixth check says what the node waits for. The gate is in
  `Recovery::next_publication`, where the numbering already was.
- **Tests**: `src/state/tests/cip_catch_up.rs` (new, 44 tests) and the
  tests of `requester.rs` (11) and `selection.rs` (3). W33-13 has what
  changed in the tests of other packages.

### W33-2 — the selection secret reaches a round through the policy

- **Design** (DESIGN 14.6): the walk begins at an offset hashed from the
  "selection secret".
- **Built**: the node's state does not hold the secret. The selection
  policy does (`Selection`'s seed), and nothing else reads it. The
  policy is asked for the number: `ConnectionStrategy::catch_up_offset
  (topic, epoch, round)`, a method with a default that answers `None`,
  which `Selection` answers from its seed. A policy without a secret has
  its node begin at the lowest key.
- **The preimage** is DESIGN's: LP(tag) ‖ LP(secret) ‖ LP(T) ‖ u64(e) ‖
  u64(round), the numbers big-endian, `round` counted from zero within
  the epoch. Pinned in `selection.rs` against a value computed outside
  the crate, and computed a second time in `cip_catch_up.rs`.

### W33-3 — the tick asks, and own selections come first by the node's record

- **Design** (appendix D 3.5, R9): a peer the node selected is asked "as
  that link becomes `Active`", in `on_link_active`; after
  `catchup_fallback_ticks` the round "fills up from the other `Active`
  links … in round-robin order". DESIGN 14.6 supersedes the order with
  the walk from the secret's offset and says nothing of own selections.
- **Built**: both. Nothing is asked on link activation; the slot clock's
  tick asks, in the order of the walk. Until `catchup_fallback_ticks`
  after the round began only peers in the node's record of its own
  selections (`NodeState::selected`, as serving reads it, W32-4) are
  asked, and from then on any linked peer. So the setting keeps its
  meaning, the order is the secret's and not the order in which peers
  answered the handshake, and the handshake's transition has one
  concern.
- **Cost**: a round's first request leaves at the first tick after the
  link is formed and not within the handshake's transition. A slot at
  most.

### W33-4 — the first page, and the walk that comes round

- **Design** (DESIGN 14.6): "The first round on a topic in a process
  starts paging immediately below the node's own key and wraps."
- **Built**: "the first round" is read as *every round until one was
  answered*. A first round that nobody answered taught the node
  nothing, and the round that follows it begins below the node's key
  again. Once a round was answered a walk begins at the lowest key, in
  this epoch and in later ones, for as long as the node subscribes to
  the topic without a break.
- **The bound** is the greatest 32 bytes below the node's key
  (`bound_below`); the lowest key there is has none and its walk begins
  at the lowest key. **The wrap**: when the peer says that it has nothing
  above, the same peer is asked from the lowest key, and that stretch
  ends with the peer's last page or with a partial page whose `next` is
  at or above where the walk began.
- **A head can come twice** (ADR 0059, Consequences): a peer whose
  remaining streams fit one page sends that page whole on the second
  stretch, with the heads above where the walk began. The request has no
  upper bound to give.

### W33-5 — `Busy`

- **Design**: appendix D 3.5, "`Busy` -> round treats peer as failed".
  DESIGN 14.6 supersedes: "not an answer and does not count the peer as
  asked; the same request is re-sent to that peer after the refill time
  for one request."
- **Built**: DESIGN's, with four things it leaves open. Three of them
  read differently since the review (W33-15, W33-16).
  - *The refill time* is reckoned with the node's own
    `serve_peer_refill_bytes`: the node does not know its peer's.
  - *Two ticks more than the time for the cost*: 512 / refill + 2 ticks,
    at most `request_timeout_ticks`; two ticks under the defaults. The
    first of the two: a peer charges a request before it finds that its
    allowance does not cover the answer (WP32), so an allowance that
    regained exactly the cost pays for every request and for no answer.
    The first form of the code waited for the cost alone and the test of
    two states showed the peer answering `Busy` to every attempt. The
    second (F186, F201): the wait is counted in the node's ticks and the
    allowance in the peer's, each node reads its own clock, and a peer
    says `Busy` once in a tick and nothing more in it. A request sent one
    tick after a `Busy` by a node whose clock is ahead reached the peer in
    the tick of its `Busy`, was not answered, and its time ran out on a
    peer that had only been busy.
  - *"Does not count the peer as asked"*: a peer keeps its place in the
    round while it is busy and is not replaced. A peer that is given up
    as busy before it sent a page is not counted in
    `CatchUpCompleted.asked` and not against `catchup_peers_max`, and the
    round does not turn to it again (F192). A peer that sent a page is
    counted once, whatever it answers in the end. The first form counted
    every peer, so six busy peers ended a round while a seventh was never
    asked. **For the owner**: the design knows no peer that is given up
    for being busy; its sentence is applied to one here.
  - *A peer that stays busy*: more than eight `Busy` in a row, with no
    page in between, and it has failed in the round (`BUSY_RETRIES`, a
    constant; the design has no bound, and a round would wait for such a
    peer for ever). The count begins anew with every page (F187, F198):
    the first form counted every `Busy` of a round, and a peer that
    served a walk longer than its allowance, which says `Busy` between
    its pages, was given up at the ninth.
- **A `Busy` is said of every request pending at the peer** (from W32-6):
  each is pending no longer and is asked again after the wait. The other
  answer cannot come.

### W33-6 — what counts as an answer, and `catchup_max_pages`

- **Design** (appendix D 3.5): a peer whose pages reached
  `catchup_max_pages` is counted as answered.
- **Built**: it is not. The count of answers is what the gate of the
  node's numbering reads (W33-11), and a peer that was cut off has not
  shown the node everything it holds: a publisher key of the node other
  than its identity key can lie anywhere in the walk. What the peer sent
  is taken, and it is counted as asked.
- **What a page beyond the first is** (F188): one asked for after a page
  that said that there is more. The request that begins the walk again
  at the lowest key is not counted. The first form counted it, so a
  setting of zero, which the settings' check takes, left a node that no
  peer could answer.
- **The default stays 256** (the question WP32 left), as the bound on
  what one peer can make a node fetch in a round. **What bounds a topic a
  peer can answer is the serving allowance** (F187, F198): a page carries
  what the peer's allowance pays for, 4 MiB at once under the defaults
  and about 128 KiB with every page after. Within 256 pages one peer
  hands over the heads of some 16,000 publishers if a head is under
  2 KiB, some 8,000 at 4 KiB and some 500 at 64 KiB. The first form of
  this entry and of ADR 0059 gave 16,000 whatever the size, and the code
  as it was gave up a peer long before: about 4.5 MiB of heads. **For the
  owner**: the nodes of a topic that holds more than a peer hands over
  are never answered under the defaults and so never publish from a
  fresh state without `fresh_start`; the setting's documentation says
  so, and that such a topic needs a larger serving allowance at its
  peers beside more pages. ADR 0059 names a reading of the gate that
  would not depend on the size of the topic.

### W33-7 — timeouts, strikes and what is left to WP34

- **Design**: appendix D 3.4 strikes a peer at its second timeout. DESIGN
  14.7 and section 19 supersede: "timeouts exclude temporarily; only
  invalid responses strike".
- **Built**: a request that is not answered in time fails its peer for
  the round, and the peer is asked again in the next. No strike. **The
  exclusion is not built**: DESIGN states it under range recovery, with
  its doubling period and its clearing, and WP34 builds it; whether it
  also keeps a peer out of a catch-up round is WP34's to say.
- **`max_inflight_total` is not held against catch-up requests**: a
  round has at most `catchup_peers` pending per topic, and the count is
  the ranges'. `max_inflight_per_peer` is, on whatever topics.

### W33-8 — a response the node refuses

- **Check C6** is "`next` is at or above the last group's publisher and
  above the request's `after`", and a partial page without a head is a
  page, as W32-5 and W32-6 asked. "Above `after`" is strict: a page
  whose `next` is its request's bound would be asked for again for ever.
- **C1 and C2 are checked in the state too**, though a session's decoder
  has enforced them (W32-7): a response reaches `apply` as a value. The
  count is held against 128 before a message is looked at, and the bytes
  before the topics and the order.
- **A hash is asked for only for a pair**, so a page of single heads
  costs no hashing in the check.
- **Refused**: the response is dropped whole under a new cause,
  `malformed_response`, its peer is struck and has failed in its round.
- **Not reported.** DESIGN 14.7 has a structurally invalid response
  "also reported as misbehaviour". The report is a third meaning of
  `Effect::Misbehaved`, beside a severed link and a handshake violation,
  with its own handling in the shell; the plan gives it to WP34 ("each
  kind of structurally invalid response strikes and is reported"), which
  introduces it for both kinds of response.
- **An unsolicited response strikes nobody** (appendix D 3.5: dropped).
  DESIGN 14.7 lists "an unknown or reused request id" among what
  strikes. A response that arrives a tick after its request's time is
  one, and an honest peer under load sends it. WP34 decides for the
  range response with the same argument before it.

### W33-9 — the messages of a response

- **Design** (appendix D 3.5): a message the store holds is skipped
  first; a forged one severs the `(topic, peer, Relay)` entries.
- **Built**: each message takes the message path from the check of the
  topic on (`validate_dissemination`, `authenticate`, the acceptance
  point), as DESIGN 14.7 says. A message the node holds is refused there
  as a duplicate before the verifier is asked, which is the appendix's
  skip; it is not written to the operator's log, since it is what a
  round finds for most publishers.
- **A forged head** gives up every link the node holds with the peer on
  the topic, of either kind and in either map. Serving reads a link "in
  either direction and of either kind" (WP32), so that is what admitted
  the request. A node of the CIP profile holds relay links; the report
  names the kind of a link that was held.
- **A response is taken only from a peer the node still holds a link
  with on the topic** (F203, F190). The first form looked only at whether
  the request was pending, so a peer that sent `Terminated` after it was
  asked went on being heard, could be counted as an answer, and a forged
  head of it was reported as a severed relay link where none was held.
  Such a response is dropped as `not_linked`; its peer has not answered
  and is not struck.
- **What was taken before the forged head stays taken**, with its
  notifications and forwards.

### W33-10 — the end of a round and the round that follows

- **Design** (appendix D 3.5): one `last_refresh` for all topics, and a
  refresh for every topic "whose round is completed".
- **Built** per topic, counted from the end of its round. A round that a
  peer answered is followed after `catchup_refresh_ticks` by one that
  asks one peer. **A round that no peer answered is followed after
  `retry_ticks` by a full one**: the appendix would follow it with a
  refresh of one peer after ten minutes, and the node cannot publish
  until it is answered. `retry_ticks` is the setting the design has for
  "asked for again"; its documentation names the round now.
- **A next round begins only with a link** to a peer that is not struck,
  so a node alone on a topic is told once per epoch that nobody was
  asked.
- **A round that turned to no peer is not waited out** (F189). It ends
  fifteen ticks after the install under the defaults, in the slot of the
  fifth dial pass, and the first form began the next sixty ticks later
  whatever links had formed by then. The next round begins at the first
  tick a peer is there to ask. A round whose peers were all given up as
  busy did turn to peers, and is followed after `retry_ticks`.
- **"Answered" is read as "sufficed"** for which round follows (W33-11):
  a round that ended with an answer and without having sufficed is
  followed by a full round after `retry_ticks`.
- **The round's clock at an install** is the slot of the install: the
  install runs before the recovery's own tick in the transition of a
  slot, so the recovery's clock is brought up first
  (`on_epoch_installed`).

### W33-11 — the gate, and a cursor that is behind

- **Design** (DESIGN 14.6): a known cursor "is used as is"; otherwise
  the first round must have completed with a peer answering; with none,
  `CatchUpPending` unless `fresh_start`.
- **Built** as that, with four readings.
  - *"Completed with at least one peer answering" is read as "sufficed"*
    since the review (F199, F200, F202). A round has sufficed when
    `catchup_peers` peers answered it, or when one answered, every peer
    the round turned to was *heard*, and it is to ask nobody else. A
    peer is heard when its pages have passed every key the node signs
    with: its first page, for a node that signs with its identity key
    alone. Narrower than the design where a round turned to a peer it
    never heard: one answer, or two, do not open the gate then, because
    the peers a node selected can be kept busy by others and a peer it
    did not select then answers in their place (ADR 0059 has the
    sequence; the node signed a sequence number twice). Wider where a
    peer that was heard walks on: the gate opens before the round ends,
    because one slow peer otherwise held it for as long as its pages
    lasted. `fresh_start` and a cursor are untouched by both.
  - *`fresh_start` is read only once a round has ended.* Before that the
    node refuses whatever the setting says. A setting left on after the
    first run then still has a restarted node ask before it signs.
  - *What a round said of a topic is kept while the node subscribes to
    it without a break*, and dropped at the install that finds the topic
    gone. The node's record of the stream is not dropped (W26-4).
  - *A cursor is not "used as is" when a head lies above it.* W26-4
    (F170) has the block: a message under the node's key above its last
    publication refuses the next with `OwnEquivocation`. This package
    ends the block as the note at WP33 asked: when a round on the topic
    has sufficed, the cursor moves to the head the node holds, if it
    holds one message there (`Recovery::follow_heads`). Between the
    acceptance of the message and that moment the node still refuses,
    and it goes on refusing after a round that did not suffice. Two
    messages at the head stay a block.
- **For WP35**: a cursor read from a file that a catch-up finds to be
  behind is brought up by the same function. It writes no
  `Persist(PublisherCursor)`: the cursor is persisted when the node's
  next publication is accepted, as before.

### W33-12 — the status view

`outstanding_requests` is the number of requests the node has pending,
and `struck_peers` the number of peers it asks nothing more in the
epoch. Both were zero by construction until now (W26).

### W33-13 — what changed in the tests of other packages

The gate refuses a publication until a peer answered, and a tick now
sends catch-up requests. Tests about other things met both.

- **`cip_message::ready_of` and `cip_recovery::install_as`** take the
  node's peers to have answered (`Recovery::assume_caught_up`, compiled
  for tests only), in the same place where they write the node's links.
  The rounds of such a state have ended and it asks nobody.
- **`cip_link::beside_catch_up`** removes the requests of a round and
  `CatchUpCompleted` from a batch of effects. The tests of the dial
  passes that tick a state with real links and assert on every effect
  of the tick use it (`cip_epoch.rs`, in `retry_slots` and twice beside
  it; `cip_session_loss.rs`).
- **`cip_publish::a_signed_message_the_message_path_drops_…`** writes a
  topic given by a name into a state and has the node publish on it. The
  topic has no round; the test now takes it as answered, like the
  fixture's own topic, and the refusal it is about is unchanged.
- **The shell's tests** (`src/node.rs`): `pair_of` ticks both nodes once
  more, so that each asks the other and is answered before the test
  publishes; the slots of the watcher's test follow. `link_sends` leaves
  out the requests of a round. The sink that fails takes
  `CatchUpCompleted` and panics at a delivery, which is what its test is
  about.
- **`cip_status`**: a comment.

### W33-14 — tests, and what was shown to fail

- **Not written first.** The tests of this package were written after
  the code they hold, as W26-11 and W37-2 record for theirs. This breaks
  the plan's rule 2 and the constitution's second principle, which is
  binding for recovery, and cannot be undone; whether the package is
  taken with it is the owner's to say. ADR 0059 records it under its
  consequences (F195). What stands in for the order: every behaviour the
  plan lists has a test, and each was shown to fail by a change to the
  code, in the table below. **The table did not hold**: the review found
  the test of the known cursor unable to fail, eight behaviours no test
  held, and defects of the rounds themselves (W33-15). The table below
  is of the first form of the code and is kept as it was written; W33-19
  has the tests and the single changes of the review.
- **Every item of T117 has its test** (`cip_catch_up`, unless named): a
  round at every install; the order of the peers per secret; the first
  page below the node's key, scripted and against a state that serves;
  `Busy` asked again after the refill and not counted, said of every
  pending request, a busy peer given up, two states with a used-up
  allowance; the fallback on six peers; `CatchUpCompleted` with its
  counts; a head through the message path, an unauthorised one dropped,
  a forged one severing and striking; the gate: a known cursor, pending
  until an answer, no answering peer, `fresh_start`, head plus one with
  the parent, two heads, and a state restarted without its cursor
  between two states that ask each other.
- **Beyond the list**: each rule of a response, in the state and as a
  table in `requester.rs`; a response nobody asked for and one that
  comes late; a peer whose session ended; own selections first, counted
  from each install, also one a tick brings; room at a peer; a struck
  peer through the rounds of an epoch and the next install; pages that
  run out; the round after an answered and after an unanswered one; a
  topic the node left; a cursor that is behind, and the block until the
  round has ended; a property that walks what `serve_heads` serves for
  any store, key and allowance.
- **The tests found one defect in the first form of the code**: the
  wait for a busy peer (W33-5). They also showed that the dial pass of a
  tick adds to the node's record of its selections, which the first
  tests had written by hand; the tests of this package have a selection
  policy of their own (`Chosen`) whose picks are fixed.

**Single changes, each made in the checkout, run against the tests of
`cip_catch_up` and `requester` and undone.** Every one fails the tests
in its row. `R` is `src/recovery/requester.rs`, `S` is
`src/state/recovery.rs`, `M` is `src/recovery/mod.rs`.

| File | Change | Tests that fail |
|---|---|---|
| R | the walk begins at the first peer, whatever the offset | `the_order_of_the_peers_differs_between_secrets_and_is_stable_for_one`, and six more |
| R | a walk always begins at the lowest key | `a_walk_hands_over_every_head_a_peer_serves`, `a_cursor_that_is_behind_follows_the_head_a_round_finds`, and six more at the least |
| R | the first `Busy` fails the peer | `a_busy_peer_is_asked_again_after_the_refill_and_is_not_counted`, and four more |
| R | a `Busy` is said of its own request alone | `a_busy_is_read_as_said_of_every_request_pending_at_the_peer` |
| M | a round nobody answered opens the gate | `fresh_start_gives_sequence_zero_once_a_round_has_ended_unanswered`, `a_round_falls_back_on_up_to_six_peers_and_is_begun_again`, and two more |
| M | `fresh_start` opens the gate before a round ended | `fresh_start_gives_sequence_zero_once_a_round_has_ended_unanswered` |
| R | `next` may equal the request's bound | `a_page_lies_above_the_bound_of_its_request`, `the_messages_of_a_page_are_held_against_each_rule` |
| R | `next` must be above the last publisher | `a_partial_page_without_a_head_is_a_valid_page`, `a_page_a_peer_may_send_passes`, and four more |
| R | a peer whose pages ran out has answered | `a_peer_whose_pages_run_out_has_not_answered`, `a_walk_ends_unanswered_when_its_pages_run_out` |
| R | a round asks beyond `catchup_peers_max` | `a_round_falls_back_on_up_to_six_peers_and_is_begun_again` |
| R | any linked peer is asked from the start | `only_the_nodes_own_selections_are_asked_at_first`, and seven more at the least |
| R | a response is taken from any peer | `a_response_that_answers_no_request_of_its_peer_changes_nothing` |
| R | strikes are kept over an install | `a_struck_peer_is_asked_nothing_more_in_the_epoch` |
| R | what a round said is kept for a topic the node left | `what_a_round_said_of_a_topic_is_forgotten_when_the_node_leaves_it` |
| S | the end of a session is not told to the rounds | `a_peer_whose_session_ended_is_replaced` |
| S | a forged head does not strike | `a_forged_head_severs_the_link_and_strikes_the_peer`, `a_forged_head_is_reported_through_apply` |
| S | a forged head leaves the link | `a_forged_head_severs_the_link_and_strikes_the_peer` |
| S | a refused response does not strike | `a_response_that_is_not_what_a_response_may_be_strikes_its_peer`, and three more |
| S | a head is forwarded back to the peer that sent it | `a_head_is_accepted_and_sent_on_as_a_message_of_the_peer_that_answered` |
| R | an unanswered round ends at once | `a_node_without_a_link_is_told_once_that_nobody_was_asked`, and three more |
| R | the round after an answered one asks three | `an_answered_round_is_followed_by_one_that_asks_one_peer` |
| S | the cursor does not follow the head a round found | `a_cursor_that_is_behind_follows_the_head_a_round_finds`, `a_message_above_the_nodes_last_blocks_until_the_round_has_ended` |
| S | an unauthorised head ends the response like a forged one | `an_unauthorised_head_is_dropped_and_its_peer_is_not_held_to_it` |
| R | a walk does not come round | `a_walk_hands_over_every_head_a_peer_serves`, and seven more at the least |
| R | a walk that came round does not end where it began | `the_first_page_begins_just_below_the_nodes_own_key_and_the_walk_comes_round`, `a_node_pages_through_what_a_peer_holds_from_its_own_key_on` |
| R | no request times out | `a_response_that_comes_too_late_answers_nothing`, and five more |
| R | no round follows an unanswered one | `the_next_round_waits_for_a_link`, and two more |
| R | the count of a response is not limited | `the_size_of_a_response_is_checked_before_what_it_holds` |
| R | an empty response may carry messages | `the_status_of_a_response_is_held_against_what_it_carries`, `a_response_that_is_not_what_a_response_may_be_strikes_its_peer` |
| R | a peer has room for any number of requests | `a_round_waits_for_room_at_its_peer` |
| R | a busy peer without a link is asked again | `a_busy_peer_that_lost_its_link_is_not_asked_again` |
| S | the install does not bring the recovery's clock up | `only_the_nodes_own_selections_are_asked_at_first` |
| R | the bytes of a response are not limited | `the_size_of_a_response_is_checked_before_what_it_holds` |
| R | a message of another topic passes | `the_messages_of_a_page_are_held_against_each_rule`, and two more |
| S | a response in no epoch is "unsolicited" | `a_node_in_no_epoch_asks_nobody` |

The run listed the first eight lines of what failed, so "at the least"
stands where a change failed more. One change passed every test when it
was first made, the last but three in the table (the clock at an
install): `only_the_nodes_own_selections_are_asked_at_first` was given a
second install that a tick brings, and fails with the change now. The
tests of room at a peer and of the busy peer without a link were added
while these runs were made, each with the change it fails.

**Not held by a test**: that a held head is not written to the
operator's log (logs are no test surface), and the `Err` returns of
`take_catch_up_response` for a state whose recovery state is gone
between two lines of one transition, which cannot happen. Since the
review, three more. That an install which leaves the node in no epoch
begins no round: the next tick lets every round go
(`a_node_whose_epoch_ended_waits_for_no_answer` holds that), and a
response in between is refused for the epoch, so nothing outside the
state can tell. That a forged head of a peer without a link is not
reported: a response of such a peer is not looked at, so the line cannot
be reached. And the three records the rounds write to the operator's
log (W33-18).

**Counts**: 2,046 tests in the library where 1,988 were: 58 added (44 in
`cip_catch_up.rs`, 11 in `requester.rs`, 3 in `selection.rs`). The six
pin tests pass with their recorded digests.

### W33-15 — the review of the package

The review made eighteen findings (`analysis.md`, addendum 31, F186 to
F203): two blockers, six major, ten minor. All are confirmed. What
changed in what a node does, each with the entry that has it:

- A busy peer is asked again two ticks later and not one (W33-5; F186,
  F201).
- `Busy` is counted in a row and not over a round (W33-5; F187, F198),
  and a peer that only said `Busy` was not asked (W33-5; F192).
- The request for the second stretch of a walk is not a further page
  (W33-6; F188).
- A round that turned to no peer is begun again when a peer is there
  (W33-10; F189).
- A response is taken only from a peer the node holds a link with, and a
  severed link is reported only where one was held (W33-9; F203, F190).
- A round opens the gate when it has *sufficed*, which is narrower than
  "a peer answered" beside a peer that was never heard, and earlier than
  the round's end beside a peer that was heard and walks on (W33-11;
  F199, F200, F202).
- The rounds write to the operator's log (W33-18; F196).

**Tests first, this time.** The tests of these changes were written
before the code was changed and run against the code as the review found
it. Ten failed, each for the defect it holds: the tick of the `Busy`, the
walk longer than an allowance, the second stretch, the round that asked
nobody, the peer whose link is gone, the peers that only say `Busy`, one
answer and two answers beside a peer never heard, the peer that showed
its first page, and the keys the node signs with. Eight hold behaviour
that was right and that no test held (F191, F193, F194); W33-19 has the
single change each fails under. Two of the eight did fail in that first
run, for other reasons than their own: one for the length of the wait,
which the fix changed, and one for an expectation of the test that was
wrong and was corrected.

### W33-16 — what is put to the owner

- **Whether the package is taken though its tests came after its code**
  (W33-14; ADR 0059, Consequences).
- **A peer given up as busy is not counted as asked** (W33-5). The
  design's sentence, applied to a peer the implementation gives up. A
  round among busy peers tells its application `asked: 0`. The other
  reading, the first form's, bounds a round at six peers whatever they
  say. *Since the check (W33-20)*: such a peer is one of the peers a
  round turned to, of which there are twelve at most; before that a
  round among busy peers turned to every linked peer.
- **What still opens the gate without the node having seen its head**
  (W33-11). *As the review's fixes left it*: with `catchup_peers` answers
  the rule of the peer that was never heard was not asked, and an
  adversary that held three links with a node, and kept every peer the
  round turned to before them busy, opened the gate with three empty
  answers. *Since the check (W33-20)* it does not: the node's own
  selections have to stand behind a round. What is left is the question
  for WP32 and DESIGN 14.8: "own selections first" asks exactly the peers
  that serve the node from the half of their allowance that the peers
  they admitted share, and that others can draw down. The half that is
  reserved is for the other direction. An adversary that draws it down
  keeps a node without a record from numbering for as long as it does.
- **A silent peer can keep a node from numbering** (ADR 0059,
  Consequences): a node that holds links with fewer than `catchup_peers`
  answering peers beside one that holds its link and says nothing ends
  every round without having sufficed. The price of the rule above; a
  node with more links replaces the silent peer. *Since the check*: a
  silent peer the node selected itself does so whatever the others
  answer, in every round that turns to it (W33-21).
- **What bounds a topic a node can be answered on** (W33-6): the serving
  allowance of its peers, in bytes. The figures are in the setting's
  documentation. ADR 0059 names a reading of the gate that would not
  depend on it: to let a round suffice on what peers showed of the
  node's own streams, without one complete walk.

### W33-17 — what the review asked for and was not built

- **A page at every key the node signs with, before the walk** (F202).
  *Built since the check (W33-20)*, without the second kind of pending
  request this entry said it needed: the pages are asked one after the
  other by the walk's own request, before the walk. As the review's
  fixes left it, a node with further keys on a large topic waited until
  the walks had reached them, and a peer that walked slowly held its
  gate that long: 2,314 ticks in the check's measurement, which this
  entry did not give.
- **A deadline for a peer's first page.** A peer can hold back its first
  page for the nine requests a busy peer is allowed, each answered at
  the last moment: some hundred ticks under the defaults, where the
  review measured forty minutes for the walk. Then it is given up and
  replaced. Not shortened further: an honest peer under load is busy
  for as long. For a node with further keys it is as long for each of
  the pages asked ahead.
- **The exclusion of a peer that timed out** stays WP34's (W33-7).

### W33-18 — the operator's log

Three records at info level, under the target of the node's other
records, none read by a test (F196):

- `catch_up_peer_given_up`, with the peer, the topic and why:
  `timed_out`, `stayed_busy`, `pages_ran_out`, `session_ended`,
  `link_gone`, `response_refused`; since the check, `walk_too_long`.
- `peer_struck`, with the peer, the topic and the rule its response
  broke (`carries_messages`, `next_misplaced`, `too_many_heads`,
  `too_many_bytes`, `other_topic`, `not_ascending`, `bad_group`,
  `next_behind`) or `invalid_signature`. The rule was computed and
  thrown away before.
- `own_stream_followed`, with the stream and the sequence numbers the
  node's place moved from and to. Nothing else tells that it moved.

The requester stays without a log of its own: it holds what a round
gave up (`Requester::take_lapses`) and the state's transition writes it,
with the node's identity, as it writes every other record.

### W33-19 — the tests of the review, and what was shown to fail

Eighteen tests added to `cip_catch_up.rs`, and eleven changed, seven
there and four in `requester.rs`, for the wait of two ticks, the page
that is not counted, the keys a round is handed and what a look at a
round returns.

**Single changes, each made in the checkout, run against the tests of
`cip_catch_up`, `requester`, `cip_publish` and `cip_recovery`, and
undone.** `R` is `src/recovery/requester.rs`, `S` is
`src/state/recovery.rs`, `M` is `src/recovery/mod.rs`. The first nine
are the changes the review named as passing every test.

| File | Change | Tests that fail |
|---|---|---|
| M | a stream with a cursor waits for the gate too | `a_known_cursor_is_used_while_the_gate_of_its_topic_is_closed` |
| R | a peer given up as busy is counted as asked | `peers_that_only_say_busy_are_not_counted_as_asked`, `one_answer_does_not_open_the_gate_beside_a_peer_that_was_never_heard` |
| R | a round ends at its first answer | `a_round_goes_on_until_three_peers_answered`, and one more |
| S | the cursor follows the heads after a round that did not suffice | `a_cursor_that_is_behind_stays_blocked_after_a_round_nobody_answered` |
| M | the cursors of every topic follow | `a_round_on_one_topic_does_not_move_a_cursor_on_another` |
| S | a node in no epoch keeps its requests | `a_node_whose_epoch_ended_waits_for_no_answer` |
| R | a struck peer is somebody left to ask | `a_round_does_not_wait_for_a_struck_peer` |
| R | a busy peer is asked again whatever is pending at it | `a_busy_peer_is_asked_again_only_when_it_has_room` |
| R | the round after an answered one asks the node's own selections first | `the_round_after_an_answered_one_asks_whom_the_secret_names` |
| R | the wait is one tick more than the cost, not two | `a_busy_peer_is_asked_again_when_the_tick_of_its_busy_has_passed`, and eleven more |
| R | a page does not begin the count of `Busy` anew | `a_walk_larger_than_a_peers_allowance_ends_answered` |
| R | the request for the second stretch is a further page | `the_second_stretch_of_a_walk_is_not_a_further_page`, `a_peer_whose_pages_run_out_has_not_answered` |
| R | a round that asked nobody is waited out | `a_round_that_asked_nobody_is_begun_again_when_a_link_is_there` |
| S | a response is taken from a peer without a link | `a_response_of_a_peer_whose_link_is_gone_is_not_taken` |
| R | an answer suffices beside a peer that was never heard | `one_answer_does_not_open_the_gate_beside_a_peer_that_was_never_heard`, `two_answers_do_not_open_the_gate_beside_a_peer_that_was_never_heard`, and two more |
| R | a round suffices only when nothing of it is open | `a_peer_that_showed_its_first_page_does_not_hold_the_gate`, and one more |
| R | an answer suffices while somebody is left to ask | `a_round_goes_on_until_three_peers_answered` |
| R | a peer is heard with its first page, whatever keys the node signs with | `a_peer_is_heard_when_its_pages_have_passed_every_key_the_node_signs_with` |
| R | a page has passed every key below its end | the same |
| R | a page has not passed the key it ends at | the same |
| R | a peer given up as busy counts against `catchup_peers_max` | `peers_that_only_say_busy_are_not_counted_as_asked` |
| S | the cursor does not follow when a response makes a round suffice | `a_cursor_that_is_behind_follows_the_head_a_round_finds`, `a_message_above_the_nodes_last_blocks_until_the_round_has_ended` |
| R | a `Busy` is said of its own request alone | `a_busy_is_read_as_said_of_every_request_pending_at_the_peer` |

One change passed every test and cannot do otherwise: a forged head
reported though no link was held. The line is behind the check of the
link (W33-14, "Not held by a test").

**Not held by a test**, beside what W33-14 names: that the cursor
follows the heads when it is a tick, and not a response, that makes a
round suffice. That takes a link of a peer the round had yet to ask to
go between a response and the next tick while a head lies above the
node's cursor; the two paths call one function.

**Counts**: 2,064 tests in the library where 2,046 were: the eighteen
of `cip_catch_up.rs`. The six pin tests pass with their recorded
digests.

### W33-20 — the check of the review's fixes

The check of the fixes (`analysis.md`, addendum 32, F204 to F210) found
two of the review's findings resolved in part and five things the fixes
had left or brought in. All seven are confirmed and none is rejected.
What changed in what a node does:

- **The node's own selections stand behind a round that suffices**
  (W33-21; F205). Every peer the round turned to that the node selected
  itself was heard, and one such peer at the least; then the rule of the
  review, `catchup_peers` answers or one answer and nobody left unheard.
  The answers of peers the node did not select open the gate neither
  beside a selected peer that was kept busy or silent, however many they
  are, nor alone.
- **A page is asked ahead at every further key the node signs with**
  (F204). A walk that begins below the node's own key is preceded by a
  page just below each publisher key the node was given, one after the
  other in the order of the keys, by the same request a walk has
  pending: no second kind of request. A peer is heard after as many
  pages as the node has keys. Measured by a test in which one of three
  peers answers each request nine ticks late with pages that say nothing:
  the gate of a node with two keys opens at the nineteenth tick, where
  the check measured 2,314.
- **A walk has a time** (F206): `request_timeout_ticks`, and the wait
  for a busy peer and a tick for each request a walk may be made of,
  from the first request to its peer. 784 ticks under the defaults; the
  check measured 24,930 for a peer that said `Busy` eight times before
  each of 257 pages. The count of `Busy` still begins anew with every
  page (W33-5), which a long walk needs.
- **A round turns to twice `catchup_peers_max` peers at most** (F207),
  those it gave up as busy among them.
- **The wait for a busy peer is two ticks at the least** (F209), also
  under a `request_timeout_ticks` of one.
- **The documentation** of `fresh_start`, `PublishBlocked::CatchUpPending`,
  `AppNotification::CatchUpCompleted`, `Recovery::next_publication` and
  the local publish path says that a round can end with answers and
  without having sufficed, and that `fresh_start` is read then (F208).
- **The test that could not fail is gone** (F210):
  `a_known_cursor_does_not_wait_for_a_round`. The test that does its
  work is `a_known_cursor_is_used_while_the_gate_of_its_topic_is_closed`.

**Not measured again**: the check's figures for the code as it was
(2,314, 24,930 and 24,931 ticks). What was reproduced before anything
was changed is each mechanism, by the tests below.

**A wrong figure in a commit message.** The commit of the code
(`f4d622f`) says that ten of its fourteen tests were seen to fail
against the code as it was. It was six; W33-22 has which. A commit is
not rewritten here, so the figure stands corrected in this entry.

### W33-21 — what the check's fixes put to the owner

- **The rule of the node's own selections is narrower than DESIGN
  14.6**, which opens the gate when "at least one peer" answered. Two
  prices. A peer the node selected itself that holds its link and never
  answers keeps every round that turns to it from sufficing, whatever
  the others answer; a round turns to three of the node's selections
  from where the secret names, so a node with many selections passes
  such a peer by in some rounds, and a node with three or fewer does
  not. And a node none of whose selections holds a link does not number
  without `fresh_start`, though peers it admitted answer. The check
  named a smaller change, never to put a peer the node did not select in
  the place of a busy selected one; it leaves a node whose picks are
  busy without anyone to ask for the heads of others, and it does not
  reach the node whose picks hold no link, which the check reproduced
  with one link and no allowance drawn down.
- **The time of a walk is derived, and reckoned from the node's own
  settings.** A peer whose allowance regains less than the node's, or is
  drawn on by others, hands over fewer than a page in three ticks, and
  is cut if its walk is near the longest a node asks for; what it sent
  is taken. A higher `catchup_max_pages` gives every walk more time. A
  walk has about thirteen minutes under the defaults, and a round in
  which every peer is cut and replaced twice that. That is long: the
  gate does not wait for it; the end of the round, what the application
  is told and the round that follows do.
- **Twice `catchup_peers_max`** for the peers a round turns to is the
  implementer's number.
- **The pages asked ahead cost a page each**, at every peer of every
  round that begins below the node's own key, and the walk brings their
  heads again. A node with many publisher keys on a topic with large
  heads spends its allowance at its peers on them; the exchange has no
  request for one stream's head.
- **`CatchUpCompleted` does not say whether its round sufficed.** An
  application sees answers and a refused publication. The documentation
  says so now; a field would be a change to a type of DESIGN 14.10.
- **A peer can still hold back a page that makes it heard** for the nine
  requests a busy peer is allowed, some hundred ticks for each key of
  the node (W33-17).

### W33-22 — the tests of the check, and what was shown to fail

Fourteen tests added: eight in `cip_catch_up.rs`, where one more took
the place of `a_peer_is_heard_when_its_pages_have_passed_every_key_the_node_signs_with`
and one was removed (F210), and six in `requester.rs`. One assertion of
`the_wait_for_a_busy_peer_follows_the_refill` reads two where it read
one, and `a_walk_hands_over_every_head_a_peer_serves` follows the page
asked ahead.

**Written before the code was changed, and seen to fail against it**,
each for the defect it holds, six:
`enough_answers_do_not_open_the_gate_beside_a_selected_peer_that_was_never_heard`
and `the_answers_of_peers_the_node_did_not_select_do_not_open_the_gate`
(the gate read `Answered`, as the check found through `apply`),
`a_page_is_asked_at_every_key_the_node_signs_with_before_the_walk`,
`a_round_turns_to_twice_as_many_peers_as_it_may_ask_and_to_no_more`,
`the_wait_for_a_busy_peer_is_two_ticks_under_the_shortest_timeout`, and
`a_walk_that_takes_too_long_is_cut`. The last failed in a first form
that ran for 800 slots, more than the fixture's epoch has; the form that
stands has a walk of thirty pages and was written after the change.
`fresh_start_opens_the_gate_after_a_round_that_was_answered_and_did_not_suffice`
holds behaviour that was there and that no test held. The other seven
were written after the change. Each of the fourteen fails under a single
change below.

**Single changes, each made in the checkout, run against the tests of
`cip_catch_up`, `requester`, `cip_publish` and `cip_recovery`, and
undone.** All are in `src/recovery/requester.rs`.

| Change | Tests that fail |
|---|---|
| no walk is cut | `a_walk_that_takes_too_long_is_cut` |
| the node's selections always stand behind a round | `enough_answers_do_not_open_the_gate_beside_a_selected_peer_that_was_never_heard`, `the_answer_of_one_selected_peer_does_not_stand_for_another_that_was_never_heard`, `the_answers_of_peers_the_node_did_not_select_do_not_open_the_gate` |
| enough answers waive the selections | the same three |
| no selected peer need be heard | `the_answers_of_peers_the_node_did_not_select_do_not_open_the_gate` |
| one selected peer heard is enough | `the_answer_of_one_selected_peer_does_not_stand_for_another_that_was_never_heard` |
| every peer counts as selected | `the_answers_of_peers_the_node_did_not_select_do_not_open_the_gate` |
| a round that asks one peer is held to the selections | `the_round_after_an_answered_one_asks_whom_the_secret_names` |
| a round asks beyond twice `catchup_peers_max` | `a_round_turns_to_twice_as_many_peers_as_it_may_ask_and_to_no_more` |
| somebody is left to ask beyond twice `catchup_peers_max` | the same |
| no page is asked ahead | `a_page_is_asked_at_every_key_the_node_signs_with_before_the_walk`, `a_peer_that_answers_late_holds_the_gate_of_a_node_with_two_keys_for_two_pages`, and three more |
| a page is asked ahead at a key another page has passed | `a_page_ahead_is_not_asked_at_a_key_another_page_has_passed` |
| the walk after the pages ahead begins at the lowest key | `a_page_is_asked_at_every_key_the_node_signs_with_before_the_walk`, and two more |
| the time of a walk leaves out the pages ahead | `a_walk_has_the_time_of_the_requests_it_may_be_made_of` |
| the wait is capped at the timeout alone | `the_wait_for_a_busy_peer_is_two_ticks_under_the_shortest_timeout`, `the_wait_for_a_busy_peer_follows_the_refill` |
| a peer is heard with any page | `a_walk_from_the_lowest_key_is_heard_when_it_has_passed_every_key`, `a_key_without_a_page_ahead_is_passed_when_the_walk_comes_to_it`, and one more |
| a page has passed every key below its end | `a_key_without_a_page_ahead_is_passed_when_the_walk_comes_to_it` |
| a page has not passed the key it ends at | `a_walk_from_the_lowest_key_is_heard_when_it_has_passed_every_key`, and two more |
| a page does not begin the count of `Busy` anew | `a_walk_larger_than_a_peers_allowance_ends_answered`, `a_walk_that_takes_too_long_is_cut` |
| a round that ended with answers and without having sufficed leaves the gate as it was | `fresh_start_opens_the_gate_after_a_round_that_was_answered_and_did_not_suffice`, and three more |

The three of W33-19 that
`a_peer_is_heard_when_its_pages_have_passed_every_key_the_node_signs_with`
failed under are the three before the last two here, with the tests
that hold them now.

**Counts**: 2,077 tests in the library where 2,064 were: fourteen added
and one removed. The six pin tests pass with their recorded digests.

## WP34 — Range recovery

The package has no record of its own: ADR 0059 is amended for what was
built ("Range recovery (built by WP34)", five consequences, eight
alternatives), and this section has what was built where the design
documents differ from one another, are silent, or could not be built as
written, and what the package changed outside the files the plan lists.
It takes up what the notes in `tasks.md` left for it (from WP21, WP33,
the two reviews of WP33 and the review of WP31). The review of the
package changed four things the entries below describe: the order of the
ranges (W34-3), the peer asked after progress (W34-4), the range that
has nobody to ask (W34-5) and what a look reads (W34-2, W34-13). Each
entry says what is built now and marks what the review changed; W34-17
has the review, and W34-18 its tests. The check of the review's fixes
changed two more: the peer that brings parts at once (W34-4) and the
pass that ends with every linked peer asked (W34-5). W34-19 has the
check, and W34-20 its tests. The review of that check changed the first
of them again: a range has its own record of the peers it was asked of,
and a row of parts is longer after a request that came back late
(W34-4). W34-21 has that review, and W34-22 its tests. The check of
that review's fixes, "the second check" in the entries below, found
both incomplete and changed them once more: a
whole answer of the peer asked first leaves its rows as long as they
had become, and a peer that lacks nothing but room is asked over its
limit of requests where the range would otherwise be asked of another
peer a second time (W34-4). W34-23 has that check, and W34-24 its tests.

### W34-1 — where it was built

- **Plan**: `src/recovery/requester.rs`, `src/state/recovery.rs`,
  `src/state/tests/cip_recovery.rs`.
- **Built** in the first two, and in seven files more:
  `src/recovery/tracker.rs` (W34-13); `src/recovery/mod.rs`, which hands
  on what the state's transitions read of the requester;
  `src/recovery/config.rs`, in the documentation of five settings only;
  `src/state.rs`, where `Effect::Misbehaved` has a third meaning and
  `Effect::is_response_violation` tells it apart (W34-9);
  `src/state/drop_cause.rs`, which says which cause tags that meaning;
  `src/node.rs`, where the executor has an arm for it; and
  `src/state/link.rs`, in the documentation of the session-loss handler,
  which called `on_peer_disconnected` already (the note from WP21 is met
  by WP33's call and this package's `Requester::ranges_gone` behind it).
- **Tests**: `src/state/tests/cip_range_recovery.rs` (new, 40 tests)
  and not `cip_recovery.rs`, which holds the tracker's behaviour through
  `apply` and whose fixtures the new file uses; the tests of
  `requester.rs` (17 more), of `tracker.rs` (3 more) and of
  `drop_cause.rs` (1 more). W34-14 has what changed in the tests of
  other packages, and W34-18 what the review added.

### W34-2 — what the node is doing about a range is kept by the requester

- **Design** (appendix D 2.5): `MissingRange` carries `attempt`, `asked`,
  `hint` and `reported`.
- **Built**: the track has none of them (W31-5). The requester keeps a
  record for each range it asks for, by stream and first sequence
  number (`Hunt`: the peers asked, the pass, the count of `Busy`,
  whether the application was told, the peer to ask first, the request
  pending or the rest). At every look the records are brought in line
  with the tracks (`Requester::survey`): a range that is still there, or
  a part of one that a message split, keeps the record of the range
  that held its first sequence number; a range that is new gets a new
  one; the record of a range that is gone is let go, and with it the
  request that was pending for that range alone. *Since the review
  (W34-17; F222)* a look brings in line the records of the streams whose
  missing ranges changed since the last look, and of no other
  (`Tracks::take_changed`, W34-13); the record of the lowest part of a
  range is moved and not copied.
- **Why**: a track is what the acceptance point reads and what WP35
  persists. Whom the node asked in this epoch is neither, and is let go
  at every install.
- **What follows**: the answer to a request whose range was filled by
  what a link brought, or set aside because its publisher lost its
  standing, answers nothing and is dropped as `unsolicited_response`
  (W34-8).
  `a_part_of_a_range_keeps_what_was_known_of_the_range`,
  `a_request_for_a_range_that_is_gone_is_pending_no_longer`,
  `a_range_of_a_publisher_that_lost_its_standing_is_not_asked_for`,
  `a_range_revealed_beside_one_that_is_being_asked_for_is_a_range_of_its_own`.
- **Bounds**: the records are as many as the tracks have ranges. The
  exclusions and the waits for busy peers are by peer and are let go at
  every install; the hints are bounded per stream (W34-4). The node
  looks at every tick and after every range response that answers a
  pending request; a response that answers none is dropped before it
  (`Requester::awaits_range`).
- **What a look costs** (*since the review*; F222). As first built a
  look read the track of every stream with a missing range, copied every
  record and sorted every range that was due, twice for each response.
  Built now: a look reads the tracks that changed; it turns to one
  stream for each request it makes and to `LOOK_SPAN` (32) streams more
  at the most, and comes to the others at the looks that follow (W34-3);
  the ranges whose rest is over are found by their time
  (`Requester::wake`), and whether a stream's allowance covers a message
  is asked for the streams a look turns to. Two things go through more,
  once each: an epoch install goes through every range, and a review of
  the publishers' standing, which reads every track as it did, names
  every stream with a missing range as changed.
  `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each`,
  `the_streams_whose_missing_ranges_changed_are_named_once`.
- **What the bound on a look costs** (*since the check*, W34-19; F302:
  the entry and the module's documentation said that the looks that
  follow come to every stream, and not at what price). A stream that
  waits and cannot be asked about takes its turn all the same, and a
  look turns to thirty-two of them and stops. So a stream that can be
  asked about waits one look for every thirty-two streams before it
  that cannot: behind `n` of them it is reached at look `n / 32 + 1`.
  The first look behind 31, the 32nd behind 1,000, and the 2,049th
  behind 65,536, which is as many streams as a topic may have under
  the defaults (`max_streams_per_topic`). A look is made at every tick
  and after every answer to a range request, so with no request
  pending that is as many ticks, for each request the stream makes.
  Four kinds of stream take a turn they cannot use: one whose
  acceptance allowance covers no recovered message; one for whose
  ranges no peer is free at the tick; one on a topic the node holds no
  link on (W34-5: its ranges are not rested); and one whose linked
  peers were all asked while the links of the epoch form (W34-5). A
  stream whose ranges all rest is not in the line. The first kind is
  the one a publisher can hold a stream in for as long as it likes, by
  publishing at the rate of its allowance beside a gap; what limits
  their number is the registration of a key and
  `max_streams_per_topic`. Put to the owner (W34-15, item 12).
  `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two`,
  which *since the review of the check* (W34-21; F312) counts the
  looks behind 65,536 streams too, where it restated the figure from
  two constants.
- **A look comes to every stream that waits** (*since the check*; F304,
  found while F301 was fixed). A look ended when as many turns in a row
  had brought no request as streams were in the line. A stream whose
  ranges all went to rest at its turn left the line and was counted
  all the same, so the look stopped before the streams behind it: of
  two streams whose passes ended at one tick the second was ended a
  look later, and of `n` about half at each look. Built now: a stream
  that left the line is not counted in that row. The bound of
  thirty-two turns in vain for a look holds as before: such a stream's
  turn brought no request, and is counted among those. No test held
  that until the review of the check (W34-21; F309): of forty streams
  whose passes end at one tick, the look of that tick ends thirty-two
  and the next the other eight.
  `a_look_comes_to_the_stream_behind_one_whose_range_went_to_rest`,
  `a_look_ends_the_passes_of_thirty_two_streams_and_the_next_look_the_rest`.

### W34-3 — the order of the ranges, and when the node looks at them

- **Design**: DESIGN 14.7 says "in order of age". The appendix's
  scheduler (3.6) walks the streams in the order of their keys and the
  ranges of a stream from the highest down, and stops at the bound on
  the requests.
- **First built**: by age over all streams. A range is given a number
  when the requester first meets it; of two met at one look the higher
  is the older, and a part of a range is as old as the range was. Under
  the appendix's order the ranges of the streams with the highest keys
  wait behind every range of the others for as long as eight requests
  are pending.
- **Built since the review** (W34-17; F224): **the streams take turns,
  and age orders the ranges of one stream.** A turn is one request. The
  stream whose turn came longest ago is the next; a stream the node
  begins to ask about comes after those that wait; a stream that cannot
  be asked about when its turn comes (its allowance covers no message,
  or no peer is free for any of its ranges) has had it. Within a stream
  the range known longest comes first, and a range whose pass ended
  without a message of it is from then on the youngest of its stream.
  An epoch install keeps the ages and the turns.
- **Why, against DESIGN 14.7**: by age over all streams a range nobody
  can fill is older, after its rest, than everything that went missing
  since. Registered keys on an open topic make such ranges at will, by
  publishing every other sequence number; the review's node did not ask
  for a later gap of an honest stream once in 188 ticks beside 1,280 of
  them. With the turns one stream takes one request in as many as there
  are streams that wait, whatever it has missing. DESIGN 17 lists the
  starving of range recovery as met; under 14.7's order it was not. Put
  to the owner (W34-15).
  `the_oldest_range_is_asked_for_first`,
  `of_two_ranges_met_at_one_look_the_higher_is_asked_for_first`,
  `a_gap_on_a_stream_of_its_own_is_not_kept_waiting_by_the_older_gaps_of_other_streams`,
  `a_new_stream_waits_for_one_turn_of_each_stream_and_not_for_every_older_range`,
  `a_range_whose_pass_ended_goes_behind_the_other_ranges_of_its_stream`.
- **When**: at every tick, after the gaps that are due were declared and
  the rounds moved on, and after every range response that was taken
  (`pursue_ranges`). Not from the acceptance point: a delivery that
  reveals a gap sends nothing, and a gap declared at once is asked for at
  the next tick.

### W34-4 — whom the node asks

- **The hint** (DESIGN 14.7: "asked first, once"). The acceptance point
  tells the requester which peer delivered the message that revealed a
  range (`Requester::hint`), for a message a link or a peer's answer
  brought, and not for one the node published. The hint waits until the
  range is declared. An answer of that peer that brings nothing ends it,
  and so does an epoch install; a hinted peer that holds no link, or
  that cannot be asked at the tick, is passed over. A stream keeps
  `max_gaps_per_stream` hints at the most, those of the highest ranges,
  and a hint for a range that is not missing is let go when the stream
  is next looked at. *Since the review* (F213) an epoch install ends the
  hints that wait for a range to be declared as well; as first built
  they went on to the range in the new epoch.
  `the_peer_that_revealed_a_gap_is_asked_first_and_once`,
  `the_peer_that_brought_a_message_above_the_head_is_asked_first`,
  `a_hint_waits_for_its_gap_to_be_declared`,
  `a_stream_keeps_as_many_hints_as_it_tracks_ranges`,
  `an_epoch_install_lets_go_of_the_hint_for_a_gap_that_is_not_declared`.
- **After progress** the appendix says "the same peer may be asked
  again". First built as a preference without a bound: the peer whose
  answer brought a message was asked for what was left, until an answer
  of it brought nothing. A peer that answered each request at the last
  moment with one message was then the only peer asked for the range:
  one position in nine ticks under the defaults, 9,200 ticks for a
  range of 1,024, with no strike and nothing told (F212, F223). **Built
  since the review**: the peer is preferred only if its answer came
  within a tick of the request (`PROMPT_TICKS`) or its run was every
  sequence number asked for (a `Complete` response). Otherwise the turn
  passes. The preference is not dropped: with the turns alone every
  slow peer would have its share of each chunk. The review's rule read
  "or its run reached the first sequence number of the request"; a peer
  that answers late with the lowest message alone meets that, and kept
  a range of thirty positions for the sixty ticks of a test, so a run
  has to be all that was asked. What a node serves is a run from the
  highest position it holds downwards (`serve_range`), so a part of a
  request is either all the peer holds of it or all its allowance
  covered, and only the second is a reason to ask it again, which its
  being prompt stands for.
  `a_range_is_asked_for_in_chunks_of_64_from_its_highest_positions`,
  `the_peer_that_brought_a_message_is_asked_for_what_is_left`,
  `a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first`,
  `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others`,
  `a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either`,
  `a_slow_peer_that_brings_all_that_was_asked_is_asked_for_the_rest`.
- **Parts in a row** (*since the check of the review's fixes*, W34-19;
  F300). The rule above left a peer preferred after every answer that
  came within a tick of its request, with no bound. A linked peer that
  answered each request a tick later with one message was the only
  peer asked for the range, at one position for each tick: the check
  measured a range of 150 positions filled at slot 151 by that peer
  alone, beside two peers that held all of it and were asked nothing.
  **Built now**: after two answers in a row that each brought a part
  of what was asked (`PART_ANSWERS`, `Hunt::parts`), the next request
  for the range goes by the turns, to another peer than the one that
  brought them (`Requester::whom`). If that peer brings nothing, the
  first is asked again, twice, and then the peer the turns come to
  next. If it brings a part at once, it is the one asked first from
  then on, and has two answers in its turn. An answer that brings all
  that was asked ends a row. While no other peer can be asked at the
  tick, the first is asked on, and the first look at which another can
  be asked asks that one. So of the requests for a range one in three
  at the least goes by the turns. **Why two and not one**: a part is
  what an honest peer sends where its response ended for its size or
  where it holds no more, and a second part can be what it holds below
  a gap of its own; with one, every other request would leave the peer
  that is filling the range. **The price**: beside an honest peer all
  of whose answers are parts, because the messages are large, every
  third request for the range goes to another peer, which is asked for
  the rest if it brings a message. *What that costs was not said, and
  the review of the check measured it* (W34-21; F305): the entry
  after this one.
  `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`,
  `a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too`,
  `a_peer_that_drips_a_range_out_has_it_for_two_slots_for_each_other_peer`,
  `after_two_parts_in_a_row_of_one_peer_the_turn_passes_for_one_request`,
  `the_peer_the_turn_passed_to_is_asked_for_the_rest_if_it_brings_a_message`,
  `an_answer_that_brings_all_that_was_asked_ends_a_row_of_parts`,
  `a_peer_that_brings_parts_is_asked_on_while_nobody_else_can_be`.
- **A request after a row that comes back late** (*since the review of
  the check*, W34-21; F305). A range has one request at a time, so
  while the request after a row is pending the peer that brings the
  parts is not asked. Beside peers that do not answer, that request
  ran out every time: an honest peer whose answers were parts lost a
  request's time for every two of its answers, and the time to fill a
  range grew with its length, which it did not before the bound. The
  review measured, through `apply`, six linked peers of which five are
  silent, under the defaults: 150 positions that come eight at a time
  filled at slot 91, after nine requests that ran out, where they were
  filled at the first slot; and under the settings of the package's
  property, sixty-five positions that come one at a time at slot 65,
  where the property's bound is 18. The property did not see it: its
  honest peer never answered in parts. **Built now**: a request after
  a row that ends later than a tick after it was sent
  (`PROMPT_TICKS`), without a message of the range, makes the rows of
  the peer asked first two parts longer (`Hunt::row`): two, four, six.
  Late is a request that ran out, and an answer that came late and
  said that the peer holds nothing, is busy, or brought what the
  stream's allowance did not cover. A request that came back at once
  leaves the row as it was: it cost no time. So does one that went by
  the turns because the peer asked first could not be asked: the range
  would have lost that time whatever the length of a row. One that
  ended with its peer's session is not held to be late, since the
  requester is not told when a session ends. A request to another peer
  that brings a message makes that peer the one asked first, with a row
  of two, and so does every other change of the peer asked first; an
  epoch install begins the rows anew. *Corrected by the second check*
  (W34-23; F315): as this entry was built, an answer of the peer asked
  first that brought all that was asked made its rows two parts long
  as well, which this entry did not say and no test held; the entry
  after this one. So among the first `(n + 1) * (n + 2)` answers of a
  peer that answers in parts, `n` requests at the most are lost to
  peers that answer late: three among nineteen, seventeen among 342,
  and thirty-one among 1,000, of which the exclusion of the peers that
  do not answer leaves twenty (W34-23; F318). Measured
  through `apply` now: the 150 positions are filled at slot 31, after
  three requests that ran out; 150 that come thirty-two at a time at
  slot 11, after one; the sixty-five under the short times at slot 15,
  after seven. **Why two more and not twice as many**, which is what
  the review proposed: the peer that hands a range over a message at
  a time has the longer rows too. Beside `m` peers that answer late it
  brings `m * (m + 1)` messages before the range was asked of them
  all, where twice as long a row each time gives it `2^(m+1) - 2` and
  asks for a bound on the length of a row. An honest peer loses three
  requests in nineteen answers either way, and seventeen against seven
  in 342. **Why only after a late one**: a peer that says at once that
  it holds nothing costs the range no time, and lengthening the row
  for it would give the peer that hands a range over four slots for
  the second of the other peers and six for the third, where it has
  two for each. **The price**: the `m * (m + 1)` above, where it was
  `2 * m`; and an honest peer still loses the time of a request to
  peers that do not answer, less often with every time. Put to the
  owner (W34-15, item 13).
  `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`,
  `every_late_end_without_a_message_lengthens_the_row`,
  `a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer`,
  `an_honest_peer_that_answers_in_parts_loses_few_requests_to_peers_that_do_not_answer`,
  `with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`
  (the honest peer answers in parts in half of its cases),
  `the_honest_peer_is_reached_behind_five_silent_ones`.
- **A whole answer of the peer asked first** (*since the second
  check*, W34-23; F315). The answers of an honest peer are not all
  parts or all whole: a chunk of small messages fits a response and a
  chunk of large ones does not. As the entry above was built
  (`e52083a`), every answer that brought all that was asked made its
  peer the one asked first anew (`Hunt::prefer`), and that set the
  length of a row back to two as well as the count of its parts, for
  the peer that was asked first already like for another. So the bound
  above held for a peer all of whose answers are parts and for no
  other: a peer whose answers were mixed lost a request's time for
  every two parts again, and the time to fill a range grew with its
  length. The check measured, through `apply`, six linked peers of
  which five are silent, a gap declared at once, 1,000 positions, the
  honest peer answering at once: answers of one, one and sixty-four
  messages in turn, filled at slot 161 after sixteen requests that ran
  out; of one, one, one, one and sixty-four, slot 151 after fifteen.
  **Built now**: an answer of the peer asked first that brings all
  that was asked ends the row, so its parts are counted anew, and
  leaves the rows as long as they had become (`Hunt::take`). The
  requests that came back late were lost beside this peer, and it is
  the peer asked first as it was. A whole answer of another peer makes
  that peer the one asked first, with rows of two, as before. So a
  peer whose longest run of parts between two whole answers is `k`
  loses `k / 2` requests, rounded down, whatever the length of the
  range. Measured through `apply` now: the first of the two is filled
  at slot 11 after one request that ran out, the second at slot 21
  after two. **What it gives the peer that hands a range over**:
  nothing. A whole answer is every sequence number a request named,
  sixty-four at once where the range is that long, and a peer that
  sends one has handed the range over at the pace of a peer that holds
  it; the length of its rows changes only with a request that came
  back late, as before.
  `a_whole_answer_of_the_peer_asked_first_leaves_its_rows_as_long_as_they_were`,
  `a_whole_answer_of_another_peer_begins_rows_of_two`,
  `an_answer_that_brings_all_that_was_asked_ends_a_row_of_parts`,
  `an_honest_peer_whose_answers_are_parts_and_whole_ones_loses_few_requests_too`,
  `with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`
  (the honest peer answers with parts and whole answers in turn in
  some of its cases).
- **What is left of it** (*corrected by the check*: this entry said
  that a peer which answers at once with one message "keeps the
  preference and fills one position for each exchange", which was the
  defect of F300 and not a price). A peer that answers within a tick
  with one message has two requests in three for a range until the
  turns have come to a peer that holds it: two ticks for each of the
  other peers that may be asked, and the time each of those takes to
  answer, which is a request's time for one that is silent. Measured
  through `apply`: a range of 150 positions beside two peers that hold
  it is filled at the third slot, after two answers of the one peer;
  beside one peer that holds it, the last the turns come to behind
  four that hold nothing, at the eleventh slot, after ten. *Corrected
  by the review of the check* (W34-21; F308, F313, F306): this entry
  went on to say that the turns are those of the topic, that "each of
  the other peers" holds for a range that is the only one asked for on
  its topic, and that beside others the turn "can pass a peer over and
  come back to it later". That understated it twice. Beside a second
  range of the topic that the same peer hands over in step, the
  request after each row of the first range went to the same peer
  every time, and a peer that held the range was not asked in sixty
  slots; and when a request by the turns is made for another range is
  for a peer that may publish on the topic to arrange, so the bound
  did not hold against the peer it was built against. And "the only
  range on its topic" was not the condition for the other case: a
  peer with as many requests pending as one peer may have, of any
  topic and of the rounds, is passed over when the turn comes to it.
  The first is changed (the entry after the next). The second is as
  it was and is said now: "each of the other peers" means each that
  can be asked when the turn of the range comes. A peer that is kept
  at its limit of requests at those moments is not reached, and the
  range goes on between the peer that brings the parts, with two
  requests in three, and the others. *Changed by the second check*
  (W34-23; F316), which found that this left the defect of F300 in
  place and called it a remainder: a peer that may publish keeps the
  holder of a range at its limit when it likes, and under the defaults
  the range was not filled in sixty slots. A peer that lacks nothing
  but room is asked over its limit now ("A peer without room", below),
  and "each of the other peers" means each that is not struck, did not
  say `Busy` and did not fail to answer. A peer that answers at the last
  moment with all of each request keeps the preference, at sixty-four
  positions for each, as before. And a late peer is asked again when
  the turn comes back to it, which is one request in as many as the
  range has peers that may be asked. Put to the owner (W34-15, items
  10 and 13).
- **The turns** are a cursor per topic over the linked peers in the order
  of their keys, as the appendix has it. A request to a hinted peer does
  not move it. A round's order comes from the node's secret (W33-3); the
  turns do not. *Corrected by the review of the check* (W34-21; F313):
  this entry said that a peer which knows the order "learns which range
  request it will get and nothing it can use, since the run it returns
  is signed and held against the request". What it can use is the
  place of the cursor: every request by the turns for a range of the
  topic moves it, and a peer that may publish can have such requests
  made when it likes, by a gap in a stream of its own, an answer of
  nothing at a moment it chooses, or the message it withheld. While
  what a range was owed rested on the cursor, such a peer could keep
  the requests after the rows of a range away from the peers that
  held it.
- **The turns of a range** (*since the review of the check*, W34-21;
  F308, F313). A range keeps the peers it was asked of
  (`Hunt::turned`), whichever way each was come by. A request by the
  turns goes to the next peer after the cursor of the topic that can
  be asked and is not among them. When every peer that can be asked
  is among them, the request goes to the next after the cursor and
  the record begins anew with it. An answer that brings a message
  does not clear it, as it clears the peers asked in a pass; an epoch
  install does. So the turns of a range come to each peer that can be
  asked before they come to any a second time, wherever the cursor of
  the topic is, and the requests after the rows of a range reach a
  peer that holds it after one request to each of the others at the
  most. The cursor is kept: it says where a request by the turns
  begins, which spreads the requests for many ranges over the peers.
  **A peer that cannot be asked when the turn comes** (F306: it has
  as many requests as one peer may, said `Busy`, or did not answer a
  moment ago) is passed over and is not in the record: once it can be
  asked, the turns of the range come to it before they have come to
  any other peer twice. Until then the turns go round the peers that
  can be asked. The range does not wait for it: it would be idle when
  that peer's answers come, and the streams those answers belong to
  are before it in the line and take the room again (ADR 0059,
  alternatives). *Changed by the second check* (W34-23; F316) for the
  first of the three, the peer that lacks room: the entry after this
  one. **The smaller change the review named**, a place
  among the peers kept by the range, was not taken: it passes over
  for good a peer that has no room when the place comes to it.
  Measured through `apply`: one peer hands over sixty positions of
  each of two streams in step, the peer first in turn holds the one
  and a third peer neither; the range is filled by the fifth slot,
  after one request to the peer that holds it, where it was not
  filled in sixty.
  `a_peer_that_drips_two_ranges_of_a_topic_out_keeps_neither_from_the_peer_that_holds_it`,
  `the_request_after_a_row_comes_to_every_other_peer_whatever_moves_the_turns_of_the_topic`,
  `a_peer_that_said_busy_or_did_not_answer_is_passed_over_until_it_can_be_asked`
  (which holds, for the two kinds of peer that are still passed over,
  what `a_peer_without_room_is_passed_over_and_asked_once_it_has_room`
  held for a peer without room until the second check),
  `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`.
- **A peer without room** (*since the second check*, W34-23; F316).
  Of the three kinds of peer the entry above passes over, two cannot
  be asked on their own word: one said `Busy`, the other did not
  answer. The third has as many requests pending as one peer may
  have, and those are requests for other ranges and of the rounds. A
  peer that may publish on the topic, or that knows a key which may,
  has the node make such requests when it likes: a message of a
  stream of its own that reveals a gap, sent through the peer that
  holds the range, makes that peer the first asked for the gap. Two
  such messages before the answer that ends a row, and the holder has
  no room at the one moment the range is idle; the request after the
  row goes to another peer, the turns begin anew without the holder,
  and the range goes on a message at a time. The check measured,
  through `apply`: four linked peers, the holder first in turn, the
  peer that hands the range over answering a slot later with the
  highest message, two gaps of two other streams revealed through the
  holder in every slot; under the defaults a range of sixty positions
  was not filled in sixty slots, with fifty-eight answers of the one
  peer and no request to the holder, and with a gap declared at once
  and the two messages at the odd slots alone it was not filled
  either, with fifty-nine. Taken again
  here by the test written for it, against the code as the check
  found it: not filled, and no request to the holder, with fifty-nine
  requests to the one peer under the defaults and sixty with a gap
  declared at once. That is a tick for each position, the defect F300
  was raised for. **Built now** (`Requester::whom`,
  `Requester::is_open`): where a request for a range would go to a
  peer the range was asked of already (the turns of the range would
  begin anew, or the peer asked first would be asked beyond its row
  for want of another) and a linked peer that the range was not asked
  of lacks nothing but room, the request goes to that peer, over
  `max_inflight_per_peer`. Such a peer is not struck, did not say
  `Busy` within the wait, is not excluded, and did not say since the
  range last made progress that it holds nothing of it. The request
  is recorded like any other, so the peer is asked so once in a round
  of the turns of a range. A peer that can be asked and has room
  still comes first, and a range that has no peer it could be asked
  of a second time waits for room as before: it is idle when the room
  is there, and takes it in its stream's turn. **Measured through
  `apply` now**: the range is filled at slot 8 under the defaults and
  at slot 7 with a gap declared at once, after one request to each of
  the two peers that hold nothing and one to the holder; without the
  other gaps, at slots 4 and 3. **The rule the check named**, that
  the request after a row is not counted against the limit, is this
  one made narrower and wider. Narrower: a request goes over the
  limit only where every peer with room was asked, so the requests
  after the rows of a range do not all go to the first peer in turn
  whatever it has pending. Wider: it holds for a request by the turns
  of a range that has no peer asked first, which the same lever
  reached (a peer that brings a part late is not asked first, and the
  turns of its range began anew without the holder in the same way).
  **What it costs**: DESIGN 14.7 has "two per peer" without an
  exception, and a peer can now have more requests pending than
  `max_inflight_per_peer`: one more for each range that would
  otherwise be asked of another peer a second time, and
  `max_inflight_total`, eight under the defaults, for all ranges
  together. What a peer serves is bounded by its allowances in bytes
  (W32) and not by a count of requests, and Appendix C 2.8 has a
  requester keep four at the most outstanding at a peer as a
  "should". Put to the owner (W34-15, item 13). **Not built**: a
  place kept at the peer for the range, and keeping the range waiting
  for the room (ADR 0059, alternatives).
  `a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it`,
  `a_holder_with_room_is_asked_after_the_first_row`,
  `a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again`,
  `a_peer_without_room_is_asked_before_the_peer_that_brings_parts_is_asked_on`,
  `the_turns_of_a_range_come_to_a_peer_without_room_before_they_begin_anew`,
  `a_range_that_no_peer_would_be_asked_for_again_waits_for_room`,
  `a_peer_that_holds_nothing_of_a_range_is_not_asked_over_its_limit_again`,
  `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`
  (the holder is kept at its limit in half of its cases).
- **Who may be asked** at a tick: a linked peer that is not struck, was
  not asked for this range since the range last made progress, has fewer
  than `max_inflight_per_peer` requests pending, is not excluded (W34-6)
  and did not say `Busy` within the wait (W34-5). *Since the second
  check* (W34-23; F316) the third of these is not asked of a peer that
  the range would otherwise be passed by for a peer it was asked of
  already ("A peer without room", above).
- **Both kinds of request count at a peer** (the note from WP33 left it
  to this package): a peer that is answering a round's request has room
  for one range request under the defaults. `max_inflight_total` is held
  against the range requests alone (W33-7). The request over the limit
  of the entry above counts at its peer like any other, so that peer
  has no room for the requests of other ranges and of the rounds
  while it is pending.
  `the_requests_of_both_kinds_count_at_a_peer`.

### W34-5 — a pass, its end, and `Busy`

- **Design** (DESIGN 14.7): a pass asks three distinct peers; the pass
  counter is separate from the cumulative set of peers asked and is reset
  when a parked range is retried; a pass without progress is reported
  once and parked for `retry_ticks`. The appendix (R10) rests a range
  for `reask_ticks` when no unasked peer remains and clears the set then.
- **Built** as both say, with two ends of a pass: three peers asked
  (`NoPeerHadIt`, `retry_ticks`); every linked peer that may be asked was
  asked (`NoPeerHadIt`, `reask_ticks`, and all may be asked again after
  it). As first built there was a third: no linked peer that may be
  asked (`NoPeers`, `retry_ticks`).
- **A range is not rested because the node holds no link** (*since the
  review*, W34-17; F211). The tick that installs an epoch lets go of the
  links and looks at the ranges in the same transition, before a link
  of the new epoch has formed. As first built every declared range was
  reported as `NoPeers` there and rested for `retry_ticks` beside the
  new links, against the appendix's R10 ("the new epoch's links are
  tried at once"); under epochs no longer than `retry_ticks` a range
  that met an install was never asked for again, and was given up at
  its horizon. Built now: the range waits, and the first look that
  finds a link asks. The application is told `NoPeers` once, and not
  before `catchup_fallback_ticks + request_timeout_ticks` have passed
  since the install, the time a round gives the links of an epoch
  to form; the gap report shows it from then. An install takes it
  back.
  `a_range_is_asked_for_at_the_first_tick_with_a_link_after_an_install`,
  `a_node_without_a_link_reports_that_it_has_nobody_to_ask`,
  `an_epoch_install_takes_back_that_nobody_could_be_asked`,
  `a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while`.
- **A pass does not end with every linked peer asked while the links
  of the epoch form** (*since the check of the review's fixes*, W34-19;
  F301). Since the review a range is asked for at the first tick with
  a link. The links of an epoch form one after the other, and the pass
  ended when every peer linked at that tick was asked: if whoever
  linked first had nothing, the range rested for `reask_ticks` (1,800
  under the defaults) beside the links that formed a tick later, and
  nothing wakes a resting range when a link becomes active. Built now:
  until `catchup_fallback_ticks + request_timeout_ticks` have passed
  since the install (`AskLimits::forming_ticks`, the time after which
  `NoPeers` is told), a pass does not end because every linked peer
  was asked. The range waits, nobody is told, and the first look that
  finds a link with a peer that was not asked asks it. When that time
  is over and every linked peer was asked, the pass ends as before
  (`NoPeerHadIt`, `reask_ticks`). A pass of `range_peers_per_pass`
  peers ends as before, when the last of them has answered and a
  linked peer is left that was not asked; with three linked peers and
  no more, all asked, the range waits like any other that every linked
  peer was asked for, and its pass ends when a fourth links or the
  time is over. *Until the review of the check* (W34-21; F307, F314)
  only this entry said so: the module's documentation, the
  documentation of `catchup_fallback_ticks` and ADR 0059 said that
  the first look that finds a link with a peer that was not asked
  asks it, which does not hold once `range_peers_per_pass` peers were
  asked. Then the look that finds the new link ends the pass, the
  application is told `NoPeerHadIt` on the word of the three peers
  that linked first, and the new peer is asked `retry_ticks` later,
  sixty under the defaults. The three texts say it now; what a node
  does is as it was (W34-15, item 14). **What an application sees**:
  `NoPeerHadIt` on the
  word of every linked peer, where they are three or fewer, comes at
  the fifteenth tick of an epoch at the earliest under the defaults,
  and not when the last of them has answered. **Not taken**: waking the resting ranges of a
  topic from the handshake's transition, the appendix's
  `on_link_active`, for the reason ADR 0059 gives for the rounds; and
  resting such a range until the links have had their time, which an
  interrupted attempt at this finding had built (W34-19): a peer that
  links at the second tick is then asked at the fifteenth, the
  application is told that no peer had the range on the word of
  whoever linked first, and every range rested so wakes at one tick.
  **The price**: a range that waits so takes its stream's turn at
  every look and has no request to show for it (W34-2), for the
  fifteen ticks at the most. **Left**: a peer whose link forms after
  that time, beside peers that were all asked, is asked when the
  range's rest is over or in the next epoch (W34-15, item 14).
  `a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`
  (the order a running node installs in, the default settings but for
  the grace of a gap),
  `a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`,
  `three_linked_peers_all_asked_do_not_end_a_pass_while_the_links_form`.
- **A range is not rested because nobody can be asked at this tick.**
  The appendix parks when its choice of a peer finds none. With two
  requests at a peer, a node with one linked peer and three missing
  ranges would report the third as held by nobody and leave it for a
  minute. Built: while a peer is left that was not asked for the range,
  the range waits for the next look.
  `at_most_two_requests_are_in_flight_at_one_peer` (the four ranges that
  wait are neither rested nor reported).
- **Told once.** The application is told of the first pass that ends so
  since the range last made progress, with the range as it is then. Later
  passes are not told, whatever their reason. **The gap report** shows
  how the last pass ended (`GapEntry::unrecoverable`,
  `StreamTrack::set_outcome`), is updated by every pass, and is cleared
  when the range makes progress and at an epoch install.
  `three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows`,
  `a_node_without_a_link_reports_that_it_has_nobody_to_ask`,
  `a_range_that_made_progress_is_asked_for_among_all_peers_again`.
- **What counts as asked**: an `Empty` answer; an answer none of whose
  messages was accepted (all held already, or refused for another
  reason than the allowance); a request that ran out; a response the
  node refused. Not: a peer whose session or link ended, and an answer
  the stream's allowance did not cover (W34-11).
- **`Busy`.** The appendix counts a `Busy` as an answer that brought
  nothing. DESIGN 14.6 reads it otherwise for a round, and W33-5 built
  that: said of every request pending at the peer, and no answer.
  **Built the same for a range**: the peer is not counted, it is asked
  for no range until the wait of a round's busy peer is over
  (`AskLimits::busy_wait`, two ticks at the least), and the range goes to
  another peer meanwhile. A `Busy` to a request of either kind ends every
  request of both kinds pending at the peer; those of the rounds are
  sent again as before. More than `BUSY_RETRIES` (8) in a row for one
  range count the last peer as asked; *since the review* (F214) an
  answer of another kind or a failure between them ends the row, where
  the count ran from the range's last progress. Under the appendix's
  rule three peers that are refilling their allowance end a pass, and
  the application is told that no peer had a range nobody was asked
  for.
  `a_busy_peer_is_passed_over_for_the_wait_and_is_not_counted`,
  `a_busy_is_read_as_said_of_every_range_request_pending_at_the_peer`,
  `a_busy_to_a_catch_up_request_ends_the_range_requests_at_the_peer`,
  `a_busy_to_a_range_request_ends_the_catch_up_requests_at_the_peer`,
  `a_peer_that_stays_busy_is_counted_in_the_end`,
  `a_row_of_busy_answers_ends_with_an_answer_of_another_kind`.

### W34-6 — a peer that does not answer in time

- **Design** (DESIGN 14.7): "A timeout excludes the peer from recovery
  requests for a period that doubles from `request_timeout_ticks` up to
  `reask_ticks`; any valid answer from the peer clears it."
- **Built**: by peer, over all topics. The first period is
  `request_timeout_ticks`, each further one twice the last, capped at
  `reask_ticks`. Requests that run out at one tick are one failure. A
  request of either kind that runs out feeds it. A response of the peer
  that passes the structural checks ends it, of either kind and whatever
  its status; so does an epoch install
  (`an_epoch_install_lets_go_of_the_exclusions`).
  `a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it`,
  `a_peer_that_lets_a_catch_up_request_run_out_is_asked_for_no_range_for_a_while`,
  `a_peer_that_does_not_answer_is_left_alone_for_twice_as_long_each_time`.
- **The exclusion keeps a peer out of range requests, and not out of a
  catch-up round** (W33-7 left it to this package). "Recovery requests"
  can be read to include the rounds. A round suffices only if every peer
  it turned to that the node selected itself was heard (W33-20); a round
  that passes a silent selected peer by is no longer held by it, and the
  answers of others would open the gate of the node's numbering beside a
  peer that was kept from answering. The rounds keep their own rule: a
  peer that fails is replaced in the round and asked again in the next.
  `a_peer_excluded_from_range_requests_is_still_asked_for_heads`.
- **A peer whose walk was cut** (`Lapse::WalkedTooLong`) is not excluded
  for it: it answered each request in its time. No test holds this.
- **The peer that let a request for a range run out was asked**, as a
  pass counts it, as the appendix has it.
- **The appendix's second-timeout strike** stays superseded (W33-7).

### W34-7 — the end of a session, and a link that is gone

- **Design** (DESIGN 14.7): `on_peer_disconnected` fails the peer's
  pending requests without extending the exclusion.
- **Built**: the requests for ranges pending at the peer fail with those
  of the rounds (`Requester::peer_gone`). The peer is not excluded, and
  it was not asked as a pass counts it: it said nothing of the range.
  With the link gone the range is asked of another peer at the next tick,
  or waits for a link (W34-5).
  `a_disconnect_fails_pending_requests_without_exclusion`,
  `the_answer_to_a_request_a_disconnect_failed_is_dropped`.
  *Since the review* (F215) the first of them holds "without
  exclusion": its request has a time of four ticks, and the peer is
  asked again at the second tick after its session ended, where an
  excluded peer would not be. As it was written the exclusion and the
  range's rest ended at one tick.
- **A range response of a peer the node no longer holds a link with on
  the topic** is dropped as `not_linked`, like a catch-up response
  (W33-9, as the note from the review of WP33 asked). Its request has
  ended; the peer is neither struck nor counted.
  `a_range_response_of_a_peer_whose_link_is_gone_is_not_taken`,
  `a_peer_whose_link_was_gone_when_it_answered_is_asked_again`.

### W34-8 — a response that answers nothing strikes nobody

- **Design** (DESIGN 14.7): "an unknown or reused request id" is among
  what strikes.
- **Built**: such a response is dropped unread as `unsolicited_response`
  and strikes nobody, as W33-8 has it for a catch-up response and with
  the same argument: an answer that arrives after its request's time is
  one, and an honest peer under load sends it. Range recovery adds a
  second honest case: the answer to a request whose range was filled by
  what a link brought while the request was pending (W34-2). A strike
  costs the node a peer for the epoch.
  `an_answer_that_comes_too_late_is_dropped_and_strikes_nobody`,
  `a_response_that_answers_no_request_of_its_peer_changes_nothing`.
- **For the owner** with W34-15: a peer can send range responses under
  ids the node never gave at the cost of a lookup each; what bounds it is
  the session's flow control, as for any message the node drops.

### W34-9 — a response no response may be, and its report

- **The checks** (`check_run`) are the appendix's V1 to V6 in this order:
  an empty or busy response carries no message; a run of one message at
  the least, at most as many as the request named sequence numbers and
  at most 64, and at most one conflicting message for each; the bytes of
  all of them within `MAX_RESPONSE_BYTES`; every message of the
  request's topic and publisher; the run within the range and its
  sequence numbers ascending by one (with a checked addition); complete
  exactly if the run covers the range; each message naming the one
  before it by the profile's hash; the conflicting messages strictly
  ascending, each beside a message of the run and another content.
  The counts and the bytes are checked before a message is hashed. A
  response that came over a session has passed the counts in the decoder
  already; they are checked again because a response reaches the state
  as a value.
  `each_kind_of_structurally_invalid_response_strikes_and_is_reported`
  (nineteen kinds), the four tables beside `check_run`,
  `the_size_of_a_run_is_checked_before_a_message_is_hashed`,
  `what_a_node_serves_for_a_range_is_a_run_a_peer_may_send`.
- **The strike**: the peer is asked nothing more in the epoch, for heads
  or for a range. The range goes to the next peer; the struck peer was
  asked, as a pass counts it. `a_struck_peer_is_asked_for_no_other_range`.
- **The report** (DESIGN 14.7: "also reported as misbehaviour") is a
  third meaning of `Effect::Misbehaved`, as the note from WP33 said it
  would be: `LinkKind::Relay`, the request's topic, the cause
  `malformed_response`. `Effect::is_response_violation` tells it from a
  severed link and from a handshake violation. The peer keeps its links.
  **A structurally invalid catch-up response is reported the same way
  now**, which changes what WP33 built (W33-8) and three of its tests
  (W34-14).
- **The executor does not hand it to the network.** DESIGN 7.2 maps the
  causes of the handshake's checks 1a and 1c to `report_violation`
  (W21-5) and names no other. The executor writes a warn record,
  `recovery_violation`, with the peer and the topic.
  `the_executor_reports_a_handshake_violation_to_the_network_and_nothing_else`
  has a row for it. Whether the network should be told is put to the
  owner (W34-15).

### W34-10 — the messages of a run

- **Design** (appendix D 3.6): the run ascending, each message followed
  by its sibling from `conflicts`; a message the store holds is skipped;
  a forged signature severs and strikes and ends the response; any other
  failure ends it.
- **The order** (the note from the review of WP31). A stream that tracks
  `max_gaps_per_stream` ranges refuses a message strictly inside a range
  (`GapLimit`, W31-5), so the run for the top chunk of a range would be
  refused from its first message on. Built: the run is taken from its
  highest message down if that one lies at an end of its missing range
  or the lowest does not, and from its lowest up otherwise; each message
  is then at an end when it is taken. A run that lies strictly inside
  the one range such a stream may track is refused whole; the peer
  answered as a peer may and is not struck, and was asked.
  `a_run_into_a_stream_at_its_gap_limit_is_applied_from_an_end_of_its_range`,
  `a_run_inside_the_one_range_of_a_stream_at_its_limit_is_refused_without_a_strike`.
- **A consequence for the application**: the deliveries of a recovered
  run come in descending order of their sequence numbers for the most
  part, each marked late.
- **A refusal does not end the run** unless it is one of three: the
  stream's allowance (W34-11), a publisher that may not publish (what is
  left of the response is of that publisher, W33-9), and a signature that
  does not verify. A message the node holds already is passed over.
- **A forged message**: the link with the peer is severed and reported,
  as on a link, and the peer is struck; what the response brought before
  it stays accepted, and its range has made progress if anything was.
  `a_forged_message_in_a_run_severs_the_link_and_strikes_the_peer`.
- **The second content** at a sequence number goes to the acceptance
  point after the run's message and is delivered as the conflict it is.
  `a_conflicting_message_of_a_run_is_delivered_as_the_second_content`.

### W34-11 — the stream's acceptance allowance

- **The note from the review of WP31**: a recovered message is accepted
  only while half the stream's allowance is left after it (W31-9), and a
  refusal as `RateLimited` "is a reason to ask again later, not a
  strike".
- **Built**: the first such refusal ends the run. If the response
  brought nothing before it, its request ends as `RangeOutcome::Later`:
  the peer is not struck and not counted as asked, no pass moves, and the
  range is asked for again when the allowance covers a message. If it
  brought something, the range has made progress.
- **A stream is not asked about while its allowance would not cover a
  message**: the reserve and one message of the largest payload
  (`ACCEPT_HEAD_RESERVE + ACCEPT_BUCKET_REFILL`). Without this a node
  would ask at once for what it has just refused.
  `a_run_the_allowance_does_not_cover_is_asked_for_again_later`,
  `a_run_is_taken_as_far_as_the_allowance_covers_it`.
- **What is left**: a stream whose publisher sends at the full rate of
  the allowance keeps it below the reserve, and its ranges are not asked
  for while that lasts. The plan's property holds for a stream that is
  not doing so, as the note says.

### W34-12 — what the application is told of a response

- **Design** (appendix D 3.3): inside one response the `Updated` events
  are coalesced, one `GapUpdated` per original `before`, after the
  `Delivered` notifications of the response, "with the fill's
  `ChainStatus`".
- **Built** (`coalesce_updates`): one `GapUpdated` for each range a
  response filled positions of, with the range as it was and what is
  left, placed after every other effect of the response. A response has
  many fills and one status has to stand for them: `Conflict` if a
  parent-hash check of any of its messages failed; `Verified` if every
  position it filled is held with a content recorded at the position
  below (or is position 0) and a body at the position above (or is the
  last sequence number), so that each edge was checked when its second
  end arrived; `Incomplete` otherwise. A chunk whose lower neighbour is
  still missing is therefore `Incomplete`, and the chunk that closes the
  range is `Verified`.
  `a_gap_is_filled_from_one_peer`,
  `a_range_is_asked_for_in_chunks_of_64_from_its_highest_positions`.
- **The status is read from the store**, not from the checks as they ran:
  it says that both neighbours were there, and the conflict flag says
  whether a check failed.

### W34-13 — the tracker

- `StreamTrack::report` is in use and lost its allowance for dead code.
- **`Tracks::take_changed`** (*since the review*; F222): the streams
  whose missing ranges may have changed since they were last taken,
  each named once. A stream is named by an acceptance on it that had or
  has a missing range, by the declaration of a suspected range, by a
  track that is put in with a missing range, by the end of its topic
  and by a visit to every track (an epoch install, a review of the
  standings). A track that is displaced to make room has no range that
  is asked for and is not named.
  `the_streams_whose_missing_ranges_changed_are_named_once`. It stands
  where `Tracks::gapped` stood, the record of every stream with a
  missing range, which a look read whole; its test
  (`the_streams_with_a_missing_range_are_named_in_their_order`) went
  with it.
- **`StreamTrack::set_outcome`** and **`Tracks::note_on`**: how the last
  pass for a range ended, written into `parked` for every range that
  begins within the span given. A range set aside for
  `PublisherNotAcceptable` keeps that reason.
  `the_outcome_of_a_pass_shows_in_the_report_until_it_is_taken_back`,
  `the_outcome_of_a_pass_leaves_a_range_of_a_refused_publisher_as_it_is`.
- **`parked` has two uses now**: a range the node is not asking for
  (`PublisherNotAcceptable`, W31-5) and a range it is asking for whose
  last pass failed (`NoPeerHadIt`, `NoPeers`). Only the first keeps a
  range from being asked for. An epoch install takes the second back.
- **For WP35**: a snapshot of a track would carry `NoPeerHadIt` or
  `NoPeers` in `parked`. They are of the links of an epoch and mean
  nothing after a restart. A track that is restored with a missing
  range is named as changed when it is put in (`Tracks::insert`), which
  is how the requester comes to ask for it.

### W34-14 — what changed in the tests of other packages

- `cip_catch_up.rs`: `assert_refused` expected no effect for a refused
  catch-up response and now expects the report and nothing else
  (`a_response_that_is_not_what_a_response_may_be_strikes_its_peer`,
  `a_page_lies_above_the_bound_of_its_request`,
  `the_messages_of_one_publisher_are_one_or_a_pair`). `Mesh` and six of
  its methods are visible to the sibling test modules.
- `cip_status.rs`:
  `the_recovery_counters_follow_what_the_node_accepts_and_declares`
  expects one outstanding request once the gap is declared, since the
  node asks for it.
- `node.rs`:
  `the_executor_reports_a_handshake_violation_to_the_network_and_nothing_else`
  has a row for the response violation.
- `requester.rs`: `the_limits_of_a_round_are_the_settings` reads the four
  settings the ranges added.
- No other test changed.
  `a_response_is_dropped_and_its_messages_are_not_accepted`
  (`cip_serving`) still holds: a range response nobody asked for is
  dropped.

### W34-15 — what is put to the owner

1. **A response violation is not handed to the network** (W34-9). The
   peer is struck for the epoch and keeps its links, and the operator's
   log names it. If the network should score or end the session of such a
   peer, the executor's arm is the place, and DESIGN 7.2 the text.
2. **The exclusion does not reach the catch-up rounds** (W34-6), where
   DESIGN 14.7 says "recovery requests".
3. **No strike for an unknown, reused or late request id** (W34-8),
   where DESIGN 14.7 lists it.
4. **`Busy` is no answer for a range** (W34-5), where the appendix counts
   it as one.
5. **The streams take turns, and the ranges are asked for by age
   within a stream alone** (W34-3, since the review). DESIGN 14.7 says
   "in order of age" and the appendix walks the streams in the order of
   their keys; neither is built. By age over all streams, ranges nobody
   can fill keep later ones from being asked for. What the owner
   decides: whether 14.7 is to read so, and whether one request for
   each turn is the share a stream should have (a stream with a long
   backfill beside many streams with one gap each fills at one chunk in
   as many requests as there are streams).
6. **`max_inflight_per_peer` counts both kinds of request together**
   (W34-4): under the defaults a peer that is walking for a round is
   asked for one range at a time.
7. **A recovered run is delivered from its highest message down**
   (W34-10).
8. **The gap report keeps the reason of the last failed pass** in the
   field that also says that a range is set aside (W34-13).
9. **The tests were written after the code** (W34-16), and the table
   that stood in for the order did not hold (W34-17).
10. **The peer that brought a message is asked for the rest only after
    a prompt or a whole answer** (W34-4, since the review). The rule
    took one of the three the review named, and narrowed it to a run
    that is all that was asked. *Corrected by the check* (W34-19;
    F300): this item said that a peer which answers at once with one
    message of sixty-four "is still preferred", and left a bound on
    the requests in a row to one peer to the owner. Without the bound
    such a peer kept a range to itself, a tick for each position. The
    bound is built (item 13). What stays the owner's here: whether a
    share of the chunk should be asked of a second peer as well.
11. **`NoPeers` is told once the links of an epoch had their time, and
    not at the tick the node finds none** (W34-5, since the review):
    fifteen ticks after the install under the defaults. A range is not
    rested for it.
12. **A look turns to thirty-two streams beyond those it asks about**
    (`LOOK_SPAN`, W34-2). A constant of the implementation.
    *Corrected by the check* (W34-19; F302), which found "some looks
    later" to be no number: a stream that can be asked about is
    reached at look `n / 32 + 1` behind `n` streams that wait and
    cannot be, the 32nd behind 1,000 and the 2,049th behind 65,536,
    for each request it makes, and a look is a tick while no request
    is pending. What the owner decides: whether thirty-two is the
    number, and whether a stream whose allowance covers no recovered
    message, which its publisher can hold it in, should stand in the
    line at all.
13. **Two parts in a row, and then the turns** (W34-4, since the
    check). `PART_ANSWERS` is the implementer's number, and so is the
    rule that the request after a row goes to one other peer and the
    first is asked again if that one brings nothing. A peer that
    answers within a tick with one message still has two requests in
    three for a range until the turns have come to a peer that holds
    it. *Changed by the review of the check* (W34-21; F305, F306,
    F308, F313), which found that this item left to the owner what
    was a defect: the turns were those of the topic, and with a second
    range on the topic, or a peer that arranges when requests are
    made, the requests after the rows of a range did not reach the
    peers that held it. A range has its own record of the peers it was
    asked of now. What stays the owner's here, four things. Whether a
    row should grow by two parts after each request that came back
    late, which is the implementer's rule and number: an honest peer
    that answers in parts loses `n` requests in `(n + 1) * (n + 2)`
    answers to peers that do not answer, and the peer that hands a
    range over brings `m * (m + 1)` messages beside `m` such peers
    before the range was asked of them all; twice as long a row each
    time, which the review proposed, costs the honest peer less and
    gives the other peer more. *With its figures for a long range
    since the second check* (W34-23; F318), which found only those for
    150 positions here: 1,000 positions that come a message at a time
    beside five peers that do not answer, under the defaults, are
    filled at tick 201 after twenty requests that ran out; the rows
    alone would let thirty-one run out, and the exclusion of the peers
    that do not answer, eighty ticks after the fourth request each let
    run out, ends it at twenty. Twice as long a row each time, run in
    a copy of the crate: tick 91 after nine. Whether a range whose
    turn comes to a peer that only lacks room should wait for it: as
    built that peer
    is passed over, and one that is kept at its limit of requests
    whenever the turn comes is not reached. *Changed by the second
    check* (W34-23; F316): that was no question for the owner but the
    defect of F300 a third time, since a peer that may publish keeps a
    holder at its limit when it likes. Such a peer is asked over its
    limit now, where the range would otherwise be asked of another
    peer a second time. What is the owner's in its place: whether a
    request over `max_inflight_per_peer` may be made at all, where
    DESIGN 14.7 has "two per peer" without an exception; as built a
    peer can have one such request for each range, and
    `max_inflight_total` for all of them. Whether the cursor of the
    topic should come from the node's secret, as a round's order does.
    And whether a request after a row should be given up after a tick,
    so that a peer that does not answer costs a range two ticks and
    not the time of a request. And one thing the second check names
    and nobody ran: whether a peer that may publish can keep a holder
    saying `Busy` to the node, by what it has the node draw from its
    allowance there (W34-23, what is left).
14. **A link that forms after the links of an epoch have had their
    time is not asked for a range that rests** (W34-5, since the
    check) until the rest is over, `reask_ticks`, or the next epoch.
    Within that time a pass does not end with every linked peer
    asked, at the price of `NoPeerHadIt` told at the fifteenth tick of
    an epoch where three peers or fewer are linked. Whether a
    resting range should be woken when a link becomes active, which
    puts the requester into the handshake's transition, stays the
    owner's to say. And one case within that time, which the review of
    the check found stated wrongly (W34-21; F307, F314): with
    `range_peers_per_pass` peers asked, the look that finds another
    link ends the pass and does not ask its peer, so the application
    is told `NoPeerHadIt` at the tick an honest link arrives, on the
    word of the three that linked first, and the new peer waits
    `retry_ticks`. Not ending a pass by its count either while the
    links form is one condition in `pursue`; it makes a pass as long
    as the links that form, and whether it should be is the owner's to
    say.

### W34-16 — tests, and what was shown to fail

- **Not written first.** The code of the package was written before its
  tests, as W33-14 records for the rounds. This breaks the plan's rule 2
  and the constitution's second principle and cannot be undone; whether
  the package is taken with it is the owner's to say. What stands in for
  the order is the table below: fifty-one single changes to the code,
  each made in the checkout, run against the tests named, and undone.
  Three of them found nothing at first: no test held that a struck peer
  is asked for no range it was never asked for, nor that an epoch install
  lets go of the exclusions, and the change for the executor was one that
  changed nothing a test can see. The two tests were added
  (`a_struck_peer_is_asked_for_no_other_range`,
  `an_epoch_install_lets_go_of_the_exclusions`), the change was made
  again as one that hands the report to the network, and
  `at_most_two_requests_are_in_flight_at_one_peer` gained the assertions
  that the ranges which wait are neither rested nor reported. The commit
  that brought them speaks of three tests; it is two tests and those
  assertions.
- **Every item of T121 has its test** (`cip_range_recovery`):
  `a_gap_is_filled_from_one_peer` (two states that exchange effects);
  `a_range_is_asked_for_in_chunks_of_64_from_its_highest_positions`;
  `at_most_eight_requests_are_in_flight` and
  `at_most_two_requests_are_in_flight_at_one_peer`;
  `three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows`;
  `the_peer_that_revealed_a_gap_is_asked_first_and_once`;
  `a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it`;
  `a_disconnect_fails_pending_requests_without_exclusion`;
  `each_kind_of_structurally_invalid_response_strikes_and_is_reported`;
  and the property
  `with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`.
- **The property**: up to five peers that are silent, answer `Empty` or
  answer `Busy`, each in a pattern of one to three steps that repeats;
  one honest peer that is a state of its own and answers as a node does;
  the gap revealed by any of them or by nobody; a range of one to eleven positions for the most part and of
  sixty to sixty-nine now and then, which takes two requests where it is
  longer than sixty-four. Under a
  timeout of two ticks, a rest of three and of eight, the range is
  filled within eighteen ticks: five peers at two ticks, two rests of
  three, the tick of the first request and one to spare. Thirty-two
  cases. `the_honest_peer_is_reached_behind_five_silent_ones` is the
  worst case by hand, and shows the bound is not slack: the range is
  filled after the tenth tick and by the eighteenth.
  **This entry said the honest peer was "anywhere in the order of the
  keys". It was not** (F220): the honest peer was always the node
  numbered 7, whose key is the last of the six, and the input that was
  to move it moved only which peer revealed the gap. Last is the worst
  place for the bound, so the property was not empty; a honest peer that
  comes earlier, or is the one the hint passes over, was never drawn.
  *Since the review* the linked peers are a draw of some of the six and
  the honest one is any of them, in sixty-four cases.
- **Beyond the list**: the tests named in W34-2 to W34-13.
- **No test reads the log.**

**Single changes, each made in the checkout, run against the tests of
`cip_range_recovery`, `cip_catch_up`, `cip_recovery`, `cip_serving`,
`cip_status`, `requester`, `tracker` and `node`, and undone.** The
second column says where: `requester` is `src/recovery/requester.rs`,
`state` is `src/state/recovery.rs`, `tracker` is
`src/recovery/tracker.rs` and `node` is `src/node.rs`. All fifty-one were
run against the code as it stands at the package's last commit of code.
The table is of that form of the code and is kept as it was written, but
for one row: "a disconnect excludes the peer" named a test that does not
fail under the change in the form the review ran it (F215), and says so
now. Three rows are of code the review's fixes replaced: the record of
gapped streams is gone (W34-13), nobody linked is told later and not
never (W34-5), and the order of the streams is the turns (W34-3). W34-18
has the changes that hold what stands in their place.

| Change | In | Tests that fail |
|---|---|---|
| a request names 65 sequence numbers | requester | `a_request_names_the_highest_sequence_numbers_of_its_range`, `a_range_is_asked_for_in_chunks_of_64_from_its_highest_positions`, and two more |
| no bound on the requests for ranges | requester | `at_most_eight_requests_are_in_flight`, `the_oldest_range_is_asked_for_first` |
| no bound on the requests at one peer for ranges | requester | `the_requests_of_both_kinds_count_at_a_peer`, `a_struck_peer_is_asked_for_no_other_range`, and two more |
| a pass never ends at three peers | requester | `a_range_that_made_progress_is_asked_for_among_all_peers_again`, `the_peer_that_revealed_a_gap_is_asked_first_and_once`, and one more |
| every pass that ends is told | requester | `a_node_without_a_link_reports_that_it_has_nobody_to_ask`, `three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows` |
| a new range takes no hint | requester | `a_hint_waits_for_its_range_and_is_used_once`, `a_hint_waits_for_its_gap_to_be_declared`, and two more |
| a hint is kept after its peer had nothing | requester | `the_peer_that_revealed_a_gap_is_asked_first_and_once` |
| the exclusion does not double | requester | `a_peer_that_does_not_answer_is_left_alone_for_twice_as_long_each_time`, `a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it`, and one more |
| a range request that runs out does not exclude | requester | `a_request_for_a_range_that_is_not_answered_in_time_fails_and_excludes_its_peer`, `a_peer_excluded_from_range_requests_is_still_asked_for_heads`, and two more |
| a valid answer does not clear the exclusion | requester | `a_peer_that_does_not_answer_is_left_alone_for_twice_as_long_each_time`, `a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it` |
| a disconnect counts as a timeout for the range | requester | `a_disconnect_fails_pending_requests_without_exclusion` |
| a disconnect excludes the peer | requester | none, in the form the review ran: the peer excluded in `on_peer_disconnected` as a timeout excludes it (F215). The test as it is since the review fails under it (W34-18) |
| a run outside the range passes | requester | `a_run_is_a_stretch_of_the_stream_within_the_range_asked_for`, `each_kind_of_structurally_invalid_response_strikes_and_is_reported` |
| the status of a run is not held against it | requester | `the_status_of_a_range_response_is_held_against_its_run`, `each_kind_of_structurally_invalid_response_strikes_and_is_reported` |
| a conflicting message may be the message of the run | requester | `a_conflicting_message_stands_beside_a_message_of_the_run`, `each_kind_of_structurally_invalid_response_strikes_and_is_reported` |
| a malformed range response does not strike | state | `a_struck_peer_is_asked_for_no_other_range`, `each_kind_of_structurally_invalid_response_strikes_and_is_reported` |
| a malformed range response is not reported | state | `a_response_that_is_refused_is_reported_through_apply`, `each_kind_of_structurally_invalid_response_strikes_and_is_reported` |
| a response is taken from whoever sends its id | requester | `a_request_for_a_range_that_is_gone_is_pending_no_longer`, `a_response_that_answers_no_request_of_its_peer_changes_nothing` |
| a busy peer is counted as asked | requester | `a_busy_is_read_as_said_of_every_range_request_pending_at_the_peer`, `a_busy_peer_is_passed_over_for_the_wait_and_is_not_counted`, and two more |
| a busy peer is asked again at once | requester | `a_busy_is_read_as_said_of_every_range_request_pending_at_the_peer`, `a_busy_peer_is_passed_over_for_the_wait_and_is_not_counted`, and two more |
| an answer the allowance did not cover counts the peer | requester | `a_run_the_allowance_does_not_cover_is_asked_for_again_later` |
| a run is always applied from the top | state | `a_run_into_a_stream_at_its_gap_limit_is_applied_from_an_end_of_its_range` |
| a stream is asked about whatever its allowance | state | `a_run_is_taken_as_far_as_the_allowance_covers_it`, `a_run_the_allowance_does_not_cover_is_asked_for_again_later` |
| the updates of a response are not made one | state | `a_conflicting_message_of_a_run_is_delivered_as_the_second_content`, `a_gap_is_filled_from_one_peer`, and two more |
| what a response filled is always verified | state | `a_conflicting_message_of_a_run_is_delivered_as_the_second_content`, `a_partial_answer_is_taken_and_the_rest_is_asked_for`, and one more |
| an epoch install keeps the passes | requester | `an_epoch_install_begins_every_range_anew`, `an_epoch_install_lets_go_of_the_exclusions` |
| a range of a refused publisher is asked for | requester | `a_range_is_asked_for_when_it_is_declared_and_may_be_filled`, `a_range_of_a_publisher_that_lost_its_standing_is_not_asked_for` |
| the ranges are asked for in the order of the streams | requester | `a_hint_waits_for_its_range_and_is_used_once`, `a_part_of_a_range_keeps_what_was_known_of_the_range`, and three more |
| a response is taken from a peer whose link is gone | state | `a_range_response_of_a_peer_whose_link_is_gone_is_not_taken` |
| a forged message of a run does not sever | state | `a_forged_message_in_a_run_severs_the_link_and_strikes_the_peer` |
| a Busy to a catch-up request leaves the range requests | requester | `a_busy_to_a_catch_up_request_ends_the_range_requests_at_the_peer` |
| a catch-up request that runs out does not exclude | requester | `a_peer_that_lets_a_catch_up_request_run_out_is_asked_for_no_range_for_a_while` |
| the gap report does not take how a pass ended | state | `a_node_without_a_link_reports_that_it_has_nobody_to_ask`, `an_epoch_install_begins_every_range_anew`, and one more |
| progress leaves the outcome in the gap report | state | `a_range_that_made_progress_is_asked_for_among_all_peers_again` |
| a pass of three rests as long as one of all peers | requester | `a_range_that_made_progress_is_asked_for_among_all_peers_again`, `the_honest_peer_is_reached_behind_five_silent_ones`, and two more |
| the exclusion is not read | requester | `a_peer_that_does_not_answer_is_left_alone_for_twice_as_long_each_time`, `a_request_for_a_range_that_is_not_answered_in_time_fails_and_excludes_its_peer`, and four more |
| a malformed catch-up response is not reported | state | `a_page_lies_above_the_bound_of_its_request`, `a_response_that_is_not_what_a_response_may_be_strikes_its_peer`, and one more |
| the second content beside a run member is not taken | state | `a_conflicting_message_of_a_run_is_delivered_as_the_second_content`, `a_response_a_peer_may_send_is_taken` |
| a message the allowance does not cover does not end the run | state | `a_run_the_allowance_does_not_cover_is_asked_for_again_later` |
| the requests of the rounds do not count at a peer for ranges | requester | `the_requests_of_both_kinds_count_at_a_peer`, `a_busy_peer_is_asked_again_only_when_it_has_room`, and one more |
| the record of gapped streams does not follow an acceptance | tracker | `the_streams_with_a_missing_range_are_named_in_their_order`, `a_busy_is_read_as_said_of_every_range_request_pending_at_the_peer`, and 40 more |
| the peer that brought a message is not asked next | requester | `the_peer_that_brought_a_message_is_asked_for_what_is_left`, `a_range_is_asked_for_in_chunks_of_64_from_its_highest_positions`, and two more |
| when every peer was asked nobody is asked again | requester | `the_peer_that_revealed_a_gap_is_asked_first_and_once`, `three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows` |
| a response violation is handed to the network | node | `the_executor_reports_a_handshake_violation_to_the_network_and_nothing_else` |
| an epoch install keeps the outcome in the gap report | state | `an_epoch_install_begins_every_range_anew` |
| an epoch install keeps the exclusions | requester | `an_epoch_install_lets_go_of_the_exclusions` |
| a gap is asked for before it is declared | requester | `a_hint_waits_for_its_range_and_is_used_once`, `a_range_is_asked_for_when_it_is_declared_and_may_be_filled`, and two more |
| the turns do not move | requester | `a_hint_waits_for_its_range_and_is_used_once`, `a_part_of_a_range_keeps_what_was_known_of_the_range`, and two more |
| a struck peer is asked for ranges | requester | `a_struck_peer_is_asked_for_no_other_range` |
| nobody linked is no reason to tell | requester | `a_disconnect_fails_pending_requests_without_exclusion`, `a_node_without_a_link_reports_that_it_has_nobody_to_ask` |
| a range rests when no peer can be asked at the tick | requester | `a_request_for_a_range_that_is_not_answered_in_time_fails_and_excludes_its_peer`, `the_requests_of_both_kinds_count_at_a_peer`, and nine more |

**Counts**: 2,138 tests in the library where 2,077 were: sixty-one
added and none removed. The six pin tests pass with their recorded
digests.

### W34-17 — the review of the package

The review made fourteen findings (`analysis.md`, addendum 33, F211 to
F224): two blockers, five major, seven minor. All are confirmed and none
is rejected; F212 and F223 are one defect seen twice. What changed in
what a node does, each with the entry that has it:

- A range is not rested because the node holds no link, and `NoPeers`
  is told once the links of an epoch had their time (W34-5; F211).
- The peer that brought a message is asked for the rest only after an
  answer that was prompt or brought all that was asked (W34-4; F212,
  F223).
- An epoch install ends the hints that wait for a range to be declared
  (W34-4; F213).
- `Busy` is counted in a row (W34-5; F214).
- A look reads the tracks that changed and turns to a bounded number of
  streams (W34-2, W34-13; F222).
- The streams take turns, and a range whose pass ended is the youngest
  of its stream (W34-3; F224). This is the one that corrects DESIGN
  14.7: the smallest change found that keeps ranges nobody can fill from
  starving the others, which section 17 says is met.

**The design, and what is put to the owner**: W34-15, items 5 and 10 to
12.

**Not done**: the message of `fdb9a2b` is not reworded (F221). No commit
of this lane is rewritten; W34-16 says what the message should have
said.

**What was not measured**: the review's timings (0.16 ms to 37 ms for a
response, 72.8 s for a pass over 6,400 ranges) were taken in an
optimised build of a scratch copy and were not taken again, before or
after. The mechanism was read in the code, and the tests hold what a
look reads and turns to, not how long it takes.

**What is left to an adversary** after the fixes: a peer that answers
at once with one message of a chunk keeps the preference for the range,
and so does one that answers at the last moment with all of each
request (W34-4); the keys that plant ranges nobody can fill still take a turn
each in every round of the streams, so with a thousand such streams a
stream of an honest publisher has one request in a thousand and one,
which the bound on the streams of a topic (`max_streams_per_topic`) and
the registration of a key are what limit; and an epoch install and a
review of the standings still go through every range once.

*Corrected by the check of these fixes* (W34-19). The first of these
understated what was left: the peer that answers at once with one
message did not only keep the preference, it was the only peer asked
for the range, for a tick for each of its positions (F300). That is
closed: it has two requests in three until the turns have come to a
peer that holds the range (W34-4). *"Closed" was said too soon*
(W34-21; F308, F313): the turns were those of the topic, and beside
a second range of the topic, or against a peer that arranges when
requests are made, they did not come to that peer. They are the
range's own since the review of the check. *That did not close it
either* (W34-23; F316): the turns of a range passed over a peer
without room, and a peer that may publish kept the holder of a range
without room at every moment the range was idle. Under the defaults
a range of sixty positions was not filled in sixty slots, with no
request to the peer that held it. Since the second check a peer that
lacks nothing but room is asked over its limit, and the range of
that measurement is filled at the eighth slot; W34-23 says what is
left, and what of it was measured. Two things this paragraph did not
name are in W34-19: a range that every peer linked at the first ticks
of an epoch was asked for rested beside the links that formed after
(F301, closed for the time the links of an epoch are given), and the
streams that wait and cannot be asked about cost a stream that can
one look for every thirty-two of them (F302, stated and left).

### W34-18 — the tests of the review, and what was shown to fail

Twenty-one tests added: fifteen in `cip_range_recovery.rs` and six
beside the requester. One of `tracker.rs` is replaced
(`the_streams_whose_missing_ranges_changed_are_named_once` for
`the_streams_with_a_missing_range_are_named_in_their_order`). Changed:
`a_disconnect_fails_pending_requests_without_exclusion` and
`a_node_without_a_link_reports_that_it_has_nobody_to_ask` (W34-5,
W34-7), `a_peer_excluded_from_range_requests_is_still_asked_for_heads`
(it goes on to the catch-up response that ends the exclusion), the
property (W34-16), and five tests beside the requester for what a look
is handed (`a_part_of_a_range_keeps_what_was_known_of_the_range`,
`a_request_for_a_range_that_is_gone_is_pending_no_longer`,
`a_range_is_asked_for_when_it_is_declared_and_may_be_filled`,
`a_stream_keeps_as_many_hints_as_it_tracks_ranges`,
`the_peer_that_brought_a_message_is_asked_for_what_is_left`).

**Not all first.** The schedule of the requests was rebuilt for F222 and
F224, and its tests were written beside it and not before it. One test
was written before the code it holds and seen to fail for its reason:
`a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either`,
against the rule as the review worded it (W34-4), which left the range
unfilled after sixty ticks and six answers of the one peer. What was
established afterwards, in the checkout: the three source files were
put back as they were at `11568a6`, the tests of `cip_range_recovery.rs`
were run as they are now, and the files were restored. Of its
fifty-five tests eight fail against the code as the review found it:

- for the defect each holds:
  `a_range_is_asked_for_at_the_first_tick_with_a_link_after_an_install`
  (F211),
  `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others`
  and `a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either`
  (F212, F223),
  `an_epoch_install_lets_go_of_the_hint_for_a_gap_that_is_not_declared`
  (F213),
  `a_gap_on_a_stream_of_its_own_is_not_kept_waiting_by_the_older_gaps_of_other_streams`
  (F224);
- for F211, which each of them meets:
  `a_node_without_a_link_reports_that_it_has_nobody_to_ask` and
  `a_disconnect_fails_pending_requests_without_exclusion` as they read
  now, and `an_epoch_install_takes_back_that_nobody_could_be_asked`,
  which was written for the gap report after an install (F219) and
  fails there for the time of the report.

The other nine new tests of that file pass against that code: they hold
behaviour that was right and that no test held (F216 to F219, and that
a slow peer which brings all that was asked is asked for the rest), and
each fails under a single change below. The property passes against it
too, with the honest peer drawn. The six tests beside the requester
cannot be run against that code, whose functions they do not fit; each
fails under a single change below. Nothing holds F222 as a time: its tests hold that a look
handed no stream changes nothing, that the tracks name a stream once
when its ranges change, and that a look turns to thirty-two streams
beyond those it asks about and comes to the others at the next.

**Single changes, each made in the checkout, run against the tests of
`cip_range_recovery`, `cip_catch_up`, `cip_recovery`, `cip_serving`,
`cip_session_loss`, `cip_status`, `requester` and `tracker`, and
undone.** The third column says where, as in W34-16. All thirty-eight
were run against the code as it stands at the review's commit of code;
every test the review added or changed fails under one of them at the
least.

| Finding | Change | In | Tests that fail |
|---|---|---|---|
| F211 | nobody linked is told at once | requester | `a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while`, `a_disconnect_fails_pending_requests_without_exclusion`, and three more |
| F211 | a range rests when nobody is linked | requester | `a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while`, `a_disconnect_fails_pending_requests_without_exclusion`, and three more |
| F211 | nobody linked is told at every look | requester | `a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while` |
| F212, F223 | the peer that brought a message is always asked next | requester | `a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first`, `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others`, and one more |
| F212, F223 | the peer that brought a message is never asked next | requester | `a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first`, `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others`, and five more |
| F212, F223 | an answer that came late keeps no preference, though it brought all that was asked | requester | `a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first`, `a_slow_peer_that_brings_all_that_was_asked_is_asked_for_the_rest` |
| F212, F223 | an answer is prompt for two ticks | requester | `a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first` |
| F212, F223 | a run that reaches the first sequence number asked for is taken for all of it | state | `a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either` |
| F212, F223 | no answer is taken for all that was asked | state | `a_slow_peer_that_brings_all_that_was_asked_is_asked_for_the_rest` |
| F212, F223 | every answer is taken for all that was asked | state | `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others`, `a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either` |
| F213 | an epoch install keeps the waiting hints | requester | `an_epoch_install_lets_go_of_the_hint_for_a_gap_that_is_not_declared` |
| F214 | only progress ends a row of `Busy` | requester | `a_row_of_busy_answers_ends_with_an_answer_of_another_kind` |
| F215 | a disconnect excludes the peer as a timeout does | state | `a_disconnect_fails_pending_requests_without_exclusion` |
| F215 | a disconnect counts the peer as asked | requester | `a_disconnect_fails_pending_requests_without_exclusion` |
| F216 | no hint for a message above the head | state | `the_peer_that_brought_a_message_above_the_head_is_asked_first` |
| F217 | a failed parent-hash check is not told as a conflict | state | `a_run_that_does_not_lead_to_what_the_node_holds_is_told_as_a_conflict` |
| F218 | a new range takes the record of the range below it | requester | `a_range_revealed_beside_one_that_is_being_asked_for_is_a_range_of_its_own`, `a_part_of_a_range_keeps_what_was_known_of_the_range` |
| F219 | a catch-up response does not end the exclusion | state | `a_peer_excluded_from_range_requests_is_still_asked_for_heads` |
| F219 | a `Busy` to a range request leaves the catch-up requests | requester | `a_busy_to_a_range_request_ends_the_catch_up_requests_at_the_peer` |
| F219 | a peer whose link is gone counts as asked | requester | `a_peer_whose_link_was_gone_when_it_answered_is_asked_again` |
| F219 | an epoch install keeps `NoPeers` in the gap report | state | `an_epoch_install_takes_back_that_nobody_could_be_asked` |
| F219 | of two ranges met at one look the lower is the older | requester | `a_range_whose_pass_ended_goes_behind_the_other_ranges_of_its_stream`, `of_two_ranges_met_at_one_look_the_higher_is_asked_for_first`, and one more |
| F219 | what a response filled is verified without a body above it | state | `what_a_response_filled_below_a_missing_position_is_not_verified` |
| F219 | an epoch install keeps the waits for busy peers | requester | `an_epoch_install_lets_go_of_the_waits_for_busy_peers_and_of_the_turns` |
| F219 | an epoch install keeps the turns of the peers | requester | `an_epoch_install_lets_go_of_the_waits_for_busy_peers_and_of_the_turns` |
| F222 | a look turns to every stream that waits | requester | `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each` |
| F222 | a stream that cannot be asked about keeps its turn | requester | `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each`, `a_peer_excluded_from_range_requests_is_still_asked_for_heads`, and three more |
| F222 | an acceptance does not name its stream as changed | tracker | `the_streams_whose_missing_ranges_changed_are_named_once`, `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others`, and eleven more |
| F222 | a declared range does not name its stream as changed | tracker | `the_streams_whose_missing_ranges_changed_are_named_once`, `an_epoch_install_lets_go_of_the_hint_for_a_gap_that_is_not_declared`, and one more |
| F222 | a change of standing does not name the streams as changed | tracker | `the_streams_whose_missing_ranges_changed_are_named_once`, `a_range_of_a_publisher_that_lost_its_standing_is_not_asked_for` |
| F222 | a topic that ends does not name its streams as changed | tracker | `the_streams_whose_missing_ranges_changed_are_named_once` |
| F222 | a new track does not name its stream as changed | tracker | `the_streams_whose_missing_ranges_changed_are_named_once` |
| F222 | the ranges whose rest is over are not woken | requester | `a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while`, `a_range_that_made_progress_is_asked_for_among_all_peers_again`, and four more |
| F222 | a look reads the readiness of no stream | requester | `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each`, `a_range_is_asked_for_when_it_is_declared_and_may_be_filled`, and two more |
| F224 | a stream that was asked keeps its turn | requester | `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each`, `a_new_stream_waits_for_one_turn_of_each_stream_and_not_for_every_older_range`, and twelve more |
| F224 | a new stream comes before those that wait | requester | `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each`, `a_new_stream_waits_for_one_turn_of_each_stream_and_not_for_every_older_range`, and four more |
| F224 | a range whose pass ended keeps its age | requester | `a_range_whose_pass_ended_goes_behind_the_other_ranges_of_its_stream` |
| F224 | a turn is as many requests as the stream has ranges | requester | `a_new_stream_waits_for_one_turn_of_each_stream_and_not_for_every_older_range`, `a_range_whose_pass_ended_goes_behind_the_other_ranges_of_its_stream`, and two more |

Under one of these, a stream that keeps its turn after it was asked
about, `a_gap_on_a_stream_of_its_own_is_not_kept_waiting_by_the_older_gaps_of_other_streams`
did not end as it was first written: it waited for a request that never
came. It and the test of the twenty streams beside the requester count
their looks now and fail.

**Counts**: 2,159 tests in the library where 2,138 were: twenty-one
added, one replaced. The six pin tests pass with their recorded
digests.

### W34-19 — the check of the review's fixes

The check of the fixes (`analysis.md`, addendum 50, F300 to F304) made
four findings, one major, one medium, one minor and a nit, and a fifth
was found while the second was fixed. All are confirmed and none is
rejected. What changed in what a node does:

- **A peer that brings a part at once is asked for the rest twice in a
  row and no more** (W34-4; F300). The request after two such answers
  goes by the turns to another peer. Measured by tests through `apply`:
  a range of 150 positions beside a peer that answers each request a
  tick later with one message is filled at the third slot where two
  other peers hold it, and at the eleventh where one does, the last
  the turns come to behind four that hold nothing. The check measured
  slot 151 for the first, by the one peer alone.
- **A pass does not end with every linked peer asked while the links
  of the epoch form** (W34-5; F301): the range waits, and a peer that
  links within `catchup_fallback_ticks + request_timeout_ticks` of the
  install is asked at the next look. The application is told
  `NoPeerHadIt` on the word of every linked peer when that time is
  over, and not before.
- **A look comes to every stream that waits** (W34-2; F304): a stream
  whose ranges went to rest at its turn is not counted among those
  that had their turn in vain.

**Stated, and nothing changed for it** (W34-2; F302): what the bound on
a look costs a stream that can be asked about, one look for every
thirty-two streams before it that cannot, with its numbers. **The
nit** (F303): the paragraph of the module's documentation on whom the
node asks has no line over its width.

**What this section said that was wrong**, and reads corrected now:
W34-4 ("What is left of it"), W34-15 (item 10) and W34-17 ("What is
left to an adversary") called the defect of F300 a preference that was
kept at one position for each exchange, and W34-15 (item 12) gave no
number for the looks a stream waits. ADR 0059 said of the first that it
"costs the range no more time than its own answers take", which was
150 ticks for 150 positions; it is corrected there.

**The design, and what is put to the owner**: W34-15, items 12 to 14.

**The attempt before this one.** An earlier attempt at the four
findings was interrupted, and left changes in three files of the
working tree, not committed: `src/recovery/config.rs`,
`src/recovery/requester.rs` and
`src/state/tests/cip_range_recovery.rs`. They were read against the
findings before anything was run. What became of them:

- *The bound on parts in a row* (F300) was there with six of its
  tests, and is kept as it was written, but for one line. The tree had
  the bound switched off: `pursue` read `hunt.parts == u8::MAX` where
  `hunt.parts >= PART_ANSWERS` belongs, which is one of the single
  changes of W34-20, left in when the attempt was interrupted while it
  ran them in the checkout. It was undone before anything was run.
  Added to it: the test with one peer that holds the range behind four
  that do not, which is the bound the finding asked to have stated,
  and the paragraph of the module's documentation.
- *A forming time for the links of an epoch* (F301) was there in
  another form: a pass that ended with every linked peer asked, while
  the links formed, rested until they had had their time, and the pass
  after it asked the peers linked since. It is replaced by the rule of
  W34-5. Under the attempt's rule a peer that links at the second tick
  is asked at the fifteenth; the application is told that no peer had
  the range when whoever linked first has answered; and every range
  rested so wakes at one tick, which is work for one look that grows
  with what is missing (F222). The check's wording was not to end the
  pass. `AskLimits::forming_ticks` and the documentation of the two
  settings are kept, reworded.
- *The cost of `LOOK_SPAN`* (F302) was there as a paragraph and a test
  at a thousand streams. Kept; the test holds the count at seven
  numbers of streams now, and the documentation names the streams that
  take a turn they cannot use.

The single changes of this check were run in a copy of the crate
outside the checkout, with a target directory of its own, so that none
can be left in the tree again.

**What was not measured**: the check's figure of slot 151 was not
taken again. The mechanism was reproduced by the test of 150 positions
against the code without the bound, which does not fill the range in
the sixty slots the test runs, after fifty-nine answers of the one peer
and none of another.

**What is left to an adversary** after the check (*corrected by the
review of the check*, W34-21: "the turns are those of the topic" was
the defect of F308 and F313 and not a remainder, and what is left now
is said there): a peer that answers
within a tick with one message has two requests in three for a range
until the turns have come to a peer that holds it, and the turns are
those of the topic (W34-4); a peer that answers at the last moment with
all of each request keeps the preference; a publisher that publishes
at the rate of its allowance beside a gap holds its stream in the line
of those that wait, where it costs every stream behind it a
thirty-second of a look (W34-2); and what W34-17 lists of the planted
ranges, the install and the review of the standings stands.

### W34-20 — the tests of the check, and what was shown to fail

Twelve tests added: four in `cip_range_recovery.rs` and eight beside
the requester. Seven changed, whose passes ended with every linked peer
asked within the first fifteen ticks of an epoch and end now at the
tick the links have had their time:
`three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows`,
`the_peer_that_revealed_a_gap_is_asked_first_and_once`,
`a_range_is_asked_for_at_the_first_tick_with_a_link_after_an_install`,
`an_epoch_install_begins_every_range_anew`,
`each_kind_of_structurally_invalid_response_strikes_and_is_reported`
and
`a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it`
(which reads two reports at the seventh slot, where one came a slot
late before F304 was fixed), and beside the requester
`a_part_of_a_range_keeps_what_was_known_of_the_range`, whose looks are
at the seventh tick. The helper of the tests with a slow peer takes
the delay of its answers and the peers that hold the range.

**Written before the code was changed, and seen to fail against it**,
three:
`a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`
and
`a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`
(F301), each first where it asserts that nobody is told while the
links form, and with that assertion taken out, the second where the
peer that linked a tick later is asked (nobody was) and the first
where the gap report has no outcome (it read `NoPeerHadIt`); and
`a_look_comes_to_the_stream_behind_one_whose_range_went_to_rest`
(F304: one pass ended where two were due). **Not known to be first**:
six of the seven tests for F300 came with the code of the interrupted
attempt (W34-19), and the seventh was written beside it; all seven
fail against the code without the bound, the first row below, which is
the code as the check found it. The test for F302 holds a count that
was there and that no test held, and
`three_linked_peers_all_asked_do_not_end_a_pass_while_the_links_form`
was written after the change for F301, in a commit of its own
(`cf7745c`), when this record was found to say of a pass of three
what no test held: it passes against the code as it stood then.

**Single changes, each made in a copy of the crate outside the
checkout and run there against the tests of `recovery` and of the
`cip_` files of the state: 779 tests, and 780 for the fourteenth row,
which was run when its test had been added.** All eighteen are in
`src/recovery/requester.rs`. Every test the check added fails under
one of them at the least. The first row is the code as the check
found it for F300, and the tenth for F301; the thirteenth is the rule
of the interrupted attempt (W34-19). Under the first, the range of 150
positions is not filled in the sixty slots of its test, after
fifty-nine answers of the one peer, and the range of thirty that is
handed over from below is filled at slot 31, after thirty.

| Finding | Change | Tests that fail |
|---|---|---|
| F300 | a row of parts has no bound | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too`, and five more |
| F300 | a row may be three parts | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too`, and four more |
| F300 | a row is one part | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too`, and nine more |
| F300 | a request by the turns does not begin the row anew | `a_peer_that_drips_a_range_out_has_it_for_two_slots_for_each_other_peer`, `after_two_parts_in_a_row_of_one_peer_the_turn_passes_for_one_request`, and one more |
| F300 | after a row the turns may name the peer that brought it | `after_two_parts_in_a_row_of_one_peer_the_turn_passes_for_one_request`, `a_peer_that_brings_parts_is_asked_on_while_nobody_else_can_be` |
| F300 | after a row the peer is not asked on when nobody else can be | `a_peer_that_brings_parts_is_asked_on_while_nobody_else_can_be` |
| F300 | an answer that brings all keeps the row | `an_answer_that_brings_all_that_was_asked_ends_a_row_of_parts` |
| F300 | a part of another peer begins no row | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too`, and five more |
| F300 | the request after a row does not move the turns | `a_peer_that_drips_a_range_out_has_it_for_two_slots_for_each_other_peer`, `after_two_parts_in_a_row_of_one_peer_the_turn_passes_for_one_request`, and one more |
| F301 | a pass ends at once with every linked peer asked | `a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`, `a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`, and six more |
| F301 | the links have the time of a request alone | `a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`, `a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`, and six more |
| F301 | the links have twice their time | `a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`, `a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`, and twelve more |
| F301 | a range that every linked peer was asked for is rested until the links have had their time | `a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`, `a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`, and four more |
| F301 | a pass of three is counted before the links' time is read | `three_linked_peers_all_asked_do_not_end_a_pass_while_the_links_form` |
| F302 | a look turns to sixty-four streams | `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two` |
| F302 | a look turns to thirty-one streams | `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two` |
| F302 | a turn in vain is not counted | `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two`, `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each` |
| F304 | a stream that left the line counts as one that waits | `a_look_comes_to_the_stream_behind_one_whose_range_went_to_rest`, `a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it` |

**Counts**: 2,265 tests in the library where 2,253 were: twelve added.
The six pin tests pass with their recorded digests.

### W34-21 — the review of the check

The fixes of the check were reviewed (`analysis.md`, addendum 51, F305
to F314): ten findings, three major and seven minor. All are confirmed
and none is rejected; F308 and F313 are one defect seen twice, and so
are F307 and F314. What changed in what a node does:

- **A range keeps the peers it was asked of, and its turns come to
  each peer that can be asked before they come to any a second time**
  (W34-4; F308, F313). The request after a row of parts went by the
  cursor of the topic, which the requests for other ranges move and
  which a peer that may publish can so move as it likes: beside a
  second range handed over in step, a range of sixty positions was
  not filled in sixty slots, with no request to the peer that held
  it. Measured now, through `apply`: filled by the fifth slot.
- **A row of parts is two parts longer after each request in its
  stead that came back late and without a message** (W34-4; F305). An
  honest peer whose answers are parts lost a request's time for every
  two answers beside peers that do not answer: 150 positions that come
  eight at a time were filled at slot 91. Measured now: slot 31.

**Stated, and nothing changed for it**: a peer that has no room when
the turn of a range comes is passed over, and one that is kept at its
limit is not reached (W34-4; F306, where the documentation said that
the turns "pass over no peer"; *changed by the second check*, W34-23,
F316, which found that stating it left F300 open); and with `range_peers_per_pass` peers
asked while the links of an epoch form, the look that finds another
link ends the pass and does not ask its peer (W34-5; F307, F314, where
three texts said that it asks). **Tests that were missing** (F309 to
F312): the bound on the passes a look ends; what follows a request
after a row that ends without an answer; a property over peers that
hand a range over; and the count of looks behind 65,536 streams,
which was arithmetic on two constants.

**What this section said that was wrong**, and reads corrected now:
W34-4 ("What is left of it", "The turns"), W34-15 (item 13), W34-17
and W34-19 called the turns of the topic a remainder for the owner,
said that a peer which knows their order learns "nothing it can use",
and that F300 "is closed". ADR 0059 said the same in its consequences,
and listed turns of its own for every range among the alternatives
not taken; it is corrected there. The module's documentation said
that the turns "pass over no peer".

**The design, and what is put to the owner**: W34-15, items 13 and 14.
Neither change is in DESIGN 14.7 or the appendix, which have the peers
in turn and say nothing of a peer that brings a part with every
answer; both are bounds on the rule the check built (W34-19).

**What was measured, and what was not.** The review's figures were
taken in a scratch copy with scripted probes, and two of them were
taken again here by the tests written for them, against the code as
the review found it: slot 91 with nine requests that ran out, and the
range beside a second one not filled in sixty slots. The review's
other figures (slot 21 for thirty-two at a time, 61 for three large
messages at a time, 65 under the short times) were not taken again.
The finding that a peer which may publish can move the cursor as it
likes (F313) was read from the code by the review and was not run by
it or here: the test beside the requester moves the cursor by the
requests of a second stream, three for each row, and the test through
`apply` by a second range of the same peer. *The second check ran
it* (W34-23; F316), by the room of the holder and not by the cursor,
and the bound did not hold.

**What is left to an adversary** after this review: a peer that
answers within a tick with one message has two requests in three for
a range until its turns have come to a peer that holds it, two ticks
for each of the other peers and the time each takes to answer; beside
`m` peers that answer late or not at all its rows are the longer
ones, `m * (m + 1)` messages before the range was asked of them all;
a peer that holds the range and is kept at its limit of requests
whenever the turn of the range comes is not reached; the cursor of
the topic is still one a peer can move, and says only where a request
by the turns begins; a peer that answers at the last moment with all
of each request keeps the preference; and what W34-17 and W34-19 list
of the streams that wait, the planted ranges, the install and the
review of the standings stands.

*Corrected by the second check* (W34-23). This section read as if
the bound against a peer that hands a range over held after it, and
`analysis.md` said that nothing was deferred. Two items of the list
above were open defects and not remainders. "A peer that holds the
range and is kept at its limit of requests whenever the turn of the
range comes is not reached" was given without a measurement and
without saying that a peer which may publish can arrange it; measured,
it is F300 as it was raised (F316). And "an honest peer whose answers
are parts" was the whole of what the longer rows were built for: a
peer whose answers are parts and whole ones in turn lost a request's
time for every two parts as before (F315). Both are changed since.

### W34-22 — the tests of the review of the check, and what was shown to fail

Ten tests added: three in `cip_range_recovery.rs`, one of them a
property, and seven beside the requester. Three changed:
`with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`
has an honest peer that may answer in parts of one to eight messages,
and its bound allows for the requests that such a peer loses;
`the_honest_peer_is_reached_behind_five_silent_ones` has a second half
with one message to an answer; and
`a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two`
counts the looks behind 65,536 streams where it multiplied two
constants (F312). The fixture of the tests of a row beside the
requester keeps the tick, and has a request end two ticks after it
was sent.

**Written before the code was changed, and seen to fail against it**,
five:
`the_request_after_a_row_comes_to_every_other_peer_whatever_moves_the_turns_of_the_topic`
(F308, F313: the three requests after a row went to one peer of the
three),
`a_peer_that_drips_two_ranges_of_a_topic_out_keeps_neither_from_the_peer_that_holds_it`
(F308: not filled in sixty slots),
`a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`
and `every_late_end_without_a_message_lengthens_the_row` (F305: the
third part of a row went to another peer), and
`an_honest_peer_that_answers_in_parts_loses_few_requests_to_peers_that_do_not_answer`
(F305: slot 91 with nine requests that ran out, where slot 31 with
three is asserted). The second half of
`the_honest_peer_is_reached_behind_five_silent_ones` fails against
that code as well. **Written before
the change, and passing against the code as the review found it**:
`a_look_ends_the_passes_of_thirty_two_streams_and_the_next_look_the_rest`
(F309) and
`a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer`
(F310) hold what was there and what no test held, and so does the
count of looks (F312);
`a_peer_without_room_is_passed_over_and_asked_once_it_has_room`
(F306) failed in its first form, which held a rule for such a peer
that was not taken (ADR 0059, alternatives), and was written again
for the rule that was: as it stands it passes against that code,
which passed such a peer over as this one does, and it fails under
the second row below;
`beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`
(F311) passed against that code in its sixty-four cases in its first
form, which ran every case to the end of the range; it ends a case
now when the holder is asked, has 256 cases, and fails against that
code; and the changed property passed against it and does not fail
under the fourth row below in its sixty-four cases, where its
companion behind five silent peers does. **Written after the
change**:
`a_late_request_by_the_turns_for_want_of_the_first_peer_leaves_its_row_as_it_was`,
in a commit of its own (`d450fa1`), when the seventh row below was
found to fail no test.

**Single changes, each made in a copy of the crate outside the
checkout and run there against the tests of the requester and of
`cip_range_recovery.rs`: 116 tests, and 117 for the seventh and the
fifteenth row, which were run again when the test for the seventh had
been added and the test of the passes a look ends no longer named the
count it holds.** All twenty-three are in
`src/recovery/requester.rs`. Every test the review added fails under
one of them at the least. The first row is the code as the review
found it for F308, and the fourth for F305. The last four rows are
changes to what the check built (W34-20), run again because the tests
of this review bear on them.

| Finding | Change | Tests that fail |
|---|---|---|
| F308 | the turns of a range are those of the topic alone | `the_request_after_a_row_comes_to_every_other_peer_whatever_moves_the_turns_of_the_topic`, `a_peer_that_drips_two_ranges_of_a_topic_out_keeps_neither_from_the_peer_that_holds_it`, `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound` |
| F308 | the record of a range never begins anew | `a_peer_without_room_is_passed_over_and_asked_once_it_has_room`, `the_request_after_a_row_comes_to_every_other_peer_whatever_moves_the_turns_of_the_topic` |
| F308 | a request to the peer asked first is not recorded | `the_peer_that_revealed_a_gap_is_asked_first_and_once` |
| F305 | a row never grows | `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`, `every_late_end_without_a_message_lengthens_the_row`, and two more |
| F305 | a row grows after a request that came back at once too | `a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer`, `a_peer_that_drips_a_range_out_has_it_for_two_slots_for_each_other_peer`, and six more |
| F305 | a row is twice as long each time | `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`, `an_honest_peer_that_answers_in_parts_loses_few_requests_to_peers_that_do_not_answer` |
| F305 | a row grows after any request by the turns that came back late | `a_late_request_by_the_turns_for_want_of_the_first_peer_leaves_its_row_as_it_was` |
| F305 | another peer asked first has the length of the row before it | `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late` |
| F305 | the end of a session counts as late | `a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer` |
| F305 | a `Busy` to the request is always late | `a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer`, `every_late_end_without_a_message_lengthens_the_row` |
| F305 | a `Busy` said to another request is always late | `every_late_end_without_a_message_lengthens_the_row` |
| F305 | a request that runs out is held to have ended at once | `every_late_end_without_a_message_lengthens_the_row`, `an_honest_peer_that_answers_in_parts_loses_few_requests_to_peers_that_do_not_answer`, and one more |
| F309 | a stream that left the line is not a turn in vain | `a_look_ends_the_passes_of_thirty_two_streams_and_the_next_look_the_rest` |
| F310 | the row begins anew when the request after it brought nothing, not when it is sent | `a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer`, `every_late_end_without_a_message_lengthens_the_row` |
| F309, F312 | a look turns to sixty-four streams | `a_look_ends_the_passes_of_thirty_two_streams_and_the_next_look_the_rest`, `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two` |
| F312 | a look turns to thirty-one streams | `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two` |
| F306 | a peer with as many requests as it may have is asked all the same | `a_peer_without_room_is_passed_over_and_asked_once_it_has_room`, `at_most_two_requests_are_in_flight_at_one_peer`, and four more |
| F308 | the turns of a range do not go round the peers it was asked of | `a_peer_without_room_is_passed_over_and_asked_once_it_has_room`, `three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows`, and nineteen more |
| F308 | an install keeps the record of a range | `an_epoch_install_lets_go_of_the_waits_for_busy_peers_and_of_the_turns` |
| F300 | the turns do not pass over the peer that brought the parts | `a_peer_that_brings_parts_is_asked_on_while_nobody_else_can_be`, `after_two_parts_in_a_row_of_one_peer_the_turn_passes_for_one_request`, and four more |
| F300 | a row is three parts | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`, and ten more |
| F300 | a row is one part | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`, and sixteen more |
| F300 | a row of parts has no end | `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`, `a_peer_that_drips_two_ranges_of_a_topic_out_keeps_neither_from_the_peer_that_holds_it`, and fourteen more |

The fifteenth row did not build when it was first run: the test of
the passes a look ends took the count from the constant it holds, and
names thirty-two and eight now.

**Counts**: 2,275 tests in the library where 2,265 were: ten added.
The six pin tests pass with their recorded digests.

### W34-23 — the check of the fixes of the review of the check

The fixes of W34-21 were checked (`analysis.md`, addendum 52, F315 to
F318): four findings, two major and two minor. All are confirmed and
none is rejected. Two of the findings of the review before were not
resolved by their fixes, and one of those through a defect the fix
itself brought in. What changed in what a node does (`be93cd9`,
`86ea84f`):

- **A whole answer of the peer asked first leaves its rows as long as
  they had become** (W34-4; F315). Every answer that brought all that
  was asked made the rows two parts long again, so the longer rows
  held for a peer all of whose answers are parts and for no other. Of
  1,000 positions that come one, one and sixty-four at a time beside
  five peers that do not answer, sixteen requests ran out and the
  range was filled at slot 161. Measured now, through `apply`: slot
  11, after one.
- **A peer that lacks nothing but room is asked over its limit of
  requests where the range would otherwise be asked of another peer a
  second time** (W34-4; F316). Such a peer was passed over, and a peer
  that may publish kept the holder of a range without room at every
  moment the range was idle: under the defaults sixty positions were
  not filled in sixty slots, with no request to the holder. Measured
  now, through `apply`: filled at the eighth slot.

**What the records said that was wrong** (F317), and reads corrected
now: W34-17 ("They are the range's own since the review of the
check", which read as if the bound then held), W34-21 (a holder kept
at its limit listed among what is left, without a measurement and
without saying who can arrange it), W34-4 ("What is left of it", "The
turns of a range", and "so does every other change of the peer asked
first", which did not say that a whole answer of the same peer was
such a change), W34-15 (item 13, which put the holder without room to
the owner as a question), and `analysis.md`, addendum 51 ("Nothing is
deferred"). ADR 0059 said the same in its consequences and is
corrected there.

**Figures that were missing** (F318): what the growth of a row by two
parts costs a long range, beside what twice as long a row each time
costs it. They are in W34-15 (item 13); the rule is as it was.

**The design, and what is put to the owner**: W34-15, item 13. DESIGN
14.7 says "at most `max_inflight_total` (8) and two per peer", and
the appendix's R10 skips a peer with `max_inflight_per_peer` requests
outstanding. Since this check a peer can have more: one request for
each range that would otherwise be asked of another peer a second
time, and `max_inflight_total` for all ranges. This is a correction
to the design and not a reading of it, and it is the smallest found
that keeps a range from being held by whoever can fill a peer's two
places. It stands until the owner accepts it or names another; the
two that were weighed and not built are in ADR 0059 (a place kept at
the peer for the range; no limit for any request after a row).

**What was measured, and what was not.** The check's figures were
taken in a scratch copy with scripted probes. Taken again here by the
tests written for them, against the code as the check found it: slot
161 with sixteen requests that ran out, and slot 151 with fifteen,
for the two patterns of mixed answers; and the range beside the
crowded holder not filled in sixty slots with no request to the
holder, under the defaults and with a gap declared at once. The
check's runs with five peers that answer late that they hold nothing
(slots 33 and 31) were not taken again. For F318: through `apply` a
run ends with the fixture's epoch, and at slot 191 a range of 1,000
positions that come a message at a time had 420 of them and twenty
requests had run out, as the check had it; beside the requester,
where the clock runs on, it is filled at tick 201 after those twenty,
and with twice as long a row each time, in a copy of the crate, at
tick 91 after nine.

**What is left to an adversary** after this check, with what of it
was measured.

- A peer that answers within a tick with one message has two requests
  in three for a range until its turns have come to a peer that holds
  it: two ticks for each of the other peers that is not struck, did
  not say `Busy` and did not fail to answer, and the time each takes
  to answer. Measured: the eleventh slot behind four peers that hold
  nothing (W34-4), the eighth beside a holder kept at its limit.
- Beside `m` peers that answer late or not at all its rows are the
  longer ones: `m * (m + 1)` messages before the range was asked of
  them all. Held by the bound of the property, not measured at its
  worst.
- **A peer that said `Busy` is passed over for its wait**, and a
  request it says `Busy` to counts as its turn. A holder says `Busy`
  when the allowance the node has at it is used up, and what the node
  draws from that allowance is for a peer that may publish to add to,
  by ranges of large messages revealed through the holder. Whether a
  holder can be kept saying `Busy` so, at what cost in messages, was
  not run by the check or here. It is not the lever of F316: the
  holder's word is its own, and the serving allowance is what bounds
  it (W32). It is named here so that it is not read as closed.
- A peer can be sent more requests than `max_inflight_per_peer`, by
  as many ranges as are handed over a message at a time beside it:
  eight in all under the defaults. Not measured; bounded by
  `max_inflight_total`.
- The cursor of the topic is still one a peer can move, and says only
  where a request by the turns begins; a peer that answers at the
  last moment with all of each request keeps the preference; and what
  W34-17 and W34-19 list of the streams that wait, the planted
  ranges, the install and the review of the standings stands.

### W34-24 — the tests of that check, and what was shown to fail

Twelve tests added: three in `cip_range_recovery.rs` and nine beside
the requester. One of the nine,
`a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again`,
takes the place of
`a_peer_without_room_is_passed_over_and_asked_once_it_has_room`,
which held the rule the check found wrong and is removed; the rows of
W34-22 that name it name a test that is gone. Two properties changed:
the honest peer of
`with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`
answers with one to eight messages or with all that was asked, in a
pattern of one to three, with the bound it had; and the holder of
`beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`
is kept at its limit of requests in half of the cases, by two gaps of
two other streams revealed through it before every tick, with the
bound it had. The scripted peers can answer at the end of a slot, and
a test can have peers deliver before a tick (`among_scripted_after`).

**Written before the code was changed, and seen to fail against it**,
six:
`a_whole_answer_of_the_peer_asked_first_leaves_its_rows_as_long_as_they_were`
(F315: the third part after a whole answer went to another peer),
`an_honest_peer_whose_answers_are_parts_and_whole_ones_loses_few_requests_too`
(F315: slot 161 with sixteen requests that ran out, where slot 11
with one is asserted),
`a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it`
(F316: not filled in sixty slots, no request to the holder),
`a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again`,
`a_peer_without_room_is_asked_before_the_peer_that_brings_parts_is_asked_on`
and
`the_turns_of_a_range_come_to_a_peer_without_room_before_they_begin_anew`
(F316: a peer already asked was asked in the stead of the one without
room). **Written before the change, and passing against the code as
the check found it**: `a_whole_answer_of_another_peer_begins_rows_of_two`
and `a_range_that_no_peer_would_be_asked_for_again_waits_for_room`
hold what was there and bounds the change;
`a_holder_with_room_is_asked_after_the_first_row` is the control of
the probe, and its first form asserted a slot that was a guess and
wrong by one, corrected to what was measured;
`a_peer_that_said_busy_or_did_not_answer_is_passed_over_until_it_can_be_asked`
in its first form, for a peer that said `Busy`. **Written after the
change**:
`a_peer_that_holds_nothing_of_a_range_is_not_asked_over_its_limit_again`,
when the single changes were drawn up and the ninth row below had no
test (it fails against the code as found as well, which asked no peer
over its limit); the half of the test above for a peer that did not
answer; the holder kept at its limit in the property, which fails
against the code as found; and
`a_long_range_that_comes_a_part_at_a_time_loses_twenty_requests_to_silent_peers`
(F318), a measurement that passes before and after. Its first form
ran through `apply` and asserted thirty-one requests and slot 311,
which was arithmetic and wrong twice: a run through `apply` ends with
the fixture's epoch before slot 200, and the exclusion of the peers
that do not answer ends the losses at twenty.

**Single changes, each made in a copy of the crate outside the
checkout and run there against the tests of the requester and of
`cip_range_recovery.rs`: 128 tests.** All fourteen are in
`src/recovery/requester.rs`. Every test this check added fails under
one of them at the least. The first row is the code as the check
found it for F315, and the fourth for F316. The last is a change to
what the check before the review built (W34-20), run again because
the control of the probe holds nothing else.

| Finding | Change | Tests that fail |
|---|---|---|
| F315 | a whole answer of the peer asked first makes its rows two parts long | `a_whole_answer_of_the_peer_asked_first_leaves_its_rows_as_long_as_they_were`, `an_honest_peer_whose_answers_are_parts_and_whole_ones_loses_few_requests_too` |
| F315 | a whole answer of the peer asked first does not end its row | `an_answer_that_brings_all_that_was_asked_ends_a_row_of_parts`, `a_whole_answer_of_the_peer_asked_first_leaves_its_rows_as_long_as_they_were`, and one more |
| F315 | another peer asked first has the length of the rows before it | `a_whole_answer_of_another_peer_begins_rows_of_two`, `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late` |
| F316 | a peer without room is always passed over | `a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it`, `a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again`, `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`, and three more |
| F316 | only a request in the stead of the peer asked first goes over the limit | `the_turns_of_a_range_come_to_a_peer_without_room_before_they_begin_anew`, `a_peer_that_holds_nothing_of_a_range_is_not_asked_over_its_limit_again` |
| F316 | a request by the turns goes over the limit where the range would wait | `a_range_that_no_peer_would_be_asked_for_again_waits_for_room`, `at_most_two_requests_are_in_flight_at_one_peer`, `the_requests_of_both_kinds_count_at_a_peer`, and three more |
| F316 | the peer asked first is asked on before a peer without room | `a_peer_without_room_is_asked_before_the_peer_that_brings_parts_is_asked_on`, `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound` |
| F316 | a peer that said `Busy` or did not answer is asked over the limit too | `a_peer_that_said_busy_or_did_not_answer_is_passed_over_until_it_can_be_asked`, `a_peer_that_brings_parts_is_asked_on_while_nobody_else_can_be` |
| F316 | a peer that said it holds nothing is asked over the limit again | `a_peer_that_holds_nothing_of_a_range_is_not_asked_over_its_limit_again` |
| F316 | a peer without room is asked again before the turns begin anew | `a_peer_without_room_is_asked_before_the_peer_that_brings_parts_is_asked_on`, `a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it` (filled at slot 12, after ten requests to the one peer), and two more |
| F316 | a peer the turns would begin anew with comes before a peer without room | `a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again`, `a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it`, and three more |
| F316 | every request by the turns is free of the limit at one peer | `at_most_two_requests_are_in_flight_at_one_peer`, `a_range_that_no_peer_would_be_asked_for_again_waits_for_room`, and nine more |
| F318 | a row is twice as long each time | `a_long_range_that_comes_a_part_at_a_time_loses_twenty_requests_to_silent_peers`, `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`, and two more |
| F300 | a row is three parts | `a_holder_with_room_is_asked_after_the_first_row`, `a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it`, and nineteen more |

The eighth row was run again when its test had been given its second
half and its name. The scratch copy and its build are deleted.

**Counts**: 2,286 tests in the library where 2,275 were: twelve
added and one removed. The six pin tests pass with their recorded
digests.

## WP22 — TCP network I: listener, dial, handshake, session I/O

Starting commit `778a5d8`. The package has no decision record of its own
(ADR 0056 is written in WP24); what it decides is recorded here, and
W22-2 is the part of it that ADR 0056 has to carry. A node's network
over TCP exists: it listens, dials the peers the node's state
addresses, runs the session handshake of WP20 on both sides, and
carries protocol messages in both directions under the identity each
session authenticated. Nothing builds a node on it yet: `Node::new`,
`NodeState::new`, the in-memory network and the experiments are as they
were, the integration tests that were under `tests/` are unedited and
pass, and the six pin tests pass with their recorded digests. One dependency
changed: tokio gains the features `net` and `io-util`, and the lock file
gains what they bring, `bytes` 1.12.2 and `socket2` 0.6.5.

### W22-1 — files beyond the plan's list

The plan lists `Cargo.toml`, `src/network/tcp/{mod,peer,dial}.rs` and
`tests/tcp_transport.rs`. Also changed or new:

- `src/network/tcp/fabric.rs`, new: the `Fabric` trait, `TcpFabric`, and
  for the tests `DuplexFabric`. App C 2.7.1 names the file and the
  types; no package of the plan lists it. It is here because every
  behaviour of this package that depends on time is tested through it
  (W22-11), and because of W22-2.
- `src/network/tcp/limits.rs`, new: `TransportLimits`, `QueueBound`,
  `TransportStats` and the counters. DESIGN 3.1 places them there and
  the plan lists the file at WP24. `TcpConfig` has a field of that type
  (DESIGN 13.4), so the type has to exist now; it holds the limits that
  code of this package applies and no other (W22-10).
- `src/network/tcp/tests.rs`, new, test build only: the transport as a
  whole over pipes in memory and a paused clock.
- `src/network/mod.rs`: the `Tcp` variant of `NetworkSender` and its two
  arms; the public names of the transport; three of the four attributes
  that expected dead code are gone (`mod tcp`, `InboundWindow::new`,
  `InboundWindow::admit`), and the one on `Inbound::PeerDisconnected`
  stays, with its reason reworded, because no network says it yet
  (W22-4).
- `src/lib.rs`: the same public names (`TcpNetwork`, `TcpConfig`,
  `TransportLimits`, `QueueBound`, `TransportStats`, `TransportError`).
- `src/wire/mod.rs`: the attribute on `mod convert` is gone; the sender
  and the reader call it.
- `src/network/tcp/frame.rs` and `src/network/tcp/session.rs`: with the
  attribute on `mod tcp` gone, what no code of this package calls
  expects dead code by name and with a reason: `ping_payload`,
  `pong_payload` and `nonce_payload` (the keep-alive, WP24) and
  `Collision` and `resolve_collision` (WP23). Each attribute is for the
  build that is not the test build, and each has to go with the package
  that calls the item. No other line of either file changed.
- `Cargo.lock`, `specs/018-cip-reference-node/tasks.md` and this file.

### W22-2 — the seam is a byte stream, not TCP: what a second fabric would need

The owner asked whether the node is bound to one network protocol, or
whether QUIC or UDP could be supported as well. What is built answers
part of it, and the rest is for ADR 0056 to record.

- **The seam.** `Fabric` (App C 2.7.1, built as designed) is the one
  place a connection is opened or accepted: `connect(addr)`, `accept()`,
  `local_addr()`, and an associated `Stream` that is any `AsyncRead +
  AsyncWrite + Unpin + Send`. `TcpStream` and `TcpListener` are named in
  `fabric.rs` and in no other file; `set_nodelay` is called there. The
  dial procedure, the address policy, both sides of the handshake, the
  frames, the queues and the table of sessions are generic over the
  fabric or do not know it, and the tests run all of them over a second
  fabric that is not TCP (pipes in memory). The public type is
  `TcpNetwork`, a `Transport<TcpFabric>`; `Transport<F>` is private to
  the crate.
- **What the layers above the seam assume of a connection**: bytes in
  both directions, delivered in the order written, each once, or the
  connection fails. The handshake messages have fixed lengths and no
  framing of their own, and a frame's tag covers a sequence number that
  is not on the wire: it is the count of frames before it in its
  direction (DESIGN 13.3). A fabric that loses, repeats or reorders
  anything breaks the first tag after it, and the session ends.
- **QUIC fits as a second fabric.** One QUIC connection with one
  bidirectional stream is such a byte stream. A `QuicFabric` would
  implement the three functions, and nothing above the seam would
  change for it. Two things would be redundant and harmless: QUIC brings
  its own TLS handshake, while a node's identity is still proven by the
  session handshake under its Ed25519 registry key (the TLS certificate
  would be self-signed and not looked at, or bound to the node key, a
  decision of its own); and QUIC encrypts, which version 1 sessions do
  not ask for (App C, D6). Using more than one stream of a QUIC
  connection, one for each link or each class of frame, is not a change
  of fabric: it gives up the single sequence of frames per direction,
  which App C's D1 decided, and would need a session version of its
  own.
- **Bare UDP does not fit** under the session and frame layer as it is.
  Datagrams are lost and reordered, and version 1 has no sequence number
  on the wire, no window against replay, no retransmission, and frames
  of up to 1 MiB, far above a datagram. A transport over datagrams is a
  new session version with its own frame layer, not a fabric.
- **What a second fabric needs that is not built.**
  1. *The registry endpoint has no protocol tag.* `Endpoint` is a host
     and a port (CIP datum, `chain::Endpoint`), and a dialler cannot
     tell from it which fabric listens there. The ways out: a
     convention (the same port number on both, the dialler tries one
     and then the other, which doubles what a dial costs and what a
     registry entry can make a node do); a field in the datum, which is
     a change to the CIP and to the datum decoder; or an address record
     signed off the chain (CIP l.691, out of scope for version 1).
     This is the part that cannot be decided inside the transport.
  2. *One network, several fabrics.* `Transport<F>` holds one fabric:
     one listener and one way to connect. A node that speaks two would
     hold both, run one accept loop for each, and choose the fabric for
     each endpoint it dials. The table of sessions already keys on the
     peer and not on how the session came, so one session per peer
     holds across fabrics; the collision rule of WP23 would compare
     sessions of different fabrics, which it can, since it compares who
     opened each. `TcpConfig::listen` is one socket address and
     `TcpNetwork` is named for TCP: both would be renamed or gain a
     sibling, which is a change to a public name.
  3. *What is keyed on an address.* The address policy judges a socket
     address and applies as it is. The limits of WP24 that are keyed on
     the source of a connection (accepts per source, pending handshakes
     per source) rest, over TCP, on the address having completed the
     handshake of TCP itself; over UDP a source address is a claim until
     QUIC's address validation has run, so those limits have to be
     applied after it. The backoff of WP24, keyed on identity and
     socket address, would have to include the fabric.
  4. *`accept` returns a socket address* for the log and for those
     limits. A fabric whose peers have no socket address (none is
     planned) would need another type there.
- **Not decided here.** Whether a second fabric is wanted is the
  owner's decision; this package keeps the seam so that the decision is
  open, and builds nothing for it.

### W22-3 — no manager task: a table under a lock, a task for each connection

- **Design** (App C 2.7.1, 2.7.2): one manager task owns the peer table
  and all policy and takes commands on a bounded channel; handshake
  tasks ask it through a oneshot; `PeerState` has five states.
- **Built**: `Shared` (in `mod.rs`) holds what every task of one
  transport needs, the table among it: a map from peer to an entry of
  two optional parts, the session the node holds with the peer and the
  frames that wait for a dial to it. The map is under a mutex of the
  standard library that is held for a change to the map and never
  across a wait. There is one task for the listener, one that starts
  dials, and one for each connection from its accept or its dial to the
  end of its session.
- **Why**: the plan gives `manager.rs`, the collision rule, the three
  queues, the end of a session and the shutdown to WP23, and the states
  `Backoff` and the cool-off to WP24. What this package needs of a
  table is three operations (offer a frame, install a session, end
  one), each a few lines that wait on nothing, and a send has to return
  without waiting (DESIGN 13.5: "it never waits on a socket"), which a
  lock held for a map operation gives and a bounded command channel
  gives only by dropping. WP23 may move the table into `manager.rs` and
  behind a task when it has policy to own; nothing outside `mod.rs`
  reaches into the table.
- **The sender is not generic.** `NetworkSender::Tcp(TcpSender)` is a
  variant of an enum the node holds, so `TcpSender` cannot have the
  fabric as a parameter. `Shared` is therefore not generic either; a
  send that needs a dial puts the peer on an unbounded channel that the
  dial-starting task, which is generic, reads. The channel is bounded
  by the table: a peer is put on it only when no dial to it is under
  way.

### W22-4 — one session with a peer, before the collision rule exists

- **Design** (13.2): two authenticated sessions with one peer are
  resolved by `resolve_collision` when they were opened from opposite
  sides, and a new one replaces the old when they were opened from the
  same side; the queued frames of the session that goes are moved.
  The plan gives the rule to WP23 and asks this package for "one
  session per peer".
- **Built**: the session whose handshake completed last is the one the
  node holds, whoever opened it; the one it held is closed with
  `Close(Duplicate)`. That is the design's replacement rule applied to
  both cases. Frames still in the queue of the session that goes are
  not moved: they are lost and counted
  (`dropped_outbound_session_ended`), as are the frames that wait on
  any session when it ends. `Collision` and `resolve_collision` are not
  called.
- **What that costs until WP23**: two nodes that dial each other at the
  same moment can each close the session the other keeps, and dial
  again. And a registered peer that opens session after session has
  each one replace the last, the replaced one holding its connection
  for up to `close_drain` more; how many such connections there are at
  once is bounded by how fast the peer completes handshakes and by
  nothing else until the limits of WP24. Nothing runs a node on this
  network before WP23 and WP24 are in, and the tests of this package
  open sessions from one side at a time, except the one that shows the
  replacement.
- **An inbound session and a dial under way.** A session the peer
  opened, once authenticated, takes the frames that wait for the node's
  own dial to that peer, and they are the first it writes. The dial is
  not cancelled: it runs to its end, and if it completes, its session
  replaces the other by the rule above. App C 2.7.2 cancels a dial that
  is still connecting when a Hello arrives for its peer; DESIGN 13.2
  overrules that ("an inbound hello never cancels, delays or otherwise
  touches the node's own outbound attempt"), and here nothing is taken
  from a dial before the peer has proven its identity. The forged-Hello
  test the plan asks of WP23 can be written against this as it is.
- **The node is not told that a session ended.** No
  `Inbound::PeerDisconnected` is put in the mailbox (WP23). When it is,
  W21-4 holds: the reader of a session that has ended delivers nothing
  more. That half is built: a session's reader and writer are one task,
  the reader is dropped at the moment the session's end is decided, and
  a reader dropped while it waits for a place in the window has taken
  none and delivers nothing (test:
  `a_reader_waits_for_a_place_in_the_window`, its last part).

### W22-5 — the accepting side: what a stranger can make the node do

- **Order** (DESIGN 13.2, steps 1 to 6), built as designed: 129 bytes
  into an array within `hello_timeout` (1 s from accept); magic and
  version; deployment, responder, and that the initiator is not this
  node, by comparison of bytes; the claimed identity parsed as a key
  and asked of `PeerDirectory::is_registered`; then one ephemeral key,
  one signature and the Reply; 64 bytes within `handshake_timeout` (5 s
  from accept, not from the Hello); the signature verified; only then
  the Diffie–Hellman value and the keys. On any failure nothing more is
  read or written and the connection is dropped: a Hello the node does
  not answer gets no byte.
- **The three comparisons are made twice.** `Responder::reply` (WP20)
  repeats them before it signs. Removing the transport's own call
  changes no test's outcome for that reason (W22-11); it stays because
  it comes before the key is parsed and the directory is asked.
- **The handshakes under way** are bounded by `max_pending_inbound`
  (64): a connection accepted beyond it is closed at once, before its
  Hello is waited for (App C 2.7.4). DESIGN 13.2 has the oldest pending
  handshake closed to make room, and at most two per claimed identity;
  that table is WP24's, with the limits per source. Until then 64
  connections that say nothing keep other handshakes out for one second
  at a time. A place is given back when the handshake ends, however it
  ends, before the session runs.
- **What a pending connection holds**: one place, one task, the array
  of 129 bytes, and after an answered Hello one ephemeral secret, for
  five seconds at most.
- **Not built** (WP24): the cool-off, `SessionPolicy::admissible`, the
  limits per source address, the cap on sessions. A registered identity
  is admitted; before WP24 a registered peer that shares no topic with
  the node can hold a session.
- **The accept loop** pauses 100 ms after an `accept` that failed for
  a reason of the listener's own (a process out of file descriptors
  would otherwise spin), and not after one that failed because a single
  connection was gone before it could be handed over (aborted, reset,
  refused, unreachable, timed out, interrupted): on systems that report
  those from `accept`, whoever opens connections could otherwise keep
  the listener asleep. An error not known to be of one connection is
  taken as the listener's own. Both are counted (`accepts_failed`) and
  logged, the listener's own at warn (F237, W22-13). Connections are
  accepted from the moment the node registers and not from `bind`:
  until there is a mailbox they wait in the listener's backlog.

### W22-6 — the dial

- **Built as App C 2.6 has it**: the peer's endpoints from the
  directory, the first `max_endpoints_per_peer` (4) in order; a literal
  address as it is, a host name resolved under `dns_timeout` (5 s) and
  its first `max_addrs_per_name` (4) addresses in the resolver's order;
  each address held to the address policy; `connect` under
  `connect_timeout` (5 s); the handshake under `handshake_timeout`
  (5 s); the first address at which the peer proves its identity wins;
  the whole within `dial_budget` (15 s). An endpoint at which somebody
  else answers (the Reply does not verify under the key the node
  dialled) is passed over like one that does not answer.
- **The resolver is a value** (`dial::Resolver`, a function from a name,
  a port, a count and a place to addresses). For `TcpNetwork` it is the
  system's resolver, called on the runtime's pool of threads for calls
  that block, as `tokio::net::lookup_host` (App C 2.6) calls it. App
  C's D2 has "address resolution behind a trait"; the tests give a
  table, so that no test resolves a name it does not own, except two
  loopback tests that resolve `localhost`. A host name is never written
  to the log: it is untrusted text (W10-4). Addresses are, at debug.
- **The lookups in flight are bounded** (`max_name_lookups`, 8; F227,
  F235, W22-13). `dns_timeout` bounds how long a dial waits for a name,
  not how long the system's resolver works on it: the call cannot be
  interrupted, and its thread stays where it is until the system gives
  up. App C 2.6 has the lookup "under `dns_timeout`" and says nothing
  of that. So a lookup takes one of eight places before the resolver is
  asked and the place goes into the blocking call: it comes back when
  the call returns, not when the dial stops waiting. The time a lookup
  is given covers the wait for a place; a name that gets none is an
  endpoint that did not resolve, and the resolver is not asked. No more
  than eight threads of the pool (512, shared with the chain
  follower's poll) are ever held by lookups. What is left: registry
  entries whose names never resolve can hold all eight places for as
  long as the node keeps sending to their peers, and an honest peer's
  name then does not resolve in time. A literal address is not
  affected, and the backoff of WP24 has to keep a name that did not
  resolve from being asked again at once.
- **What the bound costs** (F240, W22-13). Before it, lookups that
  never return had to take all 512 threads of the pool before a name
  went unresolved, and by then every other blocking call of the
  process waited too. Now eight of them in flight are enough, and only
  names are affected. One dial can hold three places: three names
  within the 15 s of its budget, each held until the system's resolver
  gives up. Nothing yet keeps the next message from starting another
  dial, so two or three registry entries with such names, to which the
  node keeps sending, leave every other named endpoint unresolved.
  Accepted until WP24 has the backoff; the number is here so that
  nobody reads eight as a comfortable margin.
- **The address policy** is applied to every socket address a dial
  would open, after resolution, of a literal and of a name alike (the
  note at WP22 in `tasks.md`). Beyond the classes App C 2.6 lists it
  refuses, always: the rest of `0.0.0.0/8` (on Linux a connection to
  `0.0.0.0` reaches the machine itself, and the unspecified address was
  already listed; the block is "this host on this network"). And it
  judges an IPv6 address that stands for an IPv4 one, IPv4-mapped
  (`::ffff:a.b.c.d`) or under the well-known translation prefix
  (`64:ff9b::/96`), as the IPv4 address it stands for: a socket open to
  both families connects the first as IPv4, so `::ffff:127.0.0.1` is
  loopback under another spelling. Refused unless private addresses are
  allowed, beyond the list: site-local IPv6 (`fec0::/10`, the
  predecessor of unique-local) and the local-use translation prefix
  (`64:ff9b:1::/48`, RFC 8215), since what it reaches is for the
  network around the node to say.
- **What the policy does not judge**: 6to4 (`2002::/16`), Teredo and
  IPv4-compatible addresses, which embed an IPv4 address that a relay,
  not this host, would use; the documentation and benchmark ranges and
  `240.0.0.0/4`, which lead nowhere. Each is an address a dial to which
  fails or leaves the machine.
- **No backoff** (WP24). After a dial that failed, the frames that
  waited are dropped and counted, and the next message the node sends
  that peer starts another dial. One dial to a peer is under way at a
  time, and each ends within its budget, so a registry entry that
  points nowhere costs the node one connection attempt at a time; how
  often is bounded only by how often the node sends, until WP24. (This
  said "one attempt at a time" of lookups too, which did not hold: a
  lookup outlives the dial that started it. The bound on lookups is
  above.) A refused address is a failed attempt like any other and is
  not resolved again within the dial.
- **A dial tells the table of its end however it ends** (F238): it
  holds a guard that says "failed" when it is dropped without a
  session, so a dial that ends by a panic in the directory, the
  resolver or the signer does not leave its peer down as being dialled
  for as long as the node runs. A dial under way when the network is
  dropped is counted as failed for the same reason.
- **A dial starts for a message and for nothing else.** The transport
  opens no connection to a peer the node's state has not addressed.

### W22-7 — a session: one task, two loops

- **Design** (App C 2.7.1): a reader task and a writer task for each
  session.
- **Built**: one task that waits on three things at once: this node's
  decision to close the session, the reading loop, the writing loop.
  The first to end ends the session, and the task then says what there
  is to say and drops the connection. One task means that the end of a
  session is one place in the code and that nothing of a session
  outlives it.
- **What one task costs, and how it is paid** (F225, W22-13). The
  runtime stops a task after 128 operations without a wait. With two
  tasks each loop has that count to itself. With one, the reader,
  asked first, used all of it whenever its peer kept data ahead of it
  (64 small frames a turn), and the writer, asked next in the same
  turn, was told to wait by its queue, by the connection and by the
  timer of its own deadline: a peer that sent without pause was never
  written to and did not lose its session at `write_timeout`. The
  package was merged with that and without a test in which a peer
  sends while it is sent to. The writer now runs outside the runtime's
  count (`tokio::task::unconstrained`) and keeps one of its own: after
  32 frames (`FRAMES_PER_TURN`) it gives the task's turn back, so a
  queue that is filled as fast as it is written cannot keep the task,
  and the thread under it, from everything else either. The close
  decision is still asked first, and the order of the two loops no
  longer matters. WP23's three queues, control before data and
  `flush_and_close` are built on this loop.
- **A handle that is dropped** (F226). `install` gives the replaced
  session its reason and drops its handle, and with the handle the
  sending end of the session's queue. On a runtime of several threads
  the session's task can be in the middle of a turn and see the queue
  close before it looks at the reason again. It ended as lost and said
  nothing. The writer now says why it stopped, and a writer stopped by
  a handle that is gone ends the session for the reason the handle was
  given: `Close(Duplicate)` is said in both orders.
- **The reader** reads four length bytes and checks them against the
  frame limit before it reads anything else; then exactly as many bytes
  as they announce, into a buffer that grows as the bytes arrive, so
  that a length with nothing behind it makes the node hold nothing;
  then verifies the tag. A buffer that grew beyond 64 KiB for one frame
  is given back before the next. Only a frame whose tag verified is
  interpreted.
- **What ends a session, and what is said**: the connection failing or
  ending, a length outside the limits, a tag that fails: closed with
  nothing said and nothing held against the peer (anyone on the path
  can cause each; DESIGN 13.3). A frame that is malformed under a tag
  that verified (an unknown frame type, a control frame of the wrong
  shape, a protocol body that does not decode, a message `from_wire`
  refuses): `Close(Violation)`, and `violations` counts it. No cool-off
  follows yet (WP24). The peer's `Close`: the session ends and nothing
  is written back. A message of an unknown kind is skipped and counted.
- **`report_violation`**, which the node's executor calls for a peer
  that broke the link handshake (W21-5), closes the session with that
  peer with `Close(Violation)`. With no session it does nothing.
- **A Close is never written inside a frame.** The writer keeps how
  much of the frame it is writing the connection has taken, and whoever
  writes next continues that frame. So when the session is closed while
  a frame is partly written, the frame is finished, then the Close is
  written, then the writing side is shut down. Without this a Close
  could land in the middle of a frame and the peer would read a tag
  that fails where it should read the reason. Then the node reads and
  discards until the peer closes or `close_drain` (2 s) has passed, so
  that the Close is not lost to a reset of a connection with unread
  bytes; the whole of it is within `close_drain`.
- **After its end is decided a session delivers nothing.** App C 2.7.2
  has the reader of a session that is being closed keep delivering
  until the end of the stream or `close_drain`. Here it discards: W21-4
  needs every frame of a session to come before the word that it ended,
  and a session the node closes for a violation has no claim to more.
- **Ping and Pong** are read and dropped, and no Ping is sent: the
  keep-alive (`ping_after`, `dead_after`, the Pong) is WP24's with the
  ping timeout. A session with a peer that has gone silently is
  noticed, until then, when a write to it fails or is not taken for
  `write_timeout` (30 s).
- **One queue for a session**, of 1,024 frames and 8 MiB, the bound
  App C 2.7.3 gives the data queue; a frame offered beyond either is
  dropped and counted, the newest and not the oldest. The three queues
  by class and their order are WP23's. A frame is sealed when the
  writer takes it, not when it is offered: the sequence number under
  the tag is the order of writing. What still waits when the session
  ends is dropped and counted; a frame that was partly written is in
  neither count.
- **The frame is delivered under the session's identity** (App C, D8):
  `RoutingFrame::from` is the peer the handshake authenticated, and
  nothing in a frame can say otherwise.

### W22-8 — the send path

- `NetworkSender::send` for the TCP variant turns the message into its
  wire form, puts the frame type in front and offers the payload to the
  table. It waits on nothing.
- **Errors**: `NetworkError::NotEncodable` for a message with no wire
  form (a prototype message on a CIP network) and for one whose frame
  would be above the frame limit (`WireError::TooLarge`); neither
  starts a dial. `NetworkError::Closed` when the transport's tasks are
  gone. Everything else is `Ok`: a frame dropped because a queue is
  full, because the dial failed, or because it waited too long is
  counted and not reported, since to the node an unreachable peer is a
  silent one (CIP l.689).
- **A message the node addresses to itself** is dropped and counted
  (`dropped_self`), and opens nothing.
- **What waits for a dial**: 256 frames, 1 MiB, 30 s (App C 2.7.2);
  beyond the first two the newest frame is dropped. The age is looked
  at once, when the session is there: a frame older than 30 s at that
  moment is dropped and counted (`dropped_outbound_expired`). With the
  defaults nothing reaches that age, since a dial ends within its
  budget of 15 s; the bound matters when the budget is set above the
  age, and its test sets it so.

### W22-9 — the life of the network

- `TcpNetwork::bind` looks at the signer's key before it binds: a key
  that is not an Ed25519 key is `TransportError::UnsupportedIdentity`,
  and no socket was opened. A listening address that cannot be bound is
  `TransportError::Bind` with the address.
- `register` accepts the identity of the network's signer and no other
  (`NetworkError::IdentityMismatch`), once
  (`NetworkError::DuplicateRegistration`); a refusal registers nothing.
  It starts the listener's task and the dial-starting task, so it is
  called on a tokio runtime, as `Node::from_parts` calls it.
- **Every task ends when the network and every handle of it are
  dropped.** The network and each sender hold one end of a channel
  nothing is ever sent on; every task waits on the other end beside its
  work and ends when the channel closes. The listening socket is closed
  with the listener's task, and each session's connection with its
  task, without a Close: the graceful shutdown is WP23's
  (`flush_and_close`). A network that is dropped while its node's
  handle lives goes on running: the handle is what sends.

### W22-10 — the limits and the counters that exist

- `TransportLimits` has the fields this package's code reads:
  `max_frame_payload`, `max_pending_inbound`, `hello_timeout`,
  `handshake_timeout`, `connect_timeout`, `dns_timeout`, `dial_budget`,
  `max_endpoints_per_peer`, `max_addrs_per_name`, `write_timeout`,
  `close_drain`, `inbound_window`, `session_queue`, `dial_queue`,
  `dial_queue_age`, with App C's defaults. WP23 and WP24 add theirs.
  The struct is public and not marked non-exhaustive, like the crate's
  other settings: a field added is a change for whoever builds one by
  hand and not through `Default`.
- **No setting makes the transport panic.** `effective()` reads a frame
  limit of 0 as 1 and one above the protocol's 1 MiB as that; a count
  above what tokio's semaphore takes as that maximum; a session queue
  of no frame as one of one; and gives each queue room in bytes for one
  frame of the largest size. A deadline of no time refuses what it
  bounds. A deadline too long for the clock to count to
  (`Duration::MAX`, the usual way to ask for none) is none: the
  accepting side read it as a deadline of no time and refused every
  connection, and reads it as thirty years now, as the runtime's own
  timeout does on the dialling side (F229, W22-13).
- **Added by the review**: the limit `max_name_lookups` (8, W22-6) and
  the count `accepts_failed` (W22-5).
- `TcpConfig` has no `jitter_seed` (DESIGN 13.4): nothing draws jitter
  before the backoff of WP24.
- `TransportStats` is what a test reads in place of the log: sessions
  established and closed; handshakes failed and refused, inbound, and
  failed, outbound; dials failed; frames in and out; frames of an
  unknown kind; tag failures; violations; and what was dropped, by
  reason. Each count only grows.
- The dev-dependency feature `test-util` of tokio, which the plan has
  WP24 add, is already there (WP21's tests use the paused clock).

### W22-11 — the tests: where they run, not written first, shown to fail

- **Where.** The plan has every test of the package in
  `tests/tcp_transport.rs`, on loopback sockets, waiting on state and
  not on time. Sockets of the operating system do not follow tokio's
  paused clock, and a rule about one second or five cannot be tested on
  them without waiting that long and trusting the machine to be on
  time. So the tests are in two places.
  - `src/network/tcp/tests.rs` runs the whole transport, from
    `register` to the mailbox, over `DuplexFabric` (pipes in memory)
    with the clock paused. One end of most tests is a transport as a
    node runs it; the other is the test, which speaks the handshake and
    the frames by hand and can say what no node would. Deadlines are
    held to a few milliseconds of the runtime's clock, and no test
    waits in real time. It can read the frames a node was delivered,
    which is private to the crate.
  - `tests/tcp_transport.rs` runs `TcpNetwork` on loopback sockets, on
    ports the operating system chose, through the public interface
    alone. What it observes is `connected_peers()` and `stats()`. It
    waits until the networks are in the state it expects, asking every
    two milliseconds, and fails after thirty seconds; one test sets a
    Hello deadline of 300 ms and a handshake deadline beyond its own
    patience, and waits for the connection to be closed with nothing
    said. No test there asserts on how long anything took: that test
    compared the wall clock with the deadline until the review (F231),
    which the constitution forbids, and the paused clock inside the
    crate holds the deadline to the millisecond.
  - The units have tests of their own beside them: `peer.rs` (the
    queue, the reader, the writer, what a payload asks), `dial.rs` (the
    address policy, the queue of a dial), `fabric.rs` (both fabrics;
    the TCP one on loopback), `limits.rs`.
- **The plan's list, and the test for each** (in `tests.rs` unless a
  file is named; `tcp_transport.rs` has a test of the same name for the
  first three, the eighth, the ninth and the tenth):
  two networks exchange link and dissemination messages,
  `two_networks_exchange_link_and_dissemination_messages` and, on
  sockets with the frames read,
  `two_networks_exchange_messages_over_loopback_sockets`; a different
  deployment, `a_different_deployment_yields_no_session`; an
  unregistered initiator, `an_unregistered_initiator_is_refused`; a
  slow Hello, `a_hello_slower_than_one_second_is_closed`; a bad tag,
  `a_bad_tag_closes_without_a_word_and_is_not_held_against_the_peer`
  ("without cool-off" is, until a cool-off exists, that no violation is
  counted, nothing is said, and the same identity is answered at once);
  a malformed body,
  `a_malformed_protocol_body_closes_with_close_violation` (eleven
  bodies); the address policy table, `the_address_policy_by_class` in
  `dial.rs` and, through a dial,
  `an_address_the_policy_refuses_is_not_dialled`; endpoints in order,
  `endpoints_are_tried_in_order_and_the_first_success_wins`; a send
  before the session,
  `a_send_before_the_session_exists_is_queued_and_delivered_after_the_handshake`;
  another identity,
  `registering_an_identity_other_than_the_signers_fails`.
- **Beyond the list**: 93 tests in all, 81 in the library and 12 in
  `tests/tcp_transport.rs`. In `tests.rs` (43): the identity a frame is
  delivered under; an inbound session and the frames of a dial; a
  message to the node itself; a message with no wire form; a signer
  that is no Ed25519 key; no answer before registration; the seven
  Hellos the node does not answer; a slow Finish; a Finish that does
  not prove the claimed identity; the bound on handshakes under way; an
  endpoint where somebody else answers; names and the two limits; a
  peer with no endpoint; each deadline of a dial; the dial budget; the
  bounds of what waits for a dial; a repeated frame; a length outside
  the limits; unknown kind, Ping and Pong; the peer's Close; a reported
  peer; a peer that does not close in turn; a replaced session; the
  window; the write deadline; the
  session queue in bytes; a message above the frame limit; dropping
  the network; a node that is gone; and three properties: no bytes
  from a stranger are answered, a Hello changed in any byte the node
  checks is not answered, and no bytes in place of a Finish open a
  session. In `peer.rs` (23): four properties among them (any payload
  is interpreted without a panic and only the encoding of a message is
  delivered; the same for a message with a byte changed and cut short;
  bytes without the session's key give no payload; what a writer wrote
  a reader reads, through a pipe of any size). In `dial.rs` (8): three
  properties (an IPv4 address and the IPv6 forms of it are judged
  alike; allowing private addresses never refuses what was allowed;
  the queue of a dial never exceeds its bound).
- **Not written first.** The bodies of this package were written
  before its tests: the session, the dial and the table were worked out
  together against the design, and the tests came when the code
  compiled. T081 asks for the tests first, failing for the right
  reason, and that was not done. What was done in its place is below:
  every rule the tests claim was broken in the code, one change at a
  time, to see a test fail. The same was recorded for WP37 (W37-2) and
  for the window of WP21 (W21-8).
- **What the tests found when first run**: of the 39 tests of
  `tests.rs` as first written, 37 passed and two failed, both by an
  error of the test (five endpoints where a dial looks at four; a read
  of the table before the node had installed the session). The address
  policy's table had two rows that stated what the code did and not
  what it should: site-local IPv6 and the local-use translation prefix
  were let through as public addresses, and are refused now (W22-6).
- **Shown to fail.** Single changes, each made in the checkout, run
  against the tests of `network::tcp` and, where a socket test covers
  the rule, against `tests/tcp_transport.rs`, and undone.
  52 changes; 50 fail a test.
  - *The accepting side* (7, of which 6 fail): the directory not asked
    whether the initiator is registered; the Hello given the deadline
    of the whole handshake; no deadline for the Finish; the deployment
    taken from the Hello, in both places that compare it; a connection
    beyond the bound of handshakes waiting for a place; the place kept
    for the length of the session; and the transport's own comparison
    removed, which fails nothing (below).
  - *The reader* (11): a failed tag treated as a violation; a
    malformed frame skipped; a violation with no Close said; a frame
    delivered under the node's own identity; no place taken in the
    window; the peer's Close ignored; an unknown kind treated as a
    violation; a mailbox that is gone ignored; the buffer made for the
    announced length at once; the length not checked before the
    payload is read; the buffer of a large frame kept.
  - *The writer, the queue and the end of a session* (8): no deadline
    for a write; the Close written without finishing the frame under
    way; the queue's bytes not bounded; a later reason to close
    replacing the first; no bound on the wait for the peer to close in
    turn; frames written not counted; frames lost with the session not
    counted; the ended queue not emptied.
  - *The dial* (14): private addresses always allowed; the policy not
    applied to the addresses of a name; an IPv6 form of an IPv4 address
    not judged as it; port 0 allowed; the endpoints in reverse; the
    endpoints not limited; the addresses of a name not limited; no
    deadline for the connection, for the resolver, for the dial as a
    whole; a handshake that fails at one endpoint ending the dial; the
    age of a waiting frame ignored; the queue of a dial not bounded in
    frames, and not in bytes.
  - *The table and the network* (12, of which 11 fail): the frames
    that waited not written on the new session; an inbound session
    leaving them; the registered identity not compared with the
    signer's; a message to the node itself dialled; a replaced session
    left open; a report that does nothing; the frame limit not checked
    where a message is sent; the tasks outliving the network; the entry
    of an ended session left in the table; a failed dial leaving its
    queue; a second dial for a peer that is being dialled; and a
    session whose queue is closed left in the table, which fails
    nothing (below).
- **Four changes failed nothing when first made.** Two showed a rule
  no test held, and each has its test now. A dial that failed while
  the node held a session the peer had opened, changed to leave its
  empty queue in the table: no message to that peer would start a dial
  again once the session ended.
  `a_session_the_peer_opens_takes_the_frames_that_wait_for_the_dial`
  now ends the session and sends once more. And the wait for the peer
  to close in turn, changed to have no bound:
  `a_peer_that_does_not_close_in_turn_is_left_after_two_seconds` is
  new. Both changes fail those tests.
- **Two changes still fail nothing, and why.** Removing the
  transport's own check that a Hello names this deployment, this node
  as responder and another as initiator changes no outcome, because
  `Responder::reply` makes the three comparisons again before it signs
  (W22-5); with the deployment taken from the Hello in both places the
  tests of a different deployment fail. And `Shared::offer` forgets a
  session whose queue turns out to be closed: no path reaches that
  state, since a session is taken out of the table before its queue is
  ended, short of a session's task ending by a panic, which nothing in
  it does. The line stays as the repair for that case and has no test.
- **One test was strengthened by the run.** The socket test of the
  Hello deadline passed with the deadline of the whole handshake in its
  place (it sets 300 ms and saw the connection closed after five
  seconds). It now sets a handshake deadline beyond its own patience,
  and fails under that change.
- **Repeated.** The tests on sockets were run 100 times and the tests
  of `network::tcp` 25 times, without a failure.

### W22-12 — what is left to WP23 and WP24

Stated where each is decided above, and in the notes at WP23 and WP24
in `tasks.md`. In one place:

- **WP23**: the collision rule in place of "the newest replaces"
  (W22-4), with the frames of the session that goes moved and not lost;
  `Inbound::PeerDisconnected`, said after the session's reader has
  ended; the three queues by class and control before data (W22-7);
  `flush_and_close` and `Close(Shutdown)` (W22-9); `manager.rs`, if the
  table is to be owned by a task (W22-3). The writer's loop runs
  outside the runtime's count of operations and has to keep giving its
  turn back, whatever it takes frames from (W22-7); a session that is
  replaced can learn it from its queue before its reason, and "move the
  queued frames" has to hold in that order too.
- **WP24**: the table of pending handshakes with eviction, the limits
  per source and per claimed identity, `SessionPolicy`, the cap on
  sessions and eviction (W22-5); the backoff, keyed on identity, socket
  address and (W22-2) fabric, and `jitter_seed` (W22-6, W22-10); the
  cool-off after a violation (W22-7); the limits on what a session may
  send; the keep-alive and the ping timeout (W22-7); ADR 0056, which
  records the tokio features `net` and `io-util` (`analysis.md`, C2)
  and the seam with what a second fabric would need (W22-2). The
  backoff has to cover a name that did not resolve, so that it is not
  looked up again while its last lookup may still hold a place
  (W22-6). And `session.established` and `session.closed` are logged
  at debug until a peer is limited in how often it opens a session;
  with those limits they can be at info (W22-13). `dial.failed` is at
  debug for as long as a failed dial is not remembered; said once for a
  backoff period it can be at info (F239, W22-13).
- **Until both are in**, nothing should run a node on `TcpNetwork`
  outside a test: a registered peer is not limited in what it sends,
  two nodes that dial each other at once can keep replacing each
  other's session, and the node's state is not told when a session
  ends.

### W22-13 — the review of the package: what it found and what changed

Fourteen findings, F225 to F238 in `analysis.md` (addendum 34), two of
them major. Each was checked against the code, the design and tokio's
source before anything was changed. Twelve are fixed in six commits
(`6c3501c` to `9817590`); two are one finding about a commit message,
which this lane does not rewrite.

- **The two majors.** A session's writer could be starved by its
  reader for as long as the peer kept sending, and with it the write
  deadline (F225, W22-7). And a handshake deadline of `Duration::MAX`
  refused every connection (F229, W22-10). Both have a test that fails
  on the code as it was.
- **What a peer or a registry entry could do.** A replaced session
  could end without its `Close(Duplicate)` (F226, W22-7). Name lookups
  that the dial had given up on piled up on the runtime's blocking
  pool without a bound (F227 and F235, W22-6). A registered peer could
  fill the log at info with the two events of a session (F236): both
  are at debug until WP24 limits sessions. Aborted connections could
  keep the listener asleep on systems that report them from `accept`
  (F237, W22-5). A dial that panicked left its peer out of reach
  (F238, W22-6).
- **What was not observable.** A failed dial, the frames dropped with
  it or for want of room, a connection refused for want of a handshake
  place and a failed accept left no event, and the last no count
  either (F232). Each has an event now, at debug where a peer or
  whoever opens connections can cause it at will, at info for the
  frames a new session could not take, at warn for a failure of the
  listener's own. `dial.failed` was at info at first and is at debug
  since the check of the fixes, below. No test reads an event.
- **The tests.** Four rules had no test that failed when they were
  broken (F230): a Hello deadline above the handshake's; the entry of
  a peer removed from the table when its session ends and when a dial
  to it fails; a frame of exactly the limit; the listener's pause. Each
  has one, and the fabric of pipes can be told to fail an accept. The
  wall-clock assertion is gone (F231, W22-11). A property's comment
  claimed a bound it did not assert; the claim is cut and the two tests
  that hold the bound are named (F233).
- **Shown to fail.** The two flood tests, the test of `Duration::MAX`
  and the test of a dial that panics were written and run against the
  code as it was, and failed there. For the rest, ten single changes
  were made in the checkout and undone, each failing the test written
  for it: the lookups not bounded; the Hello not held to the
  handshake's deadline; the entry of an ended session kept; that of a
  failed dial kept; the frame limit exclusive; no pause after a failed
  accept; a pause after every one; a writer that never gives its turn
  back; a dropped handle's reason ignored; the writer held to the
  reader's count again.
- **Not tested.** That a replaced session whose task is in the middle
  of a turn says `Close(Duplicate)` needs two threads and a race; the
  test holds the two pieces (the writer says that its handle is gone,
  and a session so stopped ends for the reason given). That the
  system's resolver keeps its place while a lookup is stuck needs a
  name server that does not answer; the test's resolver keeps the
  place as that call would, and the socket test shows that a lookup
  that returned gave its place back.
- **Counts.** 106 tests of the package where there were 93: 94 in the
  library (51 in `tests.rs`, 27 in `peer.rs`, one more in `fabric.rs`)
  and the twelve of `tests/tcp_transport.rs`, of which two are changed.
  2,235 tests pass in all, 2,018 of them in the library.
- **Two commit messages, reworded before the branch was pushed**
  (F228, F234). The commit that adds the transport (`46aab56`) had no
  blank line between its subject and its body, so git read the first
  paragraph as the subject. And the first commit of the review's fixes
  (`6c3501c`) had a `Co-Authored-By` trailer that was not in the form
  every other commit of the branch uses. The lane does not amend or
  rebase, so it left both. The lead reworded the two messages before
  the push, while the commits were local only: no file changed, the
  eleven commits of the package have new hashes, and the hashes in
  these records are the new ones.
- **The check of the fixes** (`analysis.md`, addendum 35, F239 and
  F240). Two findings, both confirmed. `dial.failed` was put at info
  on the ground that a dial is started by a message of the node's own.
  That is so, and the node answers what a peer asks of it: `Accepted`
  or `Rejected` to the emitter of a request. A peer registered with no
  endpoint, or with one the address policy refuses, can open a
  session, send requests and close; each answer then finds no session
  and starts a dial that fails at once, and one line was written for
  each. Before `9817590` that peer had two lines at info for a
  session; after it, one for a request, and nothing limits requests
  until WP24. The event is at debug now, like the two of a session,
  and the count `dials_failed` is as it was (F239). No test goes with
  it: a level is nothing a test may read, and that a peer without an
  endpoint costs one failed dial for each message sent to it is held
  by `a_peer_with_no_endpoint_is_a_peer_that_does_not_answer`.
  `dial.frames_dropped` stays at info: it is said when frames waited
  longer than `dial_queue_age` (30 s) for a dial that has 15 s, or
  when a new session's queue could not take what the smaller dial
  queue held, and with the limits as they are a peer can bring about
  neither; `effective()` does not hold the limits to that order, so
  whoever changes them looks at this event again. The second finding
  is the price of bounding the lookups, in W22-6 with its numbers
  (F240); nothing was changed for it.

## WP23 — TCP network II: peer table, collision, queues, disconnect, shutdown

Starting commit `f6961c7`. The package has no decision record of its own
(ADR 0056 is written in WP24); what it decides is recorded here, and
W23-2 is the part ADR 0056 has to carry and the owner has to confirm
(W23-11). The TCP network now keeps one session with a peer by a rule
both ends reach the same answer from, tells the node when a session it
held ended, writes the link messages ahead of the published messages
and those ahead of the recovery exchange, and writes what waits before
a node that shuts down closes. Nothing builds a node on it yet:
`Node::new`, `NodeState::new`, the in-memory network and the
experiments are as they were, the integration tests under `tests/` are
unedited but for `tests/tcp_transport.rs`, and the six pin tests pass
with their recorded digests. No dependency changed and the lock file is
as it was.

### W23-1 — files beyond the plan's list

The plan lists `src/network/tcp/{manager,peer,mod}.rs` and
`tests/tcp_transport.rs`. Also changed or new:

- `src/network/tcp/limits.rs`: `session_queue` is three bounds,
  `control_queue`, `data_queue` and `recovery_queue`; `shutdown_flush`
  is new; `TransportStats` gains `sessions_replaced`, `sessions_refused`
  and `disconnects_reported` (W23-9).
- `src/network/tcp/dial.rs`: a frame that waits for a dial keeps the
  queue it belongs to; a dial is counted among what a shutdown waits
  for, and is given up when the time of a shutdown has passed (W23-8).
- `src/network/tcp/session.rs`: the two attributes that expected dead
  code on `Collision` and `resolve_collision` are gone; no other line
  changed.
- `src/network/tcp/tests.rs`: the in-crate tests of the package, and
  the tests of WP22 that end a session, which now find the word that
  it ended in the mailbox (W23-10).
- `src/network/mod.rs`: the attribute on `Inbound::PeerDisconnected` is
  gone and its text follows W23-2; `NetworkSender::flush_and_close`;
  `mod tcp` is visible in the crate, so that the tests of the node's
  state can call the transport's own rule for two sessions.
- `src/network/probe.rs`: the probe keeps when it was asked to write
  what waits and close.
- `src/node.rs`: `Node::shutdown` has the network write what waits
  after its loop has ended, and one test of that; the text of the
  mailbox producer.
- `src/event.rs`, `src/state/link.rs`: the texts of
  `Event::PeerDisconnected`, of the module and of
  `handle_peer_disconnected` follow W23-2. No line of code of the
  node's state changed.
- `src/state/tests/cip_session_pairs.rs`, new, with its line in
  `src/state/tests/mod.rs`: two nodes and a model of the network
  between them (W23-2). `cip_link.rs` gives it the verifier that
  remembers (`shared_verifier`), and the head of `cip_session_loss.rs`
  says what the event is said of now.
- `src/lib.rs`: the paragraph on `TcpNetwork`.
- `specs/018-cip-reference-node/tasks.md`, `analysis.md` and this file.

### W23-2 — the node is told of the end of every session its network held

**The decision.** `Inbound::PeerDisconnected(P)` goes into the mailbox
whenever a session the network held with P stops being held: when its
connection failed or the peer closed it, when the node closed it, when
another session opened from the same side took its place, and when it
was closed as the duplicate of a collision. A session the network never
held, one it refused at the moment it was authenticated because it kept
the one it had, delivers nothing and nothing is said of it. The word is
behind every frame the session delivered and ahead of every frame of a
session that follows.

**What it departs from.** DESIGN 6.2 has the event for a session that
"ended and was not replaced", App C 2.7.2 delivers it when a "session
ends without replacement", and the plan's test for this package has it
"delivered once when the last session ends and not on replacement".
The note from WP21 (W21-4, and `tasks.md` at this package) gave two
cases in which that rule leaves a link one end holds and the other does
not, and left the choice between two repairs to this package and the
owner. This is the first of the two. The second, a dial pass that asks
again every so many passes for the links it holds and selected, would
leave the design's rule as it is and change DESIGN 7.1; it was not
taken because it repairs a wrong state some slots later where this one
does not let it arise, and because it costs a signed request for every
held link at every such pass, for ever, where this one costs a
handshake when a session ends. It stays open to the owner (W23-11).

**Why it is safe.** The core's rule for the event (W21-3) drops every
link with the peer and keeps what the epoch fixed; everything dropped
comes back by the handshake, free. It is safe at one end when the other
end applies it to the same session, and it does: a session held at both
ends is seen to end at both, and each network says so. The one
asymmetry is a session held at one end and never at the other, the
loser of a collision at the end that refused it at once. Nothing was
delivered from it at either end, since the end that held it had no
frame from an end that never wrote on it, so the end that is told drops
only what it did alone: dials still pending, which its peer never
answered.

**How it is shown.** `src/state/tests/cip_session_pairs.rs` has two
real states of the CIP profile, on two topics, and a model of the
network between them that follows the transport's rules and calls the
transport's own `keeps_new` and `resolve_collision`: one session held
at an end, a dial for a message with none, a handshake that completes
at the dialler and then at the other end, the collision rule where a
second one is authenticated, the frames that waited moved to the
session that stays, what was written and not read lost, and the word
in its place in the mailbox.

- `two_nodes_come_to_hold_the_same_links_whatever_becomes_of_their_sessions`,
  a property over 2,000 schedules of up to 60 steps: ticks of either
  clock, frames written, read and applied one at a time, handshakes
  completing at one end or both, connections that die, an end that
  notices and one that does not, a selection added in the middle. When
  the network has come to rest and the epoch's dial passes are made,
  the two hold a link on a topic, each in both directions, exactly when
  one selected the other there, and they hold the same session or none.
- `a_simultaneous_open_leaves_both_ends_with_the_same_links_in_every_order`:
  the six orders in which two crossing handshakes can complete at the
  two ends, each with the frames moving at once or only afterwards,
  with either end ahead, for six ways the nodes select each other: 144
  runs, each ending with the session the smaller key opened at both
  ends and the links as selected.
- `a_node_told_of_every_session_it_held_ends_with_the_links_its_peer_holds`
  and `a_node_not_told_of_a_replaced_session_keeps_a_link_its_peer_dropped`:
  the two cases of W21-4, scripted, under this rule and under the
  design's (the model takes either). Under the design's rule the node
  that was not told holds the link to the end of the epoch and its peer
  holds nothing; under this one both hold it again after a dial pass.
  The property, run under the design's rule, finds such a case by
  itself (W23-10).

**What the model is not.** Two nodes, no admission budget (every
request is granted), one epoch, link messages only, and a network that
loses what was written and not read but does not reorder within a
session. A third node changes nothing a pair of nodes holds with each
other. A budget adds `Rejected` and the refusal that stays, which is
the same at both ends by W21-3. It is a model of the rules and not the
transport: that the transport follows them is what `tests.rs` holds
(W23-10).

**What it costs.** A session that is replaced costs the two nodes
their links with each other until the next dial pass of whichever
selected them: one slot later at the start of an epoch, up to
`redial_interval_slots` (30) in its course, as for any lost session
(W21-3). A registered peer can bring that about by opening a second
session; it can bring the same about by closing the first.

**A trigger that needs no ill will and no simultaneous open** (F249,
from the review). A session the peer opens while the node's own dial
to it is under way is held, takes the frames that waited for the dial
and carries the link handshake; the dial goes on to its end, as DESIGN
13.2 has it ("Both handshakes run to completion independently"). When
it then gives a session and the node's key is the smaller, that session
takes the place of the working one, both ends are told, and the links
just formed are gone until the next dial pass. Nothing has to cross for
it: a dial slowed by a first endpoint that does not answer, or by a
name that resolves slowly, is enough, for up to `dial_budget` (15 s).
With the larger key the late session is refused at both ends and costs
nothing. Under the design's rule the replacement was not said to the
core and cost nothing either; it is this rule that gives it a price.
`of_two_sessions_opened_from_opposite_sides_the_one_the_smaller_key_opened_stays`
has the case (the peer's key above the node's, the peer's session
first). App C's D3 had a session the peer opened win while the node's
attempt was still resolving or connecting. The same could be had here
without giving a Hello any weight: a dial that has not written its
Finish is given up once the node holds an authenticated session with
the peer, and since the peer cannot hold a session whose Finish was
never written, no second session arises. Not built: it changes a
sentence of DESIGN 13.2 and what W22-4 recorded (the dial "is not
cancelled: it runs to its end"), and belongs with the decision on
this rule. Put to the owner with it (W23-11).

The texts of `Inbound::PeerDisconnected`, `Event::PeerDisconnected`,
the module text of `src/state/link.rs` and `handle_peer_disconnected`
say this now.

### W23-3 — only the session held delivers, and nothing after its end is decided

App C 2.7.2 has a session that is replaced or closed go on delivering
"until end of stream or `close_drain`". As built, a frame reaches the
mailbox only through the gate of its session (`peer::Gate`), which is
open while the session is the one the table holds, and the word that
the session ended is put in the mailbox under the same lock that closes
the gate, inside the table's lock, before the gate of a session that
takes its place is opened. So the mailbox has, for one peer, the frames
of a session, the word that it ended, the frames of the next, in every
interleaving of tasks. A reader that waited in `admit` for a place when
its session stopped being held finds the gate closed when the place
comes, gives the place back and the frame up (the test WP21 asked for,
W23-10). This keeps W22-7. What it gives up: frames the peer wrote on
a session before the peer learned that the session had gone are lost.
They would have been delivered ahead of the word that drops the links,
so a link message among them would have been undone by it; a published
message among them is one the recovery exchange brings.

Delivering the frames of a session the network refused at once, under
the gate of the one it keeps, was looked at and not built: the two
sessions' frames have no order between them, and the limits WP24 puts
on what a session may send would not see them.

### W23-4 — which of two sessions stays, and the case it handles badly

`manager::keeps_new` is DESIGN 13.2: opened from the same side, the new
one takes the place of the one held; opened from opposite sides, the
one the smaller key opened stays, whichever came first. Nothing before
authentication counts: an inbound Hello touches nothing (W22-4), and
the frames that wait for a dial are taken by an inbound session only
when it is authenticated. The session that goes is told
`Close(Duplicate)`.

**The case.** A node holds a session it opened, the smaller key being
its own, and the session is dead at the peer's end without this node
having noticed. The peer, which holds nothing, dials. This node now has
two authenticated sessions opened from opposite sides and keeps its
own, the dead one, by the rule; the peer's dial ends with
`Close(Duplicate)`, and so does every later one. It lasts until this
node sees its session fail. That is at once when the peer's machine
answers the next write with a reset. When nothing answers, it is when
the operating system gives up sending again what the node wrote, which
takes minutes; and for as long as nothing is written it is never,
since no keep-alive exists yet. `write_timeout` (30 s) does not bound
it (F248, from the review; this section first said that it did): it is
the time the socket has to take a frame, and a socket takes a link
message or a Ping of a few hundred bytes into its send buffer at once,
whoever is or is not at the other end. It counts only once what was
written and not acknowledged has filled that buffer. Meanwhile the two
hold different links, as after any session loss one end has not seen.
The rule cannot tell this from a simultaneous open, where the session
held is alive and must stay. WP24's `dead_after` bounds it. A Ping
written on the held session at the moment an inbound one is refused
for it bounds it sooner only when the Pong has a deadline: written and
not waited for, it changes nothing. Noted at WP24. Not built here: the
keep-alive is that package's.

### W23-5 — "no queued message is lost", and what holds of it

The plan's test has a simultaneous open end with no queued message
lost, and App C 4.3 has every frame queued on either side before the
collision delivered exactly once. `spec.md` promises the same as
acceptance scenario 3 of User Story 5: when both sides dial at once
and both handshakes complete, "exactly one session remains, the one
initiated by the smaller key, and no queued message is lost". **That
does not hold as built, and in the plan's own scenario half of what
was queued is lost** (F246, from the review; this section first gave
the loss as a possibility and named a test that is not of this
scenario).

So what is not met as built is an acceptance scenario of the spec, in
its last clause, and not only a test of the plan (F255, from the check
of the fixes; until then no entry of this package named the scenario).
Its first two clauses hold: one session remains, and it is the one the
smaller key opened. `spec.md` is not edited here: whether the scenario
or the code changes is the owner's (W23-11).

**What is lost, measured.** Two nodes each send the other three
messages while neither holds a session, and each dials
(`a_simultaneous_open_ends_with_the_one_session_the_smaller_key_opened`,
on the paused clock). Each node's own dial completes at its own end
first, and each writes at that moment the three frames that waited for
the dial, on the session it dialled. The smaller key's node, which
holds its own session by then, refuses the other one when it is
authenticated and reads nothing from it (W23-3). The larger key's node
gives up the session it dialled for the one its peer opened, is told
that a session ended, and then reads the three frames of its peer. So
the mailbox of the larger key's node has the word and three frames,
that of the smaller key's node has nothing, and the three frames the
larger key's node sent are lost: 3 of 6. No queue dropped them and no
count of dropped frames moves; the node that wrote them is the one
that is told its session ended. The test asserts exactly this now. It
is the outcome whenever the larger key's dial completes at its own end
before the peer's session is authenticated there and the peer holds
its own session before it authenticates the other, which is the order
when both dial at the same moment. In the other orders: a node that
holds the peer's session before its own dial completes has what waited
for the dial written on the peer's session, which for the larger key's
node is the session that stays, so nothing of its own is lost, and for
the smaller key's node is the one that goes, so what it wrote there
arrives only when its peer reads it before giving that session up; and
the larger key's node may read the `Close(Duplicate)` of its own
session before the peer's is authenticated at its end, in which case
that session ends with none in its place and what still waited on it
is dropped and counted in `dropped_outbound_session_ended`.

**What holds.** The frames that still waited to be written on a
session another one takes the place of are moved to that one, in
their order and ahead of what is sent later, each in its own queue
(`the_frames_that_waited_on_a_replaced_session_are_written_on_the_one_that_stays`,
a reconnect in the same direction); so are the frames that waited for
a dial when the peer's session is taken first (W22-4). App C 2.7.2 has
the writer of the replaced session drain its control queue there;
moved, they are read by a peer that still reads the session they are
written on. That guarantee does not reach the simultaneous open: there
nothing still waits to be moved, because the frames that waited for
the dial are written at once on the session that goes.

**What does not hold**, in any collision or replacement:

- a frame that was written on the session that goes, and not read
  before the peer gave that session up, is lost (W23-3);
- the frame the writer was inside is finished on the old session,
  ahead of its `Close`, and is not written again on the new one;
- a session that ends with no other in its place drops what waited on
  it, counted in `dropped_outbound_session_ended`, as before.

**What the loss costs.** Under W23-2 the larger key's node is told
that its session ended, so its pending dials go, and its next dial
pass asks again: one slot later at the start of an epoch, up to
`redial_interval_slots` in its course. The requests of the smaller
key's node arrive and are answered over the session that stays, so
that direction forms at once. A published message among those lost is
one the recovery exchange brings.

**The two ways to keep the promise of the plan and the spec, neither
built** (put to the owner, W23-11).

- *The node that gives up the session it dialled writes again, on the
  session that stays, what it wrote on the one that goes.* It needs
  what was written kept, within a bound, until the peer is known to
  hold the session. Link messages gain nothing by it as long as W23-2
  stands: the node was told that its session ended and has dropped the
  pending dial, so the `Accepted` its request draws finds no dial and
  is dropped (`unsolicited_accept`), and the peer holds a link the node
  does not until the node's next dial pass, which is when the link
  forms without it too. Published messages would arrive, some twice
  when the peer had held the session after all, and the core drops a
  message it has seen.
- *The session that is refused goes on delivering until its peer
  closes it*, as App C 2.7.2 has it. Its frames and those of the
  session held have no order between them, so a `Request` written
  before a `Terminated` can be applied after it; and the limits WP24
  puts on what a session may send would have to count two sessions as
  one (W23-3).

### W23-6 — three queues

`peer::Outbound`: a control, a data and a recovery queue for each
session, written in that order without exception, each bounded in
frames and in bytes.

- **Data: the oldest is dropped**, as the plan's test says. App C 2.7.3
  and its D10 say the newest. The two documents disagree (F242); the
  plan's is taken because a published message that arrives tells its
  receiver which messages came before it, and the receiver asks for
  those it lacks, where a message that never arrives tells nothing.
- **Control: no frame is dropped.** A link message that finds the
  queue full closes the session with `Close(Timeout)` and is itself
  dropped and counted; the node is told that the session ended. App C
  bounds the queue at 256 frames; it is also bounded at 1 MiB, like
  every queue here.
- **Recovery: the frame offered is dropped**, as designed. The node-wide
  pace of the recovery exchange (`recovery_out_rate`) and the Ping of
  an idle writer are not built: the first needs the token bucket and
  the second the keep-alive, both WP24's.
- **A frame that waits for a dial keeps its queue** (`dial::DialQueue`),
  so that a link message sent before the session exists is still
  written ahead of the data sent before it.
- `Close` and, later, `Pong` do not go through the control queue: a
  `Close` is written by the session's task when its end is decided.

### W23-7 — still no manager task

DESIGN 3.1 and App C 2.7.1 have a manager task that owns the table.
`src/network/tcp/manager.rs` exists now and holds the table, the rules
and nothing that runs: its functions are methods of `Shared` called
under the table's lock by the send path and by each connection's task,
as W22-3 decided and for its reasons. The order W23-3 needs is kept by
two locks taken in one order, the table's and then a session's gate,
neither held across a wait.

### W23-8 — `flush_and_close`

- **No argument.** DESIGN 13.5 has `flush_and_close(&self, deadline:
  Duration)`. The time is a limit of the transport, `shutdown_flush`
  (2 s), as the note from WP21 had it; `Node::shutdown` has no
  configuration to take another from.
- **What it does.** From the call on: a send is refused with
  `NetworkError::Closed`; the listener's loop ends; a session a peer
  opens, also one whose handshake was under way, is told
  `Close(Shutdown)` and never held. Each session held stops reading,
  writes the link messages and the published messages that wait, says
  `Close(Shutdown)` and ends. What waits of the recovery exchange is
  left: nobody will be there for the answer. A dial under way may
  complete, and its session writes the frames that waited for it and
  closes. The call returns when no dial and no session is left, or
  when the time has passed, whichever is first; a session or a dial
  still under way then ends at that moment with nothing more said.
- **A dial is under way from the send that asked for it** (F247, from
  the review). It was counted when its task first ran, two steps of
  the scheduler after the send, and a shutdown that began in between
  found nothing to wait for: `Node::shutdown` calls the flush straight
  after its loop has handed over the last notices, so a notice for a
  peer with no session was not waited for, and App C 2.7.6's "one
  attempt for each peer that has queued frames" was not kept. The
  table counts a dial now where `offer` asks for it, under its lock,
  until it is told how the dial ended (`manager::Dialling`).
- **The first call decides the moment.** A second call waits for the
  first one's deadline and moves nothing.
- **The listening socket** stays bound until the network is dropped;
  a connection made meanwhile is not answered.
- **Not shown on sockets through a node.** `Node::shutdown` calling it
  after the last notice is held by a test over the probe network, and
  what the transport does with it by the tests over pipes; no test
  runs a node of the CIP profile over `TcpNetwork` yet, there being
  no such node before WP25.

### W23-9 — the limits and the counters

`control_queue` 256 frames and 1 MiB, `data_queue` 1,024 frames and
8 MiB, `recovery_queue` 64 frames and 16 MiB, `shutdown_flush` 2 s.
`effective()` reads each queue as holding one frame at least and one
frame of the largest size. `sessions_established` counts every
authenticated session, a refused one among them; `sessions_replaced`
those held and given up for another, `sessions_refused` those never
held, `disconnects_reported` the times the node was told. A frame the
data queue drops to make room is counted with those refused for want
of room, in `dropped_outbound_queue_full`.

### W23-10 — the tests: the plan's list, not written first, shown to fail

**The plan's list, and the test for each** (in
`src/network/tcp/tests.rs` unless a file is named):

- a simultaneous open ends with one session, the smaller key's:
  `a_simultaneous_open_ends_with_the_one_session_the_smaller_key_opened`
  (two transports), on sockets
  `a_simultaneous_open_over_sockets_ends_with_one_session`
  (`tests/tcp_transport.rs`), and at one end with the other driven by
  hand, for a peer whose key is below and one whose key is above, in
  both orders,
  `of_two_sessions_opened_from_opposite_sides_the_one_the_smaller_key_opened_stays`;
  the rule itself, `which_of_two_sessions_stays` and
  `both_ends_of_a_collision_keep_the_same_session` (`manager.rs`).
  "No queued message is lost" has no test, because it does not hold
  (W23-5, F246): the first of these tests asserts what each mailbox
  holds instead, three frames lost of six, and
  `the_frames_that_waited_on_a_replaced_session_are_written_on_the_one_that_stays`
  holds what is kept of the clause, for a reconnect in the same
  direction. On sockets nothing fixes the order of a node's two
  connections, and the socket test asserts what holds in every order
  (F250).
- the forged Hello:
  `a_forged_hello_left_unfinished_neither_cancels_nor_delays_the_dial_to_the_peer_it_names`,
  before the dial and during it, naming a peer whose key is below the
  node's (F60).
- a reconnect in the same direction:
  `a_reconnect_in_the_same_direction_replaces_the_old_session`.
- `PeerDisconnected`: as decided in W23-2 and not as the plan words it.
  `the_node_is_told_once_of_each_session_it_held_and_after_its_last_frame`,
  the two tests above for a replacement and a collision, and the tests
  of WP22 that end a session, each of which now reads the word; the
  reader that waits for a place,
  `a_frame_whose_reader_waited_for_a_place_when_its_session_ended_is_not_delivered`
  and, on the reader alone,
  `a_reader_that_waited_for_a_place_while_its_session_ended_delivers_nothing`
  and `only_the_session_the_node_holds_delivers` (`peer.rs`); both
  ends, `cip_session_pairs.rs` (W23-2).
- control overtakes data, and a full data queue drops its oldest and
  no control frame:
  `link_messages_overtake_the_data_that_waits_and_a_full_data_queue_drops_its_oldest`
  on a session, and on the queues
  `control_frames_overtake_queued_data_and_data_overtakes_recovery`,
  `a_full_data_queue_drops_the_oldest_data_and_never_a_control_frame`
  and the property
  `the_queues_keep_their_bounds_and_what_they_promise` (`peer.rs`);
  `a_peer_that_lets_the_link_messages_pile_up_is_closed_as_not_reading`.
- `flush_and_close`:
  `flush_and_close_delivers_queued_frames_and_then_close_shutdown`,
  `a_network_that_shuts_down_takes_no_session_and_answers_no_connection`,
  `flush_and_close_leaves_a_peer_that_does_not_read_when_its_time_has_passed`,
  `a_dial_under_way_at_shutdown_may_complete_and_write_what_waited_for_it`,
  `a_shutdown_straight_after_a_send_waits_for_the_dial_the_send_started`
  and `a_second_flush_and_close_waits_for_the_first_ones_deadline`
  (both from the review, W23-13), and in `src/node.rs`
  `a_shutdown_has_the_network_write_what_waits_after_the_last_notice`.
- the peer's `Close(Shutdown)`: `the_peers_close_ends_the_session`,
  for that reason and two others.

**Not written first.** The queues, the gate and the table were written
before their tests, and the tests of the whole transport after the
code compiled; the property of `cip_session_pairs.rs` was written
after the rule it tests was built, and was the check of the decision.
So each was shown able to fail afterwards, by a change made in the
checkout, the tests run against it, and the file put back. That is a
departure from the constitution's Principle II and from the plan's
rule 2, which have the listed tests written first and failing for the
right reason before the code exists; showing afterwards that each can
fail limits what the departure costs and does not undo it. The box of
T084 in `tasks.md` is ticked for the tests being there and says beside
it that they were not first (F252), and the departure is the owner's
to accept (W23-11).

**Shown to fail.** Twenty-three changes, one at a time; each fails the
tests named and was put back.

- the new session always takes the place of the one held: the two
  tests of `keeps_new`, the two tests of a collision in `tests.rs` and
  the simultaneous open of `cip_session_pairs.rs`;
- nothing said when a session is replaced: the reconnect, the
  collision, the moved frames and the reader that waited;
- nothing said when a held session ends: the four tests that end one;
- the word said of a session that was never held: both collision
  tests;
- the gate lets every frame through: the two tests of the reader in
  `peer.rs`;
- the frames of a replaced session dropped: the test of the moved
  frames;
- data taken before control: the order on the queues, their property,
  the order on a session and the order of a flush;
- a full data queue refuses the frame offered: the three tests of the
  queues' bounds, their property and the test on a session;
- a full control queue closes nothing: the test of a peer that is not
  reading;
- the first reason to close replaced by a later one:
  `the_first_reason_to_close_stands`;
- a session that flushed says no `Close`, a flush that writes nothing,
  a flush that writes the recovery queue too, a call that does not
  wait, a session not counted out when it ends: the flush tests, each
  at the assertion it was written for;
- a session a peer opens taken during a shutdown, a send taken during
  one, a listener that goes on: the tests of a network that shuts
  down;
- a dial not given up when the time of a shutdown has passed:
  `flush_and_close_leaves_a_peer_that_does_not_read_when_its_time_has_passed`;
- `Node::shutdown` without the call: the test in `src/node.rs`;
- an inbound Hello that drops what waits for the dial to the identity
  it names: the forged Hello;
- a queue of no frame taken as given: the test of `effective()`;
- the property of `cip_session_pairs.rs` under the design's rule: it
  fails with a link held at one end and nothing at the other. With the
  generator it first had, single steps only and four times fewer
  cases, it passed under that rule too; the steps that bring the two
  nodes to rest, end a connection at one end and complete a handshake
  at both were added for that, and the cases raised to 2,000.

**The tests of WP22 that changed.** Those that end a session read the
word that it ended where they asserted an empty mailbox (a bad tag, a
repeated frame, a malformed body, a peer that does not close in turn,
the peer's `Close`, the reader that waits for a place).
`a_new_session_takes_the_place_of_the_one_held` is
`a_reconnect_in_the_same_direction_replaces_the_old_session`, and
asserts the word and its place. The two tests of the session's one
queue set `data_queue`. In `peer.rs` the seven tests of the one queue
are replaced by those of the three.

**Counts.** 2,279 tests in the library where there were 2,253: 26 more,
of which 12 in `tests.rs`, 6 in `peer.rs`, 4 in `cip_session_pairs.rs`,
2 in `manager.rs`, 1 in `dial.rs` and 1 in `node.rs`. 13 in
`tests/tcp_transport.rs` where there were 12.

### W23-11 — what is put to the owner

- **The rule of W23-2**, which departs from DESIGN 6.2, App C 2.7.2
  and the plan's test. The other repair is named there. ADR 0056
  should carry whichever stands.
- **The case of W23-4**: until WP24 a dead session a node opened can
  keep the peer out, for minutes or for as long as the node writes
  nothing, and whether a Ping at the refusal, with a deadline for its
  Pong, is wanted beside `dead_after`.
- **Data: the oldest dropped** (W23-6), against App C 2.7.3.
- **"No queued message is lost" does not hold** (W23-5, F246). In a
  simultaneous open, in the order two dials at the same moment take,
  everything the larger key's node had waiting for its dial is lost:
  3 of 6 in the plan's scenario, as its test now asserts. The plan,
  App C 4.3 and acceptance scenario 3 of User Story 5 in `spec.md`
  ("exactly one session remains, the one initiated by the smaller
  key, and no queued message is lost") promise otherwise (F255). Two
  ways to keep the promise are described in W23-5 with what each
  costs: the node that gives up its own session writes again on the
  one that stays, or the refused session goes on delivering. Neither
  is built. Under the rule of W23-2 the first changes nothing for a
  link request, which is asked again at the next dial pass either
  way, and saves the published messages the recovery exchange would
  bring. Whether one of them is wanted, or the loss stands, is the
  owner's. If the loss stands, an acceptance scenario of the spec is
  not met as built in its last clause, not only a test of the plan,
  and the text of that scenario has to change with the decision;
  `spec.md` keeps its text until then.
- **The node's own dial runs on beside a session the peer opened**
  (W23-2, F249), and with the smaller key its late session replaces
  the working one. Whether a dial that has not written its Finish is
  given up once an authenticated session with the peer is held, which
  changes a sentence of DESIGN 13.2.
- **The tests were not written first** (W23-10, F252): a departure
  from the constitution's Principle II, with each test shown able to
  fail afterwards. The owner's to accept.
- **`flush_and_close` takes no time** (W23-8).

### W23-12 — what is left to WP24

The limits on how many sessions there are and on what a session may
send, the pending-handshake table, the cool-off and the backoff, the
keep-alive (`ping_after`, `dead_after`, Ping and Pong, whose payload
functions still expect dead code in `frame.rs`), the pace of the
recovery exchange, `Close(Busy)` and `Close(Unlinked)`, and ADR 0056.
The notes at WP24 in `tasks.md` say what that package finds.

Two of these the review asked to be more than a note (W23-13). The
pace of the recovery exchange was in this package's scope (App C
2.7.3) and in neither the scope nor the tests of WP24: it is in T087
and T088 now (F254). And the cap on sessions and the rate of
authenticated sessions for an identity have to cover the sessions
that are closing, which no count sees today (F253).

### W23-13 — the review of the package: what it found and what changed

Twelve findings from the reviewers, nine once those that say the
same thing are counted once: F246 to F254 in `analysis.md` (addendum
37), two of them major. Each was checked against the code, the design
and the CIP before anything was changed. All nine are confirmed. The
code and the tests changed in two commits (`cd5aa64`, `a2e133c`); the
records in the one after them.

- **The major in the code** (F247). A dial was counted among what a
  shutdown waits for when its task first ran, and `offer` had asked
  for it two steps of the scheduler earlier. `flush_and_close` called
  in between returned at once, with a frame waiting for a dial that
  had not opened a connection; `Node::shutdown` makes exactly that
  call after its loop's last sends. The test was written first and
  failed on the code as it was (nothing written and no session over
  when the call returned). The table now holds the count from the
  moment the dial is asked for, under its lock, until `install` or
  `dial_failed` takes the dial's entry (`manager::Dialling`); the
  dial's task counts nothing. The count holds the counter and not the
  transport, so the table keeping it makes no cycle (W23-8).
- **The major in the test and the record** (F246). The test of a
  simultaneous open passed while three of the six queued messages were
  lost, and W23-5 and F245 gave the loss as a possibility. Checked by
  reading `install` and `run_session` and by the test itself, which
  now asserts what each mailbox holds: the word and three frames at
  the larger key's node, nothing at the smaller key's. Nothing a node
  does is changed. The plan's clause is not kept, the record says so
  with the measured numbers and the order that brings it about, and
  the two ways to keep it are put to the owner (W23-5, W23-11). Why
  neither was built here: the first needs a store of written frames
  that the design does not have and, under W23-2, forms no link
  sooner; the second is what W23-3 decided against, for the order of
  frames between two sessions.
- **What the records had wrong** (F248). `write_timeout` does not
  bound a dead session that the node writes a small frame on: the
  socket takes the frame at once. W23-4, F244 and the note at WP24
  say now what does bound it, and that a Ping needs a deadline for its
  Pong.
- **Recorded and not changed** (F249, F253). The node's own dial runs
  on beside a session the peer opened, and with the smaller key
  replaces it (W23-2; to the owner). A session that is closing holds
  its socket for up to `close_drain` outside every count, so an
  identity that reconnects without pause holds as many as it opens in
  two seconds; checked with 300 reconnects on the paused clock, after
  which none of the 300 sessions had closed, 299 of them replaced and
  still open, with 299 words in the mailbox. Any registered identity
  could open sessions without limit before this package too (W22-13,
  F236), and the bound is WP24's: the note there says what it has to
  count. Dropping the drain for a replaced session was looked at and
  left: it covers one of the two ways there, and a `Close` lost to a
  reset is what the drain is for.
- **The tests** (F250, F251). On sockets a node may read its peer's
  `Close(Duplicate)` before the peer's session is there, and then it
  neither replaced nor refused a session; the socket test asserted
  that it did one of the two. It asserts now what holds in every
  order: at most one of the two, and the node told exactly when the
  session that went was one it held. Three behaviours had no test
  that failed when they were broken: the bound of the recovery queue
  as the transport applies it, the queue a frame keeps while it waits
  for a dial, and a second `flush_and_close`. Each has one:
  `a_full_recovery_queue_drops_the_request_offered_and_keeps_what_waited`,
  `what_waited_for_a_dial_is_written_in_the_order_of_the_queues` (for
  the session of the dial and for one the peer opened) and
  `a_second_flush_and_close_waits_for_the_first_ones_deadline`.
- **Shown to fail.** The test of F247 against the code as it was.
  For the rest, four single changes made in the checkout and undone,
  each failing the test named and no other: the recovery queue held
  to the data queue's bound; what waited for a dial offered as data;
  a second call that moves the deadline; and, for the test of a
  simultaneous open, the new session always kept, which fails it with
  the four tests of the rule.
- **The tasks** (F252, F254). T084 says beside its tick that the
  tests were not written first. T087 and T088 carry the pace of the
  recovery exchange.
- **Counts.** 2,283 tests in the library where there were 2,279: four
  more, all in `tests.rs`. 13 in `tests/tcp_transport.rs`, one of
  them changed.

### W23-14 — the check of the fixes: the spec's scenario was not named

One finding from the check of the fixes for F246 to F254 (`cd5aa64`
to `91bc6ad`): F255 in `analysis.md` (addendum 38), minor and of the
record only. Checked against `spec.md` and the entries of this
package: confirmed.

W23-5, W23-11 and F246 gave "no queued message is lost" as a clause of
the plan's test (T084) and of App C 4.3. It is also acceptance
scenario 3 of User Story 5 in `spec.md`, and no entry of this package
said so. What was put to the owner therefore understated what the loss
departs from: if it stands, a scenario of the spec is not met as
built in its last clause. W23-5 and W23-11 say it now, F246 names the
scenario, and the lines of this package in `tasks.md` do too. Nothing
a node does is changed, no test is changed, and `spec.md` keeps its
text: which of the two changes is the owner's.

## WP24 — TCP network III: limits, admission policy, eviction, backoff

Starting commit `54ae122`. The package has a decision record, ADR 0056
(`docs/decisions/0056-connection-manager-admission-policy-network-seam.md`),
and what it decides, where it departs from the design's documents
(twelve items, with F256 to F260 of `analysis.md`, addendum 39) and what
it leaves to the owner are recorded there and not repeated here. This
section has what a decision record does not: the files, the tests and
how each was shown able to fail, and what later packages find. The
review of the package changed four of its rules and added four items
to the ADR's list (W24-4; addendum 40, F261 to F275), and the check of
its fixes completed one of them (W24-5; addendum 41, F276); W24-1 to
W24-3 are as the package left them, but for the lines marked as of
the review.

The TCP network now answers a registered peer only when a session with
it has a use to the node, holds the handshakes under way in a table that
evicts its oldest, bounds how often a source and an identity come and
what a peer may send class by class, closes a session of which nothing
is heard, paces the recovery exchange for the node as a whole, leaves a
peer alone after a violation, holds so many sessions and has one more
take the place of the longest idle and never that of a linked peer, and
leaves alone for a doubling time what a dial did not reach. Nothing
builds a node on it yet: `Node::new`, `NodeState::new`, the in-memory
network and the experiments are as they were, and the six pin tests pass
with their recorded digests. No dependency changed and the lock file is
as it was.

### W24-1 — files beyond the plan's list

The plan lists `src/network/tcp/{limits,manager,dial}.rs`,
`src/network/directory.rs`, `src/state.rs`, `src/node.rs`,
`tests/tcp_transport.rs` and the ADR. Also changed or new:

- `src/network/tcp/admission.rs`, new: what is remembered of those the
  node holds no session with (`Source`, `Pending`, `Rates`, `CoolOffs`,
  `Unreached`, `Backoff`, `Book`), with no I/O and no clock.
- `src/network/tcp/peer.rs`: the accepting side asks the policy, the
  cool-off and the rate of sessions; the reader counts what the peer
  sends by class and answers a Ping; the writer writes a Ping and asks
  the node's pace for the recovery queue; a session's handle keeps when
  it was established and when a protocol message last went either way;
  the parting of a session the node does not hold.
- `src/network/tcp/mod.rs`: `TcpConfig::jitter_seed`, the book and the
  maintenance task, the listener's loop with places in the table.
- `src/network/tcp/frame.rs`: the three attributes that expected dead
  code on the Ping and Pong payloads are gone; no other line changed.
- `src/network/tcp/fabric.rs`: the text of `Fabric::accept` says what
  the address it reports has to be (ADR 0056, "What a second fabric
  would need of these limits"). No line of code changed.
- `src/network/tcp/tests.rs`, and new beside it
  `src/network/tcp/tests/{limits,room,backoff}.rs`: the in-crate tests
  of the package; five tests of WP22 and WP23 that sent again to a peer
  a moment after a dial to it had failed now wait the peer's wait out
  first (W24-2).
- `src/network/mod.rs`, `src/network/probe.rs`:
  `NetworkSender::attach_session_policy`; the probe keeps the policy it
  was given.
- `src/state/epoch.rs`: `share_a_prepared_topic`, read-only.
- `src/state/tests/cip_session_policy.rs`, new, with its line in
  `src/state/tests/mod.rs`, and a helper in `cip_link.rs`.
- `src/lib.rs`: the paragraph on `TcpNetwork`.
- `docs/decisions/README.md`, `specs/018-cip-reference-node/tasks.md`,
  `analysis.md` and this file.

EXP: two read-only getters on `NodeState` (`session_admissible`,
`linked_peers`) and one on the epoch state; nothing the experiments run
reads them.

### W24-2 — the tests: the plan's list, which were written first, shown to fail

**The plan's list, and the test for each** (in
`src/network/tcp/tests/limits.rs` unless a file is named):

- a full pending table evicts the oldest and the newest proceeds:
  `a_full_table_of_handshakes_evicts_the_oldest_and_the_newest_proceeds`,
  and on the table alone
  `a_full_table_evicts_the_oldest_and_the_newest_proceeds` and the
  property `the_table_stays_within_its_bounds` (`admission.rs`); a
  source's own bound, at four and at a fifth,
  `a_source_has_four_handshakes_at_once_and_a_fifth_is_closed`.
- a third pending hello for one claimed identity evicts the oldest of
  the three: `a_third_hello_for_one_identity_evicts_the_oldest_of_the_three`,
  and `a_third_claim_of_one_identity_evicts_the_oldest_of_the_three`
  (`admission.rs`).
- a registered but inadmissible peer is refused:
  `a_registered_but_inadmissible_peer_is_refused`, with
  `before_the_node_gives_its_answers_a_registered_peer_is_answered`.
- a linked peer and a young session are never evicted (`tests/room.rs`):
  `a_linked_peer_is_never_evicted_in_favour_of_a_stranger`,
  `a_young_session_is_never_evicted` (a millisecond before
  `eviction_min_age` and at it), and what does give way,
  `a_full_table_of_sessions_evicts_the_longest_idle_and_the_newcomer_proceeds`.
- with nothing evictable the newcomer gets `Close(Busy)`, and a linked
  peer never does (`tests/room.rs`):
  `a_linked_peer_is_taken_over_the_bound_and_never_told_busy` (at the
  headroom and one past it), `a_session_the_node_dialled_is_taken_over_the_bound`,
  `the_sessions_peers_opened_have_a_bound_of_their_own`,
  `a_session_with_no_link_for_a_minute_is_closed_with_close_unlinked`,
  `so_many_sessions_take_the_time_to_say_why_they_close`; on sockets
  `a_node_with_no_room_does_not_take_one_more_session`
  (`tests/tcp_transport.rs`).
- per-class inbound limits: the eleven tests from
  `link_messages_beyond_their_burst_wait_and_arrive_in_order` to
  `the_bytes_of_an_unknown_kind_count_as_published_bytes`, each at its
  burst and one past it; the bucket itself in `limits.rs`, with three
  properties.
- cool-off after a violation:
  `a_peer_is_left_alone_for_a_minute_after_a_violation` (a millisecond
  before the minute and at it),
  `a_reported_peer_is_left_alone_and_a_bad_tag_is_held_against_nobody`,
  `a_dial_that_reaches_a_peer_left_alone_meanwhile_gives_no_session`;
  how often a source and an identity come,
  `a_source_opens_sixteen_connections_at_once_and_two_more_a_second`,
  `an_identity_opens_so_many_sessions_in_a_time`.
- the backoff sequence is repeatable under `jitter_seed` and keyed by
  identity and address (`tests/backoff.rs`):
  `the_sequence_of_waits_is_repeatable_under_the_seed`,
  `a_peer_that_was_not_reached_is_left_alone_for_its_wait`,
  `a_wait_is_kept_for_each_address_of_each_peer`,
  `a_name_that_did_not_resolve_is_not_asked_for_again_while_it_waits`,
  `a_name_that_gives_no_address_did_not_resolve`,
  `a_session_that_did_not_last_is_a_failure_of_the_peer`,
  `a_session_the_peer_opens_is_taken_while_the_node_waits_to_dial_it`,
  `a_dial_that_could_try_nothing_is_no_failure_of_the_peer`,
  `a_peer_whose_addresses_all_wait_is_left_alone_until_the_first_may_be_tried`,
  `a_dial_whose_time_ran_out_comes_to_the_other_endpoints_next_time`,
  `the_addresses_of_a_dial_that_tried_them_all_wait_as_long_as_the_peer`,
  `an_address_that_was_reached_starts_again_from_the_first_wait`,
  `a_dial_that_reached_the_peer_is_no_failure_of_it`,
  `a_dial_to_nothing_it_may_dial_is_a_failure_of_the_peer`,
  `a_failure_is_forgotten_two_minutes_after_its_wait`,
  `a_node_that_shuts_down_holds_nothing_against_its_peers`; each wait
  is tried a millisecond before its end and at its end. On the book
  alone, five tests and two properties in `admission.rs`; the function,
  `the_wait_doubles_with_every_failure_up_to_the_most` and a property
  in `limits.rs`; on sockets
  `a_peer_that_was_not_reached_is_not_dialled_again_at_once`.
- a ping timeout closes with `Close(Timeout)`:
  `a_peer_that_sends_nothing_for_a_minute_is_closed_with_close_timeout`,
  with `a_session_that_wrote_nothing_for_twenty_seconds_writes_a_ping`,
  `a_ping_is_answered_and_pings_beyond_the_count_are_not`,
  `any_frame_of_the_peer_starts_the_minute_again`,
  `the_time_a_frame_waits_for_the_node_is_not_the_peers_silence`,
  `two_nodes_with_nothing_to_say_keep_their_session`.
- two outstanding recovery requests per peer:
  `two_requests_of_the_recovery_exchange_pass_at_once_and_the_third_waits`,
  `the_answers_of_the_recovery_exchange_are_bounded_in_number_and_in_bytes`.
- `session_admissible` truth table through the core
  (`src/state/tests/cip_session_policy.rs`): a pending dial, a candidate
  that passes the gate and one that does not, a topic without a gate, a
  selected peer whose session was lost (the row the note from WP21
  asked for), a node with no room for one more link, a member of a
  prepared epoch, a prepared epoch in which
  the node is withdrawing, none, and the phase; every linked peer
  admissible, as a property.
- recovery frames are paced node-wide and never delay a data frame on
  another session:
  `recovery_frames_are_paced_for_the_whole_node_and_delay_no_other_frame`,
  `by_default_a_burst_of_answers_is_not_held`.

**Written first, and not.** The package was built in two runs. The
tests of the backoff were written and placed before any of its code and
failed to build for want of it (`Backoff`, `backoff_delay`,
`jitter_seed`, the three limits, the count); the code followed. The
first run left the code for the bounds on sessions written and
uncommitted with no test of it: its tests (`tests/room.rs`) were written
after, which departs from the constitution's Principle II as W22-11 and
W23-10 did. For the four commits of the first run the order in which
tests and code were written is not recorded.

**Shown to fail.** Every rule was changed alone, the tests of its file
were run, and the change was undone:

- the bounds on sessions and the eviction: 25 changes (a linked peer
  evictable, a young session evictable, each bound off by one, the most
  recent evicted, no headroom, a linked peer told busy, the node not
  told, the grace off by one, and so on); each failed at least one test
  of `tests/room.rs`. One of them is the rule of F257.
- the backoff: 57 changes in `limits.rs`, `admission.rs`,
  `dial.rs`, `manager.rs` and `mod.rs` (the doubling, the most, the
  random part and its seed, each wait a millisecond longer and shorter,
  what is forgotten and when, what a dial passes over, what counts as
  failed, the rule for a dial whose time ran out, the shutdown); each
  failed at least one test. Three of them failed none at first: the
  peer left alone until the last and not the first of what a dial
  passed over, an address that was reached keeping its failures, and a
  dial that reached the peer counting against it all the same. Each
  has a test now and fails it:
  `a_peer_whose_addresses_all_wait_is_left_alone_until_the_first_may_be_tried`,
  `an_address_that_was_reached_starts_again_from_the_first_wait` and
  `a_dial_that_reached_the_peer_is_no_failure_of_it`.
- the rules of the first run (the truth table, the policy, the table of
  handshakes, the rates, the cool-off, each class's count, the Ping, the
  time without a frame, the pace): 31 changes, each of which failed
  at least one test but one. A member whose pair passes the gate, at a
  node with no room for one more link, could be made inadmissible and
  no test failed: the truth table had no row for it.
  `a_node_with_no_room_for_a_link_still_admits_the_session` is that
  row, and fails under the change.

**Tests of earlier packages that changed.** Five tests of WP22 and WP23
sent a peer a message a moment after a dial to it had failed, and found
it dialled: `a_peer_with_no_endpoint_is_a_peer_that_does_not_answer`,
`a_dial_that_panics_is_a_dial_that_failed`,
`a_session_the_peer_opens_takes_the_frames_that_wait_for_the_dial`,
`an_unregistered_initiator_is_refused` and
`the_name_lookups_in_flight_are_bounded`. Each now lets the longest wait
the peer can have pass before it sends again (`wait_out`); the first
also asserts that a send before that is dropped and starts no dial.
(Since the review the last of the five waits for nothing: a name that
could not be asked for has not failed, W24-4.)
What each of them tests is unchanged. On sockets
`an_unregistered_initiator_is_refused` runs its dialler with no wait
between dials (`backoff_base` of nothing).

### W24-3 — what later packages find

- **`TcpConfig::jitter_seed`** is a field, `None` in every literal but
  the tests'. The configuration of DESIGN 15.2 has `jitter_seed = 7 #
  optional; tests only`; the package that reads the configuration
  passes it through.
- **`eviction_min_age`** is 5 s by default; the package that builds a
  node from its configuration sets it from the interval it polls the
  chain with (ADR 0056, item 10), so that on a devnet that polls every
  200 ms a session is not held against eviction for five seconds, and
  on a chain polled more slowly it is held long enough.
- **Several nodes on one address are one source** (of the review,
  F275). The places for handshakes, the rate of connections and the
  cool-off after a violation are counted for an IPv4 address or an IPv6
  /64. A network of several nodes on one host, all on the loopback
  address, has together four handshakes under way at a node
  (`max_pending_per_source`) and sixteen connections at once and two
  more a second (`accept_rate_per_source`), and a violation by one of
  them keeps all of them from opening a connection to that node for
  `violation_cooloff`. Such a set-up raises the two limits in its
  settings; for the cool-off see F266 and the ADR's "What is put to the
  owner".
- **`stay_gap`** (of the review, F262) is a limit of its own, 60 s: a
  peer that is back within it is as old as it was for
  `eviction_min_age`. It need not follow the interval the chain is
  polled with; it has to be longer than a peer takes to open its
  session again.
- **`dials_failed`** counts a session the node dialled and had no room
  for (of the review, F267), and `dial.failed` gives `no_room` as its
  cause.
- **`TransportStats`** has twelve counts more: `pings_sent`,
  `pongs_sent`, `sessions_timed_out`, `frames_delayed_inbound`,
  `handshakes_evicted_inbound`, `sessions_refused_rate`,
  `cooloffs_started`, `dropped_outbound_cooloff`,
  `sessions_refused_capacity`, `sessions_evicted`, `sessions_unlinked`
  and `dropped_outbound_backoff`. A status report that names counts
  names these.
- **The logs**: `session.established`, `session.closed` and
  `dial.failed` are at info. `session.short` (debug) says that a session
  ended before `stable_after` and how long the peer waits.
- **A send to a peer that waits is dropped** and returns no error, like
  a send to a peer that cannot be reached. A caller that wants to know
  reads `dropped_outbound_backoff`.
- **The tokio feature `process`** is not added (ADR 0056,
  "Dependencies").
- **What is put to the owner** is in the ADR's section of that name:
  the rule for `PeerDisconnected`, the loss in a simultaneous open and
  the scenario of `spec.md` it departs from, the node's own dial beside
  a session the peer opened, the Ping at a refusal, the oldest dropped.

### W24-4 — the review of the package: what it found and what changed

Sixteen findings from the reviewers, fifteen once the two that say the
same thing are counted once: F261 to F275 in `analysis.md` (addendum
40), one of them a blocker and three major. Each was checked against
the code, the design and the CIP before anything was changed. All
fifteen are confirmed and none is rejected. The code and the tests
changed in four commits (`d3dc183`, `e2a0121`, `128dbe6`, `6b33635`);
the records in the one after them.

- **The blocker, and a correction of the design** (F261). DESIGN 13.2
  step 3 counts the handshakes that claim one identity whatever their
  source, and has a third close the oldest. Built so, two Hellos from
  anywhere, which need no key, closed the handshake the named peer had
  under way, every time it tried; DESIGN 17 has "Unauthenticated input
  never affects another connection". The test of the plan's own line
  asserted the eviction. Now a claim counts and evicts among the
  handshakes of its own source only (`Pending::claim`). The plan's
  line "a third pending hello for one claimed identity evicts the
  oldest of the three" holds for three from one source, and
  `a_third_hello_for_one_identity_evicts_the_oldest_of_the_three` and
  `a_third_claim_of_one_identity_evicts_the_oldest_of_the_three` say
  so; from elsewhere nobody is evicted
  (`hellos_that_name_a_peer_from_elsewhere_do_not_close_its_handshake`,
  `a_claim_from_another_source_evicts_nobody`). ADR 0056, item 13.
- **The age of a session is that of its peer's stay** (F262). The
  review's proposal, to keep the age across a replacement, does not
  cover a peer that closes its session and opens the next, which
  replaces nothing; a second test has that case. The age is kept with
  the peer for `stay_gap` after its session ended
  (`admission::Stays`, in the book, at most `max_remembered` entries,
  pruned by `maintain`; when it is full the stay that ended first is
  forgotten). `PeerEntry::since` is the stay's start in the
  transport's milliseconds; `make_room` reads it. A new limit,
  `stay_gap`, 60 s, with its line in the test of the defaults. ADR
  0056, item 14.
- **Which ends count for the backoff** (F265). `session_ended` is told
  whether the peer ended the session (`End::Lost`,
  `End::ClosedByPeer`); `session_lasted` counts a failure only then,
  and forgets the peer's failures after a session that lasted in
  either case. This departs from App C 2.7.5, which counts every end
  without replacement. `PeerEntry::unlinked_since` is cleared at
  every install: the minute for a link is the session's. ADR 0056,
  item 15.
- **A name that could not be asked for** (F263). `addresses_of` waits
  for a place for `dns_timeout` and, with the place, gives the
  resolver `dns_timeout` again. Without a place the name is passed
  over (`Attempts::not_tried`), nothing is written into the book for
  it, and `dial.name_not_asked` is logged at debug. ADR 0056, item 16.
- **The rule for a dial whose time ran out** (F264). What the dial
  tried is held until twice the peer's wait from now, and "more to
  come to" is true while an endpoint or an address of a name is left.
  `dial_is_over` also no longer holds the peer to a wait that is
  already over.
- **A dial that found no room** (F267) goes through `dial_failed`.
- **Kept against the constitution's standard, with its reason**
  (F274). `without_a_seed_two_books_differ` asserts on random parts
  the operating system drew, and has no seed to record; "tests MUST be
  reproducible from a recorded seed". It stays: no other test fails
  when a book that was given no seed uses a fixed one, and that fault
  would have every node that lost a peer come back to it at the same
  moments. It fails with correct code with a chance of 501 to the
  power of −20. Both of its assertions hold for any draw but that one.
- **Put to the owner and not changed** (F266): the cool-off of a
  source. ADR 0056, "What is put to the owner".
- **The tests that were missing** (F268 to F273), each a single change
  to the code that left every test passing:
  `a_second_session_with_a_peer_held_makes_nobody_else_give_way`,
  `the_dial_to_a_peer_whose_session_gave_way_goes_on`,
  `a_node_that_shuts_down_makes_no_room`,
  `so_many_sessions_take_the_time_to_hear_that_the_node_is_busy`
  (`tests/room.rs`);
  `a_claim_that_is_not_proven_uses_up_nothing_of_what_the_identity_may_open`,
  `a_handshake_of_a_peer_left_alone_meanwhile_gives_no_session`, and
  the source in
  `a_reported_peer_is_left_alone_and_a_bad_tag_is_held_against_nobody`
  (`tests/limits.rs`); the node itself in
  `a_member_of_a_prepared_epoch_is_admissible_before_its_install`,
  and `every_linked_peer_is_admissible` without the assertion that
  restated the code (`cip_session_policy.rs`).
- **Written first.** For F261 to F265 and F267 the tests of what a
  node does were written and run before the code changed, and failed
  on the code as it was: eleven tests, two of them tests of the
  package that were changed (the bound on lookups, and the count
  asserted for a dial with no room). The tests of the table and of the
  new map on their own (`admission.rs`) were written with the change.
- **Shown to fail.** For F268 to F273 the changes the review named
  were made one at a time in the checkout and undone: a session
  beside one held counted as one more; room made during a shutdown;
  an evicted peer's entry removed with a dial under way; `Close(Busy)`
  outside the bound on partings; the rate charged before the proof;
  the report cooling no source; a cooling peer's own session taken;
  the node admissible to itself. Each fails the test named above. Two
  more of the fixes were checked the same way: an eviction that does
  not remember the stay, and a minute for a link that is not begun
  again at an install. One change fails no test: an evicted peer's
  entry never removed at the eviction. The entry is removed when the
  evicted session's task ends, a step of the scheduler later, so the
  two cannot be told apart from outside; the assertion that nothing
  is kept for the peer that went fails when neither removes it.
- **Tests of the package that changed.** The two of the plan's line on
  a third Hello (one source now);
  `the_name_lookups_in_flight_are_bounded` (four sends with no wait
  between, nothing held against the peer);
  `a_session_the_node_dialled_is_taken_over_the_bound` (the count of
  dials that failed); `the_table_stays_within_its_bounds` (the bound
  for each source and identity).
- **Counts.** 2,398 tests in the library where there were 2,379:
  nineteen more, four of them in `admission.rs`, one in `tests.rs`,
  and four, three and seven in `tests/backoff.rs`, `tests/limits.rs`
  and `tests/room.rs`. 15 in `tests/tcp_transport.rs`, none changed.

### W24-5 — the check of the fixes: a dial cut off while a name waits for a place

One finding from the check of the fixes for F261 to F275 (`d3dc183` to
`f12493e`): F276 in `analysis.md` (addendum 41), major. F263 was
resolved in part. Checked against the code and by tests written first:
confirmed.

- **What was wrong.** `addresses_of` set `Attempts::at` to the name
  before it waited for a place. A wait that ran to its end took the
  name out again (`Attempts::not_tried`); a dial whose time ran out
  during the wait did not, and `dial_is_over` counts what a dial was
  at as not reached. The name was written into the book as failed
  without the resolver having been asked, and its peer with it.
- **What is built.** `Attempts::at` is set when the place is had.
  `Attempts::waits_for_a_place` is true for the wait and for nothing
  else. `dial_is_over` reads it and, when it is set, passes the name
  over as of now (`Attempts::not_asked`, which is what `not_tried`
  was, and no longer touches `at`). With nothing failed, the peer is
  then held to no wait and has not failed, whatever was passed over
  before; with something failed, the peer fails for that as ever and
  the name is not among it. ADR 0056, item 16.
- **Not changed.** The dial that follows a dial cut off in this wait
  looks at the peer's endpoints from the first again: the rule for a
  dial whose time ran out with more to come to (F264) is for what the
  dial did not come to, and a name it came to and could not ask for
  is passed over like one whose wait ran to its end. Such a dial
  still takes its whole time, counts in `dials_failed` and drops what
  waited for it (F240).
- **Written first.** Four tests, each failing on the code as it was:
  `a_dial_cut_off_while_a_name_waits_for_a_place_has_failed_nothing`
  (four names, the default budget of 15 s),
  `a_dial_cut_off_in_the_middle_of_a_wait_for_a_place_has_failed_nothing`
  (three names, 12 s),
  `a_dial_cut_off_in_its_first_wait_for_a_place_has_failed_nothing`
  (one name, 3 s: nothing passed over before) and
  `a_name_that_waits_for_a_place_when_the_time_runs_out_is_not_among_what_failed`
  (two addresses where nothing answers, then the name, 12 s). Under
  the paused clock of the tests a wait for a place and a budget that
  end at one moment end with the wait first, so the cut falls in the
  fourth wait with the default limits and in the middle of a wait
  with the shorter budgets.
- **Shown to fail.** Five single changes to the fix were made in the
  checkout and undone, and each fails a test: the name made what the
  dial is at before the wait (five tests, the bound on lookups among
  them); `dial_is_over` not reading the mark (the test with one
  name: with more names, one passed over earlier hides it); the mark
  never set (the same test); the mark not taken off once the wait is
  over (`a_name_that_was_asked_for_does_not_wait_for_a_place_any_more`,
  written for it with the change); the mark read the wrong way round
  (three tests).
- **Counts.** 2,403 tests in the library where there were 2,398: five
  more, all in `tests.rs`. 15 in `tests/tcp_transport.rs`, none
  changed.

## WP25 — Configuration, command skeleton, key commands

Starting commit `6283c1f`. The package has a decision record, ADR 0060,
and the corrections to the design are there, under "As built by WP25":
twelve numbered differences, each with what the design has, what was
built and why. This section has what the record points here for: where
each correction is, how the tests were shown to be able to fail, one
commit message that names a crate wrongly, and what later packages take
up. `Node::new`, `NodeState::new`, the experiments and the bytes of the
prototype profile are untouched: the prototype's command is its former
`main` moved, with the flags it had, and the six pin tests pass with
their recorded digests. `serde_json` became a dependency of every build
and `Cargo.lock` did not change. Nothing under `src/network/tcp/` was
changed.

### W25-1 — the corrections, and where they are

ADR 0060, "Where the design documents differ, and what was built":

1. `Command` has `Key` and `Prototype`; `run`, `devnet` and `ctl` come
   with the packages that build them. All five exit codes exist.
2. `NodeConfig.epoch` is the engine's `EpochConfig`, with
   `max_hold_epochs`.
3. The keys of `[transport.limits]` follow the transport as this tree
   has it. A limit of DESIGN 13.4 that it has no field for is checked and
   kept in `PendingTransportLimits`, and `transport.jitter_seed` in the
   section, for WP28 to map (`tasks.md`, the note at WP28). The
   configuration builds no `TcpConfig`.
4. Bounds the design does not state: the size of the file
   (`ConfigError::FileTooLarge`, a fifth variant), every time, count,
   queue and rate, the number of publisher keys, the form of the name of
   the token's variable, a second indexer that is another one, and a
   token file only with a TCP address.
5. `delivery_record` is not a key: a configuration always has
   `NotificationsOnly`.
6. The validated types cannot hold an invalid value (`NonZeroUsize`,
   `PopulationRange`, `Ratio` with private fields, `LoopbackAddr`), and
   every section derives `PartialEq` and `Eq`.
7. `IndexerNotBuilt` is decided from a `Build` value, so that a build
   with every feature can test it.
8. An indexer's address is held to `chain::koios::check_base_url`, which
   is stricter than the design's sentence.
9. `parse(text, base)` takes the directory paths are resolved against.
10. The tests of the configuration are in `src/config/tests.rs`.
11. `prototype` starts tracing with `try_init`.
12. `tokio`'s `process` feature is not added by this package.

### W25-2 — the tests: first where a test could run, and shown to fail everywhere

- **The command line.** The five tests of `prototype` in
  `tests/cli_commands.rs` were written before `main` was changed and
  failed against the flat binary. The first run of them did not end: the
  flat binary took the former flags and started a node that waits for a
  signal. The helper that starts the binary has had a deadline since,
  after which it stops the process and fails the test. The nine tests of
  `key` were written before the command was wired in, and all nine
  failed against the binary without it.
- **The configuration.** Its tests were written before `raw.rs` and
  `validate.rs` existed, with the types of `mod.rs`, and did not compile
  without them. A test that does not compile has not been seen to fail
  for its reason. So, with the code finished, 48 single changes were made
  to `validate.rs`, `raw.rs` and `mod.rs`, one at a time or in batches of
  changes that no one test covers together, and the tests run after
  each: a bound moved by one, a relation inverted, a check removed, a
  part of the digest left out or two parts exchanged, a fraction not
  reduced, a key that a chain source requires not required, a key of the
  other chain source not refused, a default changed, a table allowed
  unknown keys, an empty path accepted, any address taken for a loopback
  one, the size check and the regular-file check removed. Every change
  made at least one test fail, and the test that failed was one written
  for the rule changed. None survived. One check was found to be covered twice and simplified
  (the length of a hash is what `hex::decode_to_slice` checks).
  *Corrected by the review of the package (W25-5, F326, F327)*: none of
  the 48 survived, and the 48 were not all there was. Two bounds moved
  by one were not among them and passed every test (the longest name of
  the token's variable; a redial interval of one slot), and of the
  parts of the digest left out, the ones tried were caught by the
  pinned vectors and not by the property written for the purpose,
  which let four pass.
- **The key commands.** The unit tests of `src/cli/key.rs` were written
  with the module. Fifteen single changes, each run by itself: the two
  files of `generate` allowed to be one; the public file's path not
  looked at first; the two printed lines exchanged; the key printed only
  when the public file was written; each of the two exit codes given for
  the other; the proof made for another operator, and by another key; a
  refusal to overwrite ignored; the seed printed; an operator hash with
  more digits accepted; the public file not written; the error not
  written; the flush of each result removed. Each made its test fail.
  The last two were found by the list and had no test before it: a
  result that stays in a buffer was not a failure of the run
  (`a_result_that_stays_in_a_buffer_is_a_failure_of_the_run`).
- **The pinned values come from outside the crate.** The four profile
  digests were computed by a separate program from the formula of DESIGN
  15.2. The public key of the seed of 32 bytes `0x01`, its Bech32 text
  and its registration proof for the operator hash of 28 bytes `0xdd`
  were computed by another Ed25519 implementation over the 90 bytes
  `LP("pubsub/register/v1") ‖ LP(node id) ‖ LP(operator)`.
- **Counts.** 66 tests of the configuration, of which seven are
  properties; 15 of the key commands; the six flag tests of the
  prototype, moved; 14 process tests. 2,403 tests pass in the library
  where 2,316 did, and none in the binary where six did: the six flag
  tests were tests of `src/main.rs` at `6283c1f` and are tests of the
  library since the package's first commit. The library gained 87 (66,
  15 and the 6 moved). The gates pass at each of the package's
  commits. *Corrected by the review of the package (F332)*: this entry
  had "where 2,322 did", which is the library after the first commit.

### W25-3 — a commit message that names a crate wrongly

The message of `cdf41fb` (`serde_json` a dependency of every build)
lists `tracing-serde` among the crates that ask for `serde_json`. It
does not: `cargo tree --all-features -i serde_json` shows this crate,
`tracing-subscriber` and `ureq`. The lane does not amend or rebase.
ADR 0060 has the correct list, and the rest of the message stands: the
features enabled are `default` and `std`, and the lock file did not
change.

### W25-4 — what later packages take up

- **WP28**: the eighteen limits in `PendingTransportLimits` and
  `transport.jitter_seed` are to be mapped onto the transport once
  WP24's fields are in the same tree; `command_queue` is to be removed
  from the file format if the transport has no manager task then
  (W23-7); the two relations between limits are to be checked against
  the defaults; the sentence in `docs/configuration.md` that the
  transport does not act on those keys goes with the mapping. The
  runtime builds the `TcpConfig`, opens the key files and the data
  directory, and reads the indexer's token from the variable the file
  names. `tasks.md` has the note.
- **WP27**: the token file is a path in the configuration. Reading it
  with a bound, its mode, and comparing a token are the interface's.
  Since the review (W25-5) the configuration refuses a token file, a
  socket and a node's directory at the stated path of a secret key
  file. It follows no link and opens nothing, so the interface, which
  opens the token file, is where a file that *is* a key file by
  another path can still be refused (by what it holds: the text of a
  secret key begins with `pubsub_sk`).
- **WP28, WP29, WP30**: `Run`, `Devnet` and `Ctl` in `cli::Command`.
- **Not decided here**: whether a file may one day state a key this
  version does not know and be read all the same (a file shared between
  versions). Today it is refused, as DESIGN 15.2 has it.

### W25-5 — the review of the package: what it found and what changed

Seventeen findings from the reviewers, thirteen once those that say
the same thing are counted once: F320 to F332 in `analysis.md`
(addendum 53), two of them major. Each was checked against the code,
the design and the CIP before anything was changed. All thirteen are
confirmed, F329 in part. The code and the tests changed in two commits
(`c18d577`, the configuration; `95e3d0c`, the commands); the records
in the one after them. ADR 0060 has the corrections to the design
(difference 4, extended; difference 13, new).

- **The major in the code** (F320). A refusal of text that is not a
  configuration showed the text. `ConfigError::Parse` holds the
  parser's error, whose message has the line it stopped at and whose
  debug form has the whole file, and `load` reads any regular file of
  UTF-8 text: a secret key file named as the configuration was shown
  in full. Three tests were written first and failed on the code as it
  was. A node's configuration is now refused with
  `ConfigError::Syntax`: the file, the line and the column (from 1,
  the column in characters), and the parser's sentence without the
  value it found. Which sentences repeat a value was read in the
  parser's source (`toml` 0.8.23, `toml_edit` 0.22.27): serde's
  "invalid type", "invalid value" and "unknown variant" do, and they
  end in what was expected; the others name keys and tables at the
  most. The three are cut at the *last* "expected", since a value can
  hold the word. Because the list was read from one version of the
  parser, a property guards the next: a marked text or number put at
  any key of the every-key file is in no refusal. **This departs from
  `design/runtime-devnet.md` 2.3**, which has "an unknown key anywhere
  is `ConfigError::Parse`". The registry loaders of the prototype
  profile keep `Parse`, and what they print is unchanged.
- **The major in the page** (F321). `docs/configuration.md` gave the
  digest's length prefix as eight bytes. It is four. Recomputed outside
  the crate for the page's own file, both ways; only four bytes give
  the digest the page quotes.
- **Three rules a file slipped past** (F322, F323, F324), each with a
  test written first and seen to fail (the three rules were then taken
  out together and the three tests failed, each for its rule).
  - The second indexer is compared with the first by scheme, host, port
    and path, not as two strings. `chain::koios::check_base_url`, which
    WP37 owns and the reader uses, is not changed.
  - `transport.limits.max_frame_payload` has a floor of 263,168 bytes
    (`config::MIN_FRAME_PAYLOAD`). The figure is the design's own
    (`design/recovery.md`, "From area C": the frame cap is at least
    `MAX_RESPONSE_BYTES + 1,024`), and a test measures the longest
    response of each kind and the longest published message against
    it. The every-key fixture stated 70,000, below a recovery response,
    and states 300,000; its four queues follow, since a queue has room
    for one frame. **A file that states a smaller frame size was
    accepted by the package as first built and is refused now.** The
    transport's own `effective()` still takes any value from 1 for a
    `TransportLimits` built in code, which the tests of the transport
    use; the floor is the file format's.
  - The token file, the control socket and the node's directory are
    refused at the stated path of a secret key file. The comparison is
    of paths as the file states them; W25-4 has what that leaves to
    WP27.
- **`key generate`** (F325) compares its two paths with the directory
  of each resolved by the system. What it does not find: two names
  that differ in letter case on a file system that takes them for one.
  The command then fails late, as before the fix: the key is printed
  and the message names the file that was written.
- **Tests that could not fail** (F326, F327, F328). The first was
  shown here by single changes to the code that the property let
  pass; the second by the review's two changes and by reading; the
  third by reading. After the tests were changed, each change fails.
  - Nine lines taken out of `ProfileSection::digest`, one at a time:
    the property of the package passed with four of them (the
    numerators, the denominators, either end of the population). The
    new property fails for each of the nine. It needs fractions either
    of whose terms can change alone, so it draws none that is zero or
    a half, and a range of more than one number.
  - `name.len() <= 128` made `<`, and `slots == 0` made `slots <= 1`:
    no test stated either accepted edge, and each change now fails the
    test that gained it.
  - The count of tables was an array's length compared with itself
    plus one. The list is now compared with the tables found in the
    every-key fixture.
- **The process tests of `prototype`** (F329): a topic registry that
  cannot be read, and an interrupt of a running prototype. Two single
  changes of an exit code fail one of the two new tests each, and
  none of the fourteen there were. The interrupt test reads `/proc/<pid>/status` to see
  that the process catches the signal before sending it, and sends it
  again every few milliseconds until the process ends; it is compiled
  on Linux only. Not tested, and said so: that `Node::shutdown` is
  awaited where the node was dropped (a change back passes every
  test: one node, in one process, on an in-memory network, has no
  peer to be told), and the failures of the strategies and of the
  node's construction, which no flags that pass the check were found
  to reach.
- **Words** (F330, F331, F332): the crate documentation says "a key
  the format does not know" and names the keys that are read and not
  acted on yet; `cli` lists `key`; the help begins with what the
  program is; the counts of tests before the package are corrected in
  W25-2 and in `tasks.md`.
- **How the single changes were run.** In the checkout, one at a
  time (the three rules of F322 to F324 together, each with a test of
  its own), by a script that changes one file, runs the tests named
  for the change and restores the file, the checkout's own build
  directory being the only one the disk has room for. Twenty-one
  changes: nine
  to the digest, two edges, the frame floor moved by one, two to the
  cutting of a value from a refusal, the three rules taken out, three
  to the prototype's exits and one to the comparison of the key
  command's paths. One survived, the change of `shutdown` back to
  `drop`, as above. A property that fails writes a file under
  `proptest-regressions/`; those the changes caused were removed, and
  none is in the tree.
- **A property of another package failed once in the gates** (F333).
  `two_nodes_come_to_hold_the_same_links_whatever_becomes_of_their_sessions`
  (WP23) failed in one of the five runs of the whole suite made here,
  on a case it drew: the smaller key left with an active link and the
  larger with none. The case fails in every run once proptest's line
  for it is in `proptest-regressions/`; the line and the case are in
  `analysis.md`, addendum 53. Nothing of this package touches the
  state or the network, the case was not looked into here, and the
  file is not in the tree, where it would fail the gates of every
  commit. It is reported for the lane that holds WP23 and WP24.
- **Counts.** 75 tests of the configuration (66 before), of which
  nine are properties; 16 of the key commands (15); 18 process tests
  (14). 2,413 tests pass in the library where 2,403 did. The six of
  the pin pass with their recorded digests, and `Cargo.lock` is
  unchanged.

### W25-6 — the check of the review's fixes: one refusal that showed a value, and the command that still printed a key file

Two findings from the check of the fixes of W25-5, F334 and F335 in
`analysis.md` (addendum 54), and a third made while the second was
checked, F336. The first two are confirmed and resolved, in two
commits (`7a9b25c`, the configuration; `f31877c`, the command); the
third is not resolved and is put to the owner. ADR 0060 has
difference 14.

- **A value stated twice was refused with the value** (F334). W25-5
  gave the rule that no refusal repeats a value of the file, and the
  refusal of two `[[publisher]]` tables with one `key_file` printed
  the path. It names the two tables by their places in the file,
  counted from 1, and no path. The property that puts a mark at every
  key did not walk the tables of an array; it does, and puts the mark
  at one table or at the same key of each. The rule holds as
  `docs/configuration.md`, the module documentation and ADR 0060 state
  it, and no exception is written into them.
- **`prototype` printed a key file named as a registry file** (F335).
  The correction of W25-5 was to the reader of a node's configuration,
  which no command calls yet. The command that exists reads two
  registry files through loaders that keep the parser's error, and
  printed it: a secret key file made by `key generate` and named as
  either file was written to standard error in full. The correction
  is at the command and not in the loaders. `prototype` prints a
  loader's refusal through `config::without_the_text`, which gives a
  `ConfigError::Parse` back as a `ConfigError::Syntax` (the file, the
  line and the column, the parser's sentence without the value it
  found) and every other refusal as it is. The loaders return what
  they returned, the features that built them (001, 002, 013) specify
  `Parse` with the parser's error and their tests hold it, and the
  prototype profile keeps what it does: what changed is one message
  of one command, which DESIGN 15.1 has as "today's `main` body".
- **Where the place comes from.** The parser's error gives a place in
  bytes and does not give back the text it keeps, so a line and a
  column cannot be counted from it where the text is no longer at
  hand. They are read from the first line of the error's own text,
  "TOML parse error at line L, column C", which the parser writes
  whenever it has a place; two numbers are all that is taken. The
  version of the parser is held by `Cargo.lock`, and a test holds the
  place, so a version that words the line otherwise fails a test and
  does not silently print refusals without one.
- **What is put to the owner** (F335, F336; ADR 0060, difference 14).
  (1) Whether the two loaders should return `Syntax` themselves, so
  that no caller of the library can print the file: it changes what
  features 001, 002 and 013 specify and two of their tests. (2) A
  topic registry with a secret key written as an entry of `publishers`
  is refused with the entry, by `prototype`, in full; a node or a
  topic stated twice is printed with its name. The value is in the
  loaders' own sentences and the remedy is there. (3) The
  `experiments` binary prints a sweep description it cannot parse with
  the parser's error, so a key file named as its `--config` is shown.
  Until these are decided, "never logged" (DESIGN 17) holds for a key
  file that is named as the node's configuration or as a registry
  file of `prototype`, and not for a key written into a registry file
  or handed to `experiments`.
- **How the tests were shown to fail.** The test of the tables and
  the property were written before the refusal changed and failed
  with the path in the message; the two process tests were written
  before the command changed and failed with the key in standard
  error. The four tests of `without_the_text` were written with it,
  so nine single changes were then made in the checkout, one at a
  time, each restored after its run: the function made to give every
  refusal back as it is, the parser's sentence kept whole, no place,
  the line and the column exchanged, each of the two places the
  command calls it at turned back, each of the two table numbers
  counted from 0, and the path put back into the refusal. Each made
  at least one test fail; none survived. The files proptest wrote for
  the failing property were removed, and none is in the tree.
- **Counts.** 80 tests of the configuration (75 before), of which
  nine are properties; 16 of the key commands; 20 process tests (18).
  2,418 tests pass in the library where 2,413 did. The six of the pin
  pass with their recorded digests, and `Cargo.lock` is unchanged.

---

## WP27 — Local control interface and notification hub

Starting commit `92a9f61`. The package has no decision record of its own;
ADR 0060 has a section "As built by WP27" that says what exists, and
what differs from the design is recorded here. The package builds the
notification hub (`src/runtime/hub.rs`), the local interface in its
protocol 1 (`src/control/`: the values, the lines, the token file, the
server, a client), a handle on a node for the tasks that ask it
(`NodeHandle`), three read-only queries of the state, and the page for
whoever writes an application (`docs/local-interface.md`). It starts no
node and binds no socket in any command: `run` is WP28's and `ctl` is
WP29's. `Node::new`, `NodeState::new` and the experiments keep their
behaviour, no dependency changed and `Cargo.lock` is as it was, and the
six pin tests pass with their recorded digests. Under `tests/` one
existing file changed, the fixture `tests/common/cip.rs`, whose nodes
tell a hub beside the list they told before.

### W27-1 — files beyond the plan's list

The plan lists `src/control/{mod,codec,server,client}.rs`,
`src/runtime/{mod,hub}.rs`, `src/lib.rs`, the test, the fixtures and the
page. Changed or created beside them:

- `src/node.rs`: `NodeHandle` and `Node::handle` (W27-2), and the three
  queries as methods of the handle.
- `src/state/queries.rs` (new), `src/state.rs` (the module's line),
  `src/recovery/store.rs` (`MessageStore::lowest_held`),
  `src/state/tests/cip_queries.rs` (new) and `src/state/tests/mod.rs`:
  the three queries (W27-3).
- `src/control/token.rs` (new): the token and its file, apart from the
  server so that the client reads the file by the same rules.
- `src/control/codec/tests.rs` (new): the tests of the lines, in a file
  of their own as the crate's larger modules have them.
- `tests/common/cip.rs`: a `Member` has a `hub`, and the node's sink
  tells both the list of the fixture and the hub. No existing test reads
  differently for it.

### W27-2 — a handle on the node

**Design** (appendix E 2.5, 2.6): the server is spawned with the node,
and `RunningNode::shutdown(self)` calls `node.shutdown().await`.

**Built**: `Node::handle() -> NodeHandle`, a value that can be cloned and
that asks what the node's methods of the same names ask
(`publish_local`, `publish_signed`, `status`, `watch_status`, `id`).
The node's own methods go through the handle it keeps, so there is one
implementation. The three queries of W27-3 (`gap_report`,
`equivocation`, `retained_messages`) are methods of the handle alone:
nothing but the interface asks them.

**Why**: `Node::shutdown(self)` consumes the node, so the node cannot be
shared behind an `Arc` with the tasks of the connections, each of which
has to be `'static`. A handle does not keep the node running: after the
node was shut down or dropped, a request to publish through a handle is
answered `PublishRejection::NodeStopped` and the readings answer from the
state the node left. Three tests in `src/node.rs` hold this.

### W27-3 — `gaps`, `equivocation` and `messages` are answered in full

**Design**: the plan has the three "answer from what exists" and be
completed in WP36.

**Built**: what exists is enough to answer them, so they are answered:
`NodeState::gap_report` (the tracker's entries of one stream),
`NodeState::equivocation` (the two bodies the store holds at one
sequence number) and `NodeState::retained_messages` (below). Each reads
and changes nothing, and a node of the prototype profile answers each
with nothing. A publisher's standing is not looked at: what the store
holds was delivered when it was accepted. What WP36 still has is its
process scenarios and whatever they show to be missing; the note at
WP36 in `tasks.md` says so.

### W27-4 — one answer to `messages` is a page, bounded by bytes as well

**Design** (DESIGN 15.4): "at most 64 per request".

**Built**: at most 64 messages and at most 1,048,576 bytes of payload
between them (`MAX_MESSAGES_PER_REQUEST`, `MAX_MESSAGES_PAYLOAD_BYTES`),
and the answer has a field `next`: the sequence number to ask from for
the rest, or `null`. The two messages of one sequence number are taken
together or not at all, and those of the first sequence number held are
always taken, so a page makes progress whatever its bounds. The work is
by the messages taken and not by the width of the range
(`MessageStore::lowest_held`), so `first = 0, last = 2^64 − 1` costs
what the page costs.

**Why**: 64 payloads of 65,536 bytes are 8.4 million hexadecimal digits
in one line, built while the state is read. A bound in bytes keeps the
longest line the node writes near 2.4 million bytes; without `next` the
application could not tell an answer that was cut from a range that
ended.

### W27-5 — the hub's ring is bounded by bytes as well

**Design** (E7, appendix E 2.5): a ring of `notification_buffer`
entries, `NotificationHub::new(capacity)`.

**Built**: the same, and a second bound on the bytes the ring's
notifications hold, 64 MiB (`DEFAULT_RING_BYTES`,
`NotificationHub::with_byte_bound`). A notification counts for what
keeping it costs in memory, near enough (`held_bytes`): its own size and
its place in the ring, and for a message its delivery, its payload, its
publisher's key, its signature and the key of the peer that handed it
over; the lists of a `gap_updated` and of a `chain_conflict` count for
their entries. The oldest entries go while either bound is passed; the
newest is always kept, so a ring of capacity 0 holds one. A reader is
told the exact count of what it missed whichever bound let it go.

**Why**: `notification_buffer` may be 1,048,576 by the configuration's
range, and that many deliveries of full payloads are 64 GiB held for a
subscriber that may not exist. The bound is not a key of the
configuration: adding one is the owner's to decide.

The first form counted the payloads alone (`DEFAULT_RING_PAYLOAD_BYTES`,
`with_payload_bound`), so a message without a payload counted for
nothing, and a ring of 1,048,576 of them held several hundred megabytes
that no bound saw. The review of the package found it (W27-18, 15). With
every notification counted, a ring keeps fewer than 200,000 messages
whatever `notification_buffer` says; `docs/configuration.md` says so at
the key. A payload the message store also holds is counted in both.

### W27-6 — a request is read into typed values, and its counts are bounded

**Design** (appendix E 2.6): `"id"` is any JSON value; `Request` is
derived with `#[serde(tag = "cmd", deny_unknown_fields)]`; `topics` is a
`Vec<Hex32>`.

**Built**:

- `id` is an integer or a text of at most 128 bytes (`RequestId`,
  `MAX_ID_LEN`). Any JSON value would have the node keep and repeat a
  value of 140,000 bytes with whatever nesting the line has.
- `topics` holds at most 256 topics (`TopicList`, `MAX_SUBSCRIBE_TOPICS`);
  the list is refused at the 257th entry, before more is kept. A line of
  140,000 bytes could name 2,100.
- A request is read in four steps: that the line is one JSON object
  (nothing is built from it, and the reader's depth limit holds for
  nesting); its `id`; its `cmd`; then one flat reader of every field of
  every command, with `deny_unknown_fields`, from which the command
  takes its own fields. A field the command does not take is refused,
  as one the protocol does not have is. The derived tagged enum reads
  the whole line into a buffered tree before it knows the command.
- A `cmd` this version does not have is answered `unknown_command`
  whatever else the line holds. Before the review (W27-18, 3) the flat
  reader came first, and a later version's command with a field of its
  own was answered `bad_request`: a client could not tell a node older
  than itself from a mistake of its own.
- A refusal repeats nothing of the line (F320 for this package). Of the
  reader's sentence what is kept is what it expected: the sentence
  whole where it begins with "expected ", and otherwise from its last
  ", expected " on. A field the protocol does not have is told in a
  sentence of the interface's own. Where neither holds, the refusal
  says only that a field is stated twice or is not of its form, and at
  which column. The first form cut at the last "expected" wherever it
  stood, and so inside "unexpected": the sentence began in the middle
  of a word, and the reader's "unknown field" sentence, which lists the
  fields it expected, was told as "a field is not of its form" (W27-18,
  3 and 4). A property puts a marked value at any field of any request
  and finds the mark in no refusal.
- `Messages` carries a `SeqRange`, so a range whose last is below its
  first is refused where the line is read.
- An object that is no valid request is refused and the connection
  stays, as the design has it; what is not an object closes it. No
  line that is not UTF-8 is a request.

### W27-7 — TCP: a challenge and its proof, one refusal line, a deadline, and what a token is

**Design** (DESIGN 15.4): the first line must be
`{"token":"<content of token_file>"}`; "anything else closes the
connection". The token file is created with mode 0600, 32 random bytes
in hexadecimal.

**Built**:

- The token never crosses a connection. The node writes the first line
  of a TCP connection, `{"challenge":"<64 hexadecimal digits>"}`, 32
  bytes of the system's random source drawn for that connection. The
  client answers `{"proof":"<64 hexadecimal digits>"}`: HMAC-SHA-256
  with the token's characters as the key and, as the message, the
  challenge's 64 digits, a space, the client's end, a space and the
  node's end, all as text. HMAC is written out over `sha2` in
  `src/control/token.rs` (RFC 2104), held by three test cases of RFC
  4231; no dependency was added. This departs from the design's line, and
  `analysis.md` has why (F351): the design's line hands the token to
  whoever listens on the port, and on the loopback interface any user
  of the machine can listen on it while the node is not running. The
  package first built the design's line; the review found it (W27-18,
  13). Drawing a new token at every start, the other remedy the review
  names, would replace a file the operator may have written and would
  put the token into every client's file again at each start; it is the
  owner's to choose it instead.
- The proof is of one connection (`Ends`). An end is the address and
  port of one side as text, `127.0.0.1:50000` or `[::1]:50000`, an
  address of version 4 always in that form. Each side reads the two
  ends from its own socket, and the node does not ask for them: the
  client's are its local and its peer address, the node's its peer and
  its local address. The first form of the challenge had the proof of
  the challenge alone, and the check of the review's fixes found what
  that left (W27-19; `analysis.md`, F355): a listener that had taken
  the node's port could keep a client's connection, let the node
  start, and be let in by handing the node's challenge to the client
  and the client's proof to the node. The client's proof now names the
  client's connection, and the node expects that of the connection it
  accepted, which is the listener's own from another port. A system
  has no two TCP connections at once with the same two ends, so the
  listener has no way to the node from the client's port while the
  client is there. A connection that is forwarded to the node, by an
  SSH tunnel or a proxy, is refused for the same reason, and the page
  says to forward the Unix socket. A TCP connection whose ends the
  system does not tell is closed unasked.
- What the proof does not do: it does not show the client that what
  answers is the node. A process on the node's port can answer as it
  likes and is handed what the client sends; it cannot pass it on to
  the node. `node_id` in `hello` tells nothing here, being the node's
  public key. A proof in the other direction would be a further line
  of the protocol and is not built.
- A connection that does not prove the token is written one line,
  `{"ok":false,"code":"unauthorized",…}`, and closed. The code is new.
  The line is the same for no answer, a wrong proof, a line that is no
  object, the token itself and no line in time, so it tells nothing
  about the token; it lets a client tell "not let in" from "the node is
  gone".
- The proof has 5 seconds from the connection's start (`TOKEN_DEADLINE`)
  and 512 bytes (`MAX_TOKEN_LINE`).
- A connection takes one of the 64 places only when it has proven the
  token. Until then it is one of at most 64 unproven connections
  (`MAX_UNPROVEN_CONNECTIONS`), and when one more comes the oldest of
  them is closed without a line. So connections that prove nothing keep
  nobody out, however many they are and however long they stay; what
  they can do is have one another closed, and a client with the token
  that is closed among them connects again. `busy` is told only after
  the proof: it says nothing to who does not know the token. The first
  form gave a connection its place when it was accepted, and 64 idle
  connections of any user held every place for 5 seconds at a time, for
  as long as they were made again (W27-18, 12). The review proposed a
  deadline of about one second as well. It is left at 5: with the pool
  its length no longer decides who is served, and a client on a loaded
  machine has to be given the time to read its file and answer.
- The server keeps the token, in memory that is cleared when it is
  dropped (`TokenCheck`): it has to, to compute the proof it expects.
  The proof stated and the proof expected are compared byte by byte
  without leaving early. The first form kept SHA-256 of a key drawn at
  start and the token, and the record said "the server keeps no token";
  the review found that this did not hold for the process's memory,
  where the line a connection stated the token in stayed in the reader's
  buffers (W27-18, 16). No line of a connection holds the token now.
- A token is 32 to 256 printable ASCII characters without a space, a
  quotation mark or a backslash, so that it stands in a line of JSON as
  it is. The file may end with one line end. The node writes 64
  hexadecimal digits and a line feed, with `create_new` and mode 0600.
- A token file is refused, before it is read, if it is no regular file
  or its mode grants anything to group or other; it is read through a
  bound; and content that begins with `pubsub_sk` is refused as a secret
  key and never used (WP25's note, F324). The token is held in memory
  that is cleared when it is dropped, its debug form is `Token(..)`, and
  no line of the log and no refusal has it.

### W27-8 — no error of the package names a path or an address

**Design** (appendix E 2.5): `RuntimeError::Control { addr, source }`
and `AlreadyRunning(String)` print where the interface listens.

**Built**: `ControlError` and `TokenFileError` hold and print no path and
no address. They say what is wrong and which setting names the place
(`control.listen`, `control.token_file`); the mode of a token file that
is open to others is shown, which is no content of any file.

**Why**: the socket's path, the TCP address and the token file's path
are values of the configuration, and ADR 0060 has "no refusal repeats a
value of the file", for the reason that a secret may have been written
where a name belongs. `token_file = "<the token>"` is the mistake the
key's name invites, and a refusal that repeated the path would print
the token. The first form of the two types printed the paths and the
address (`314b349`); `0aeccaa` took them out, with two tests written
first that put a mark into every path and found it in the message and
in the debug form: one of the token file's refusals, one of every
refusal to listen and of a client's to connect, which also holds that
a port that is taken is not repeated. The debug form of a
`ControlServer` does not show where it listens either;
`ControlServer::local_addr` gives the address to whoever asks for it.
The design's two variants above are WP28's, under the same rule.

### W27-9 — a notification without a line is `unknown`

**Design** (appendix E 2.6): "an `AppNotification` variant this version
does not know (the enum is `#[non_exhaustive]`) is rendered
`{"event":"unknown","cursor":n}`", and the plan lists a test of it.

**Built**: inside the crate that defines the enum a wildcard arm is an
unreachable pattern, which the gates refuse, and no test can make a
variant that does not exist. `render` is exhaustive, so a variant added
later does not compile until it is given a line. What is rendered
`unknown` is a notification protocol 1 has no line for: one of a topic
that is not a 32-byte identifier or of a key that is not 32 bytes, which
a node of the CIP profile does not tell. The test of the plan's item
states such a notification and reads `{"event":"unknown","cursor":n}`.
The other half is the client's: an event whose name this version does
not know and that carries a cursor is read as `StreamEvent::Unknown`
with that cursor, so a client of protocol 1 goes on over a later
node's events.

### W27-10 — the status: flat, and what it shows beyond the appendix

**Design** (appendix E 2.7; DESIGN 15.5): `NodeStatus` with the core's
status flattened into it; `StatusView` with the five things only the
shell knows.

**Built**: one flat `StatusView` of values of the interface (hexadecimal
texts, snake-case names), made by `status_view(core, shell, caught_up,
digest)`; `CoreStatus` has no serde, as DESIGN 15.5 says. Beyond the
appendix's fields and DESIGN 15.5's additions: `topics[].retention` and
the two revocation fields, and `recovery.struck_peers`, which WP26's
`CoreStatus` has (W26-6). `listen` is `null` until the process says
where it listens. `chain` is the kind of trouble and not its
particulars: `ChainStatus::Unavailable` carries the reader's sentence,
which may hold a URL of the configuration, and the status shows
`unavailable`; the log has the sentence. `phase` is `starting` only
while the process says so and no epoch is installed.

The shell's part comes through a trait, `ShellStatusSource`, that the
runtime implements (`ShellStatus { starting, listen, connected_peers,
persistence_degraded }`); `caught_up` is the hub's.

### W27-11 — `watch_status`: one task orders the statuses, and changes settle

**Design** (appendix E 2.6): "`{"event":"status",…}` immediately and on
every change".

**Built**: every status a watcher is shown is computed by one task of
the server, from the node's `watch_status` and from the shell's part
read every 250 ms (`SHELL_STATUS_TICK`), and shown when it differs from
the one shown before. A change is shown 25 ms after the first of the
changes it follows (`STATUS_COALESCE`), with whatever the status is at
that moment, and a watcher that comes while a change settles waits with
the others. The task runs while a connection
watches and ends when none does, so `Node::watch_status`'s cost (a
status after each transition) is paid only then. A `status` request is
answered from the state of the moment.

**Why**: within one poll of the chain follower the node's status shows
`Healthy` and then the trouble (F183), and a stream that showed every
value would show a node well that is not. A first draft had each
connection compute its own first status, which could show a watcher an
older status after a newer one; one task that computes all of them
cannot. The shell's part has no notification of its own, so it is read
at a tick.

The task is woken by a change, by a tick and by a watcher that comes.
Woken by one of the last two at the moment of a change, it must not
show the change before it has settled. The first form asked the
receiver whether it had changed and then read it, two steps between
which a change can arrive on a runtime of several threads, and no test
failed with the question taken out (W27-16). Since `0aeccaa` the status
and whether the task has seen it before are read under one borrow, and
a status it has not seen starts the settling time.

That last rule had no end: a status the task had not seen started a
settling time also when the task was woken by the end of the one
before, so a status that changed more often than every 25 ms was never
shown, for as long as it kept changing (the review, W27-18, 1). Now the
end of a settling time shows the status as it then is, seen before or
not. A change that arrives at that very moment is shown with it and
does not wait; one that the task meets when a tick or a watcher wakes
it still starts a settling time, as above. No change waits longer than
25 ms to be shown. A status that changes without end is shown 25 ms
after each first change not yet shown, so the time from one status to
the next is 25 ms and the time until the next change: every 30 ms with a
change every 10 ms. This entry said "every 25 ms" until the check of the
review's fixes (W27-19; `analysis.md`, F358).

### W27-12 — `shutdown` tells the runtime and stops nothing

**Design**: "`ok`; the node then stops gracefully".

**Built**: the request is answered and `ControlServer::shutdown_requested`
resolves. Stopping the node, the transport and the server in their order
is `RunningNode::shutdown`, WP28's; the server has `stop()`, which ends
its tasks and removes its socket file. The signal is given whether or
not the answer could be written: a client that sends the request and
closes at once has asked all the same. The first form gave the signal
only after a successful write, and such a request was lost (the review,
W27-18, 5).

### W27-13 — the Unix socket: never in place of a file, and removed only if still the server's

**Design** (E9; DESIGN 15.4): the socket has mode 0600; `run` removes a
leftover socket before binding.

**Built**: `ControlServer::bind` refuses with `ControlError::SocketExists`
if anything is at the path and removes nothing; E9's check (connect,
ask `hello`, remove a leftover) is `run`'s, WP28's. The socket is bound,
its mode set to 0600, and whatever connected between the two is closed
unserved before the first connection is taken
(`close_early_connections`: until none waits, however many there were;
if 1,048,576 were closed and one still waits, `bind` fails and removes
the socket, since one of before could be among those left). The first
form stopped after 4,096 and served what was left (the review, W27-18,
14). `bind` creates the file
with the mode the process's mask leaves, and the crate may not call
`umask` (`#![forbid(unsafe_code)]`, no new dependency). The directory's
mode is what protects that moment in full, and the page says to keep it
closed; the 0700 of the data directory is WP28's. `bind` does not look
at the mode of the directory the socket is in: `run` creates the data
directory itself, and what it does about a socket path in a directory
that is open to others is an acceptance item of WP28 (W27-17). When the
server stops it removes the file at the path only if it is a socket
with the device and inode numbers of the one it bound, so a file or
another node's socket that took the path is left.

### W27-14 — the 65th connection, and a subscriber that does not read

- **Design**: "at most 64 connections; a 65th is answered `busy` and
  closed". **Built**: the 65th is written the line once, without waiting
  and without a task, and closed. If the line does not fit the socket's
  buffer at once the connection is closed without it. A connection that
  is refused costs the node no memory and no place. On TCP the line is
  written after the proof, by the connection's own task (W27-7).
- A stream's task watches for the end of its connection while it has
  nothing to write, so a subscriber or a watcher that closes gives its
  place back at once, and what it sends in the meantime is read and
  dropped.
- A subscriber that stops reading holds its connection and its place
  until it closes: a write has no deadline. It holds nothing of the
  node's: the hub never waits, and what the subscriber did not take is
  counted as missed when it reads again. Whether a stalled stream
  should be closed after a time is a proposal for the owner. An
  unproven TCP connection that does not take its refusal line is not
  waited for with a deadline either; it holds no place, and is closed
  for the 65th of its kind.
- The accept loop waits 50 ms after an error of `accept` (a process out
  of file descriptors), so it does not spin.
- The interface writes no line to the log. What an operator should be
  told of it (a connection that did not state the token, a connection
  beyond the limit) is for the package that decides what `run` logs,
  WP28; nothing that is logged may hold the token or a line of a
  connection.

### W27-15 — the client

**Design** (appendix E 2.6): `connect(addr)`, six requests and the two
streams; `ClientError { Io, Refused, Protocol(String) }`.

**Built**: `connect(addr, token_file)`, which answers the challenge of a
TCP address itself, with the two ends of its own connection, and never
writes the token (`ClientError::NoChallenge`
if what listens there asks for anything else); `equivocation`,
`messages`, `request` (any request, for `ctl`) and `over` (any stream,
for tests) beside the design's methods;
`EventStream::cursor`, the cursor to go on from after the last event
read. `ClientError` has more variants and none holds a line of the
node: `Closed`, `LineTooLong`, `WrongAnswer` (the answer repeats another
`id` than the request's), `Protocol(DecodeError)`, `Token`,
`NoTokenFile`, `TooManyTopics`, `EmptyRange`, `NoUnixSockets`. A client
reads a line of at most 16 MiB (`MAX_RESPONSE_LINE`) and holds no more
of a longer one.

`EventStream::next` and `StatusStream::next` are cancel safe: the part
of a line a dropped call had read stays in the reader (`LineReader`
keeps it), and the next call goes on from it. Before the review (W27-18,
2) the part was in the call, and a stream read under a deadline lost
it and read the rest of the line as a line. `request` is not cancel
safe and says so.

`subscribe` with an `after` above the node's latest cursor begins at the
latest, and the answer's `cursor` says so: a cursor of a process that
ended names nothing in this one, and waiting for it would be waiting
for an unrelated notification.

### W27-16 — tests, and what was shown to fail

- **Not written first.** The lines of the four fixture files were
  written by hand from the design's examples and the code was compared
  with them; the one value filled in from the code is the Bech32 text of
  a key, which is pinned by its own vectors elsewhere. The other tests
  were written beside and after the code they hold, not before it. This
  breaks the plan's rule 2 and cannot be undone, as W26-11 records for
  its package; whether the package is taken with it is the owner's to
  say. What stands in for the order is the pass below. The tests
  that were written first and failed are the two of W27-8.
- **Every item of T098 has its test.** Golden request, response and
  event lines and the status (`tests/fixtures/control/*.jsonl`, read
  in both directions); `publish` and then a `message` event with
  `origin: local` on the publisher's node and `peer` on another; the
  topic filter and the cursor of `subscribe`; the property of the hub
  (cursors rise by one, nothing is read twice, the missed count is
  exact, over any interleaving of telling and reading and any two
  bounds); a line that is no object and the connection closed; a line
  of 140,001 bytes; the 65th connection; TCP without a token, with a
  wrong one, with the right one, and with no line in time; the token
  file created with mode 0600; `unknown` (W27-9); the status golden.
- **Added**: 11 in `src/runtime/hub.rs` (one a property); 8 in
  `src/state/tests/cip_queries.rs`, one in `src/recovery/store.rs`,
  three in `src/node.rs`; 27 in `src/control/codec/tests.rs` (four
  properties); 12 in `src/control/token.rs`; 10 in
  `src/control/server.rs`, over a pipe in memory with the clock paused;
  four in `src/control/client.rs`; 23 in `tests/control_interface.rs`,
  in one process over the in-memory network and the memory chain, the
  Unix socket in a temporary directory and TCP on a loopback port the
  system chose. 2,494 tests pass in the library where 2,418 did; the
  other test binaries are as they were, and the six of the pin pass
  with their recorded digests. These are the counts of the build; the
  tests of the review, and the tests of the token's line that were
  rewritten for the challenge, are in W27-18.
- **Shown to fail.** 53 single changes were made to the code of
  `ca8104d`, one at a time, by a script kept outside the checkout that
  restored each file after its run: 5 to the hub, 17 to the lines, 6
  to the token and its file, 22 to the server and 3 to the client.
  Among them: the ring keeping one entry more than its capacity, the
  missed count off by one, the payload bound ignored; an array taken
  for an object, the topic list and the `id` unbounded, the reader's
  sentence passed on whole, the fields of another command let through,
  the line limit not held and off by one, a refusal written as
  granted, the two hashes of an equivocation exchanged, `late`,
  `given_up`, `conflicts_with` and `caught_up` wrong; the token file
  created with mode 0644, its mode not checked, every token accepted,
  a secret key read as a token, a token of one character taken; a 65th
  connection served, no token asked for, no deadline for it, the
  connection kept after a line that is no object and after one too
  long, the socket's mode left, any file at the path removed when the
  server stops, a file at the path replaced, a subscription begun at
  cursor 0 or above the latest, the topic filter ignored, `lagged` not
  told, no settling time, the status task never ending, `shutdown` not
  told, a duplicate answered as new, the `busy` line not written,
  `next` of a page dropped; in the client another request's answer
  taken, the stream's cursor not kept and the token not stated. 50
  made at least one test fail. Three passed every test, and `0aeccaa`
  deals with each:
  - *Only the last byte of the two digests of a token compared.* A
    token whose digest ends alike would have been let in, one in 256,
    and no test can find such a token under a key drawn at start. The
    comparison is a function of two digests now, and a test changes
    each of the 256 bits of one and finds the two told apart. Made
    again, the change fails that test.
  - *The question whether an untaken change is pending, taken out of
    the status task.* W27-11 has what replaced it. The test wakes the
    task for a watcher at the moment of each of 32 changes and finds
    each shown 25 ms later; with the new check taken out it fails.
  - *The clamp of `after` to the hub's latest cursor, taken out.* No
    change: above the latest cursor nothing is kept and nothing was
    missed, whatever `after` is, and a test holds that already. The
    clamp is gone from the code.
  The files proptest wrote for the failing properties were removed
  after each run, and none is in the tree.
- **A count in a commit message.** The message of `314b349` says "35 of
  the codec and the token file". There were 36: 26 and 10. The lane does
  not amend commits, so the correction is here.

### W27-17 — what later packages take up

- **WP28.** Builds the hub with `control.notification_buffer` and hands
  it to the node as its sink; binds the server with `ServerParts { node:
  node.handle(), hub, profile_digest, shell }` after E9's check and
  after creating the data directory with mode 0700; implements
  `ShellStatusSource` (`starting` until the clock anchor is read, the
  transport's bound address and connected peers, the persistence's
  degraded flag); selects on `shutdown_requested()` in `wait`; calls
  `stop()` in `shutdown`. `ControlError` names no path (W27-8): what
  `run` prints of a refusal is `run`'s to word, under the same rule
  (`analysis.md`, F338). From the review (W27-18): E9's check puts
  `ControlClient::connect` under a deadline, because on TCP it waits
  for the challenge of whatever listens; and **an acceptance item**,
  the directory of a Unix socket's path, which `bind` does not look at:
  `run` refuses a `control.listen` whose directory grants anything to
  group or other, or WP28 records why it does not, with a test of
  whichever it is (`analysis.md`, F352; the note at WP28 in
  `tasks.md`).
- **WP29.** `ctl` is `ControlClient`: `connect(addr, token_file)` and
  the request methods; `request` sends any `Request`. `connect` answers
  the challenge of a TCP address and waits for it without a deadline of
  its own, so `ctl` sets one; `ClientError::NoChallenge` says that what
  listens at the address is not a node of this protocol. The plan and
  `tasks.md` (T105) have `ctl` in WP29; the head of ADR 0060 and its
  table of commands name WP30 for it (`analysis.md`, F337).
- **WP36.** The three queries answer in full (W27-3); the scenarios may
  rely on `next` of `messages` (W27-4).

### W27-18 — the review of the package, and what was changed for it

The review read the commits `92a9f61..94e102d` and found sixteen things,
four of them graded major. Each was checked against the code, the design
and these records before anything was changed. Each holds, and none was
rejected. `analysis.md`, addendum 56, has them as F339 to F354 with how
each was checked; here is what was changed, in the review's order.

1. **A status that keeps changing was never shown** (F339, major). The
   end of a settling time now shows the status as it then is (W27-11).
2. **A stream's `next` lost the part of a line a dropped call had read**
   (F340). `LineReader` keeps the part, and the client says which of its
   calls may be dropped (W27-15).
3. **A later version's command with a field of its own was
   `bad_request`** (F341). The `cmd` is read before the fields, and a
   field the protocol does not have has a sentence of its own (W27-6).
4. **"expected" was found inside "unexpected"** (F342). The cut is at
   ", expected " or at a sentence that begins with "expected " (W27-6).
5. **A `shutdown` whose answer could not be written was lost** (F343,
   major). The signal is given before the write's result is looked at
   (W27-12).
6. **Four things the code did had no test** (F344). Each has one now:
   a stream that is closed gives its place back while the node tells
   nothing (64 streams, half of them of the status, and a 65th
   connection served after each one that leaves); a page of `messages`
   ends at a mebibyte of payload at the interface, with `next` (18
   publications of 65,536 bytes: 16 in the first page); the connections
   made to the socket before its mode was set are closed unserved
   (`close_early_connections`, a function of its own: 40 that wait are
   each closed, and with five waiting and a bound of three it is an
   error); what an application sends on a stream is ignored and the
   stream goes on.
7. **The client's bound on a line and the refusal of a named pipe had no
   test** (F345). A line that does not end is `LineTooLong` after 16 MiB
   and one byte; a token file that is a named pipe is refused without
   being opened (a test that would wait for a writer otherwise, under a
   deadline).
8. **The property of the rendering went one way only, and no answer or
   status was generated** (F346). The property now builds the
   notification back from the line it was rendered to, by a function
   written for the test, and compares it with the one it began with, in
   every field; two more properties render any answer of every request
   and any status and read them back.
9. **Two scenarios were missing** (F347). A publication before the
   node's first catch-up round is refused `catch_up_pending`, and is
   accepted after the round; a signed message under a key the topic's
   list does not hold is refused `publisher_not_authorized`.
10. **A test held a constant to its own literal** (F348). It is gone.
    In its place a test fills a hub made by `new` and finds the oldest
    let go at the default number of bytes, and not before.
11. **ADR 0060 said one test was written first, this record two**
    (F349). Two is right (W27-8), and the ADR says two.
12. **A TCP connection had its place before it had stated the token**
    (F350, major). A place is taken after the proof; the unproven are a
    pool of their own of which the oldest goes (W27-7).
13. **The token was written to whoever listened on the port** (F351,
    major). A challenge and its proof; the token crosses no connection
    (W27-7). This departs from DESIGN 15.4 and is put to the owner in
    the finding.
14. **The closing of early connections stopped at 4,096, and the mode of
    the socket's directory is not looked at** (F352). The first is
    changed (W27-13). The second is not built here: it is an acceptance
    item of WP28, which creates the directory (W27-17).
15. **The hub's bound in bytes counted payloads only** (F353). It counts
    every notification with what it holds (W27-5).
16. **"The server keeps no token" did not hold for its memory** (F354).
    The sentence is gone with the mechanism it described; no line of a
    connection holds the token (W27-7).

**What else changed with these.** `ControlError::Random` is gone: the
server draws no key at start. A challenge that cannot be drawn lets
nobody in. `ClientError::NoChallenge` is new. `TokenCheck::new` takes a
`Token` and cannot fail; `Token::proof` and `Challenge` are new.
`DEFAULT_RING_PAYLOAD_BYTES` and `with_payload_bound` are
`DEFAULT_RING_BYTES` and `with_byte_bound`, and `held_bytes` is public.
`Cargo.lock` is as it was.

**What is left as it is, with the reason.** The deadline of the proof
stays at 5 seconds where the review proposed about one (W27-7). A new
token at every start was not chosen (W27-7; the owner's). The mode of
the socket's directory is WP28's (14). Two things the changes do not
reach are recorded in the findings and on the page: a user who opens
TCP connections faster than a client can answer its challenge, 64 in
that time, can still have the client's connection closed before it is
proven (F350); and the proof shows the node that the client knows the
token, not the client that what answers is the node (F351). Neither
exists on the Unix socket.

**Tests.** 20 more in the library (2,514 where 2,494 were) and 7 more in
`tests/control_interface.rs` (30): 13 of the hub (11 before; one
removed, one renamed, three new), 31 of the lines (27; six properties
where four were), 16 of the token (12), 17 of the server (10), 7 of the
client (4). The tests of the token's line were rewritten for the
challenge: without a proof, with a wrong one, with the token itself,
with the proof of another connection's challenge, with the right one,
and with nothing in time.

**Their order.** For 2 and 3 the tests were written first and run
against the lines of `94e102d`, where two failed (the dropped call, and
the command told apart from the field); with the change they pass. The
other tests were written with their changes and not before them, as
W27-16 records for the package. Each was then held against the fault it
is there for, put back by a single change to the code, by a script kept
outside the checkout that restored each file after its run. 25 single
changes, and each made at least one test fail:

- the settling time begun again at its own end; the signal of
  `shutdown` given only after a successful write;
- a stream ended by any byte the application sends; a stream's task not
  watching for the end of its connection; the bound in bytes of a page
  taken out where the interface asks; the early connections not closed,
  and the bound of that closing never reached;
- the client's line unbounded; the token's path not looked at before it
  is opened; `gap_updated` rendered with two of its ranges only;
- a place taken before the proof, as it was; no unproven connection
  closed for a new one, and the newest closed in place of the oldest; a
  place given without asking the 64; a connection that has proven
  itself left among the unproven;
- any proof taken; one challenge for every connection; the proof
  computed without the token; the client writing the token where the
  proof belongs;
- the hub counting payloads only, and `new` without the default bound;
- the command not looked at first; "expected" found inside
  "unexpected"; the reader's unknown-field sentence not recognised; the
  part of a line a dropped call read thrown away.

The files proptest wrote for the failing properties were removed after
the runs, and none is in the tree.

### W27-19 — the check of the review's fixes, and what was changed for it

The check read the commits `f789eca..a29bfee` and found the fix of the
token (W27-18, 13) open in one way, with three things in the records.
`analysis.md`, addendum 57, has them as F355 to F358 with how each was
checked. All four hold.

1. **A listener that kept a client's connection was let in** (F355,
   major). The proof was of the challenge alone, so whoever stood
   between a waiting client and the node could hand the one's
   challenge and the other's proof across. The proof is now of the
   challenge and of the connection's two ends (W27-7). `Token::proof`
   and `TokenCheck::accepts` take the `Ends`; `Ends` is new;
   `Shared::admit_unproven` takes the ends of the connection it takes
   in. This is a second change to what crosses a connection that
   DESIGN 15.4 does not have, and is the owner's to confirm with the
   first.
2. **The records of the token said more than was built** (F356). The
   page, F351 and W27-7 state what the proof protects against and what
   it does not; the advice to check `node_id` is gone.
3. **W27-7 named F339 for the token's finding** (F357). It names F351.
4. **"Shown every 25 milliseconds"** (F358). The page, W27-11, F339 and
   the comment at `pump_status` say what is built: 25 ms after the
   first change not yet shown.

**What is left as it is, with the reason.** The client has no deadline
of its own for the challenge: with the proof bound to the connection
the wait gives a listener nothing, and it is the caller's to bound, as
before. No new token at every start (W27-7). DESIGN 15.4 and appendix
E 2.6 are not edited; they are the owner's.

**Tests, and their order.** The test of the relay,
`a_listener_that_passes_the_challenge_on_to_a_waiting_client_is_not_let_in`
in `tests/control_interface.rs`, was written first and failed at
`30ddcd9`: the listener's `hello` was answered. It binds a port, takes
the client's connection, gives the port up, starts the node there and
hands challenge and proof across; it also asks the system for a second
connection from the client's port and is refused. Written with the
change: three tests of the token (the proof's two test values, computed
apart from the code; an end's one form; the proof of a connection that
differs in anything of either end), four more first lines that are
refused in the server's table (the proof of the node's challenge on
other ends), and, over the loopback interface, a proof written by hand
with the ends the other way round or one port changed. Each was then
held against a single change to the code, in a copy outside the
checkout: eight changes, and each made at least one test fail.

- The proof of the challenge alone, as it was: the relay is let in,
  and six tests fail.
- The client's port left out of the proof: the relay is let in.
- The node's end left out, or written in the client's place.
- The node's side, or the client's, reading its two ends the other way
  round: no client is let in, and only the tests over the loopback
  interface see it.
- The node's end written first; an address of version 4 left in the
  form a socket of version 6 shows it in: the tests of the token only.

**Counts.** 2,516 tests in the library where 2,514 were, 32 in
`tests/control_interface.rs` where 30 were; the six of the pin pass
with their recorded digests, and `Cargo.lock` is as it was. The three
tests over the loopback interface that this entry adds or changes were
run 40 times over without a failure.

## WP28 — Runtime assembly and `run`

Starting commit `42222f4`. The package has no decision record of its own;
ADR 0060 has a section "As built by WP28". It builds the runtime
(`src/runtime/mod.rs`: `start`, `start_with`, `RunningNode`,
`RuntimeError`, `StopReason`), the signals (`src/runtime/signals.rs`) and
the command `run` (`src/cli/run.rs`), and maps onto the transport the
seventeen limits WP25 kept for it. Beyond the plan's file list it changed
`src/config/{mod,raw,validate,tests}.rs`, `tests/fixtures/config/every-key.toml`,
`docs/configuration.md` and `tests/cli_commands.rs` (the note of WP25 at
this package asks for the mapping, and the commands have their process
tests there). No dependency changed and `Cargo.lock` is as it was; the
six pin tests pass with their recorded digests.

### W28-1 — the clock anchor is read again until it is had

Appendix E 2.5 step 5 has `anchor = source.clock_anchor()?`, with a
remark that a Koios source that cannot answer is not fatal. DESIGN 15.3,
which is authoritative, binds the local interface first (step 9) and
then reads the anchor "retried every poll interval until it succeeds or
a stop is requested" (step 10). Built as DESIGN 15.3: one producer task
of the node reads the anchor on a blocking thread, logs the first
failure (`chain_anchor_unavailable`, warn) and the success
(`chain_anchor_read`, info, with the count of failures), and then runs
the slot ticker and the follower together. While it reads, the shell
tells the interface `starting` and the phase shown is `starting`. A
clock the anchor cannot make (`SlotClock::new` refuses it) is treated as
an anchor not had: the node stays up and out of the protocol, as CIP
l.645 asks, rather than exit. The task is the node's and ends with it.

### W28-2 — what this version does not build is refused, not run without

Three things the configuration can ask for are other packages' and are
refused at start with `RuntimeError::Unsupported` (exit 2), the message
naming the key:
- `recovery.persistence` other than `"off"` (WP35). Run without it, a
  node would come back from a restart with no publication cursor, the
  sequence-reuse risk of CIP l.418, and say nothing (F359).
- `chain.devnet_clock = "chain-log"`: `LogClock` is WP29's.
- `chain.indexer_url_secondary`: `CrossChecked` is WP38's.
Each of those packages lifts its refusal; `tasks.md` has a note at each.
*Since WP35*: persistence is built and the first refusal is lifted
(W35-9).
The follower gets no ledger-nonce source (`None`) until WP38, and the
check `min_notice ≥ max_cutoff_lead + cutoff_margin` is WP38's as the
note at this package says.
*Since WP38*: the refusal of `chain.indexer_url_secondary` is lifted, the
follower gets the indexer as its nonce source (W38-6), and the check of
`min_notice` is made by the follower and stops the node (W38-3).

### W28-3 — exit code 2 for every refusal the operator fixes in a file

Appendix E 2.5: "exit code 1 unless it is `Config`/`Key`, which are 2".
Built: 2 also for a data directory or a socket's directory that grants
anything to group or other, a variable `chain.token_env` names that is
not set, what this version does not build (W28-2), the indexer's address
or token that the client refuses, and link strategies the profile cannot
make. Each is a value the operator changes, as 15.1 defines code 2 ("usage,
configuration or key file"). 1 stays for what happens to a valid file at
run time: another node on the directory, a socket something else answers
on, the chain or the port, the node's parts, the interface. A test holds
the code of every variant.

### W28-4 — the single-instance check (E9) and what is left of its race

Built as E9, with three things it leaves open. A socket that refuses the
connection is removed only if it is still the file that was looked at
(device and inode), so a node that started meanwhile and bound its own
is not removed. Between that second look and the removal a node started
at the same moment could still bind; the window is a system call long,
against the whole start of the other node, and closing it would take a
lock the design rejects (E9, no `libc`). It is recorded, not closed. A
file that is not a socket is never removed: the bind refuses it
(`ControlError::SocketExists`). Something that takes the connection and
does not answer `hello` within `INSTANCE_CHECK_DEADLINE` (2 s), or
answers otherwise, is `ControlInUse` and is left. A socket gone between
the look and the connection is nothing there. On TCP the bind decides, as
E9 says.

### W28-5 — the socket's directory is held to its owner (F352)

`ControlServer::bind` creates the socket and narrows it to 0600; between
the two, the directory is what keeps others out. `run` refuses a
`control.listen` whose directory grants anything to group or other
(`RuntimeError::ControlDirectoryOpen`, exit 2), and the data directory
likewise (`DataDirOpen`): it is created with mode 0700 and an existing
one that is wider is refused rather than narrowed, since changing the
mode of an operator's directory is not the node's to do. A test holds
both, and the mode of a directory the node created.

### W28-6 — the signals are taken over at start

`signals::Terminate::install()` is the first thing `start` does (through
`start_with` with `StartParts::take_signals`; a caller of `start_with`
that leaves it false keeps the process's signals as they were, which the
in-process tests do), so
a SIGTERM sent as soon as the start-up line is read, as a supervisor
does, is a graceful stop and not the signal's default action. A second
signal while the node stops ends `run` at once with exit code 1
(`RunningNode::shutdown_unless_signalled`), so a stop that hangs on a
peer is not stuck until SIGKILL. The process test of a SIGTERM right
after the line holds the graceful stop; it does not catch handlers
installed late, whose window is microseconds (a copy with them installed
in `wait` passed it), and is kept as the test of the stop.

### W28-7 — the errors

ADR 0060's rule, that no refusal repeats a value of the file, applied to
the three variants of the design that would (`analysis.md`, F338) and to
the errors the runtime wraps: `AlreadyRunning` holds nothing; the data
directory's and the socket's failures name `node.data_dir` and
`control.listen` and give the system's error, which for these calls
holds no path; `Key`, `Chain` and `Transport` hold a description built
without the path or address, and no source, so neither `{:?}` nor a walk
of `source()` finds one. What is lost: the devnet's own message for a
failed read of its files, of which the kind is kept. The start-up error
is written once, to standard error, outside the log.

### W28-8 — a wall clock that jumps (W18-1, W18-10)

The note of WP18 leaves to this package whether the runtime does more
than the ticker's `wall_clock_behind` and `wall_clock_caught_up`. It does
nothing more: a clock that read too far ahead leaves the node at that
slot until the clock is past it or the node is started again, which the
operator does. Restarting by itself would lose the node's links and its
place in the protocol for a fault of the machine's clock, and refusing a
jump needs a notion of "too far" the design does not give.

### W28-9 — tests

`tests/runtime_start.rs` (13 tests): a node on a devnet in a temporary
directory, with the system clock and 100 ms slots, reaches `running`
after the deployment; while a source withholds the anchor the node is
`starting`, answers `hello` and `status`, and then runs; a second
instance on the same directory is `AlreadyRunning`; a leftover socket is
removed and a file is not; the modes; two linked nodes, of which the one
shut down hands the other at least one message before the session ends
and the one dropped hands none; an event loop that panics is
`EventLoopStopped` (exit 1); a `shutdown` request is `ControlRequest`
(exit 0) and the socket is removed; a node that delivers keeps no list
of received messages; the exit code of every variant and the redaction;
the refusal of an unbuilt persistence. `tests/cli_commands.rs` (`mod
run`, 5): the one start-up line and the stop at the end of input, a
missing file and a missing key (exit 2, the setting named and not the
path), the absolute socket path from a relative configuration, SIGTERM
after the line. Every wait is on the node's state under a deadline;
none is a fixed sleep. The tests were written beside the code, not
before it. What was shown: `node.shutdown()` replaced by `drop` fails
the Terminated test; the single-instance check removed fails its test;
the `starting` flag never cleared fails the anchor test. Forcing
`NotificationsOnly` in the runtime is not caught by a test, because a
file cannot state otherwise (the note of WP25): the test holds the
property for every node started from a file. The Terminated test counts
the protocol messages the peer was handed; a late catch-up or recovery
message would also count, and the dropped half would then flake. It did
not in 45 runs; the node has no observable "terminated by the peer" of
its own to assert instead (F367).

### W28-10 — the review of the package, and what was changed for it

The review read `42222f4..ba8de5e` and found fifteen things, two of them
major (`analysis.md`, addendum 58, F359 to F373). Changed at `00a6b6c`:
persistence refused (F359); this entry and ADR 0060's section (F360);
signals at start and a second signal (F361, F371); the absolute path
(F362); the errors without sources (F363); the relations of the limits
repeat no stated value and name a stated key (F364); the leftover
socket's second look and `NotFound` (F366); the exit-code test complete
(F368); `control.listen` named for the socket's failures (F369); the
error written once (F370); the anchor test on a `Notify` (F372);
standard output not held locked (F373). Left, with the reason: the
devnet's limits for one host (F365) are WP29's to write into the
`node.toml` files it generates, and `tasks.md` has the note at WP29;
the proxy of the Terminated test (F367), above.

**Counts.** 2,922 tests where 2,902 were; the six of the pin pass with
their recorded digests.

### W28-11 — the check of the review's fixes, and what was changed for it

The check read `00a6b6c` and `db6a49a` and found two minor things and
three small ones (`analysis.md`, addendum 59, F374 to F378). Changed: a
chain source's `Malformed` and `Unavailable` are reduced to the kind of
trouble as `Io` is, since the devnet's messages of both name its files
(F374), with a malformed genesis in the redaction test; the socket is
bound and checked at the path as configured, and only the start-up line
and `RunningNode::control_addr` give it absolute, so a relative path
within the system's limit of a socket's path stays within it (F375);
`wait` looks at a signal first (`biased`), so of a signal and another
reason at once the signal is taken and not left to cut the stop short;
a SIGINT and a SIGTERM both sent still do, which is the operator's
second word (F376); `start_with` takes the signals over only when asked,
and `start` asks (F377); the count of tests above (F378).

## WP35 — Recovery persistence

Starting commit `c7778bd`. The package has no decision record of its
own; ADR 0059 has a section "Persistence (built by WP35)". It builds the
files of the recovery state (`src/recovery/persist.rs`), the
`Effect::Persist` operations of the core and when they are asked for
(`src/state/recovery.rs`), the shell that writes them and stops on a
failed cursor (`src/node.rs`), the restore at the first install, and the
runtime's opening of `<data_dir>/recovery` (`src/runtime/mod.rs`). Beyond
the plan's file list it changed `src/recovery/{mod,tracker}.rs`,
`src/wire/convert.rs` (the bytes of a message and back),
`src/network/in_memory.rs` (`InMemoryNetwork::unregister`, so that a test
can stop a node and start another with its identity),
`docs/configuration.md` and the tests of other packages named in W35-12.
No dependency changed and `Cargo.lock` is as it was; the six pin tests
pass with their recorded digests.

### W35-1 — the snapshot keeps more of a track than 2.10 lists

App D 2.10's `stream_track` has the floor, the head, the missing ranges
and the epoch heads. Built with three more items: the abandoned ranges,
what the track remembers of each position it holds (`contents`: the
sequence number, the first and the second hash, when it expires) and
`held_until`. Without them a restored track takes a message at an
abandoned position as new, cannot tell a second content from a
duplicate at a position it accepted, and lets go of a stream it still
holds. A stream is an array of 9 items (the CDDL is in the module's
documentation); `TrackerSnapshot.deployment` is a `DeploymentId`, not an
`Option`, since a node of the CIP profile is always in one and the
prototype writes no snapshot.

### W35-2 — a `deployment` file names whose state the directory is

2.10 has the deployment in the snapshot only, so a directory with
cursors and no snapshot would be taken by any deployment. Built: a
`deployment` file (`"PSD1"` ‖ the 28 bytes ‖ check) is written at the
first open and compared at every later one; another deployment's
directory refuses the start (`PersistError::WrongDeployment`), as does a
snapshot of another deployment.

### W35-3 — the cursor

2.10's `PublisherCursor { next_sequence, last_hash }` is built as the
cursor the node already held (`sequence`, `hash`, both public), and the
file carries `next_sequence` as `sequence + 1`, wrapping at `u64::MAX`,
with the pinned vector of 2.10. A zero hash is not a sound cursor.
Cursors are installed when the state is built, not at the first install:
the gate of the node's numbering reads them (W33-11), and a node that
published on a stream goes on from its cursor at once.

### W35-4 — the restore

Built as 3.11, with these readings. Every missing range of a restored
track is declared and none is parked: what the requester knew of it is
in memory only (W34-2), and a range is asked for as one nobody was
asked for. A restored track is held to the node's present limits
(`backfill_window`, `max_gaps_per_stream`, `max_streams_per_topic`)
without a word. A body is restored if its topic is subscribed, its
publisher may publish there now, its retention has not passed, its
position takes it (a first or a second content) and its fill fits the
gap limit as an acceptance's would; it is recorded as a recovered
message, nobody is told and nothing is charged to an allowance. Bodies
are taken only by a node that keeps them (`"tracker-and-bodies"`); a
node that keeps the tracker only takes none an earlier run left and
asks at its first install that their files be removed
(`DropBodiesBefore` at `u64::MAX`). A body of a publisher whose standing
was revoked stays in the store as R16 has it for a running node.

### W35-5 — what is asked for, and when

- The cursor is asked for at the acceptance of a publication, ahead of
  its delivery, its sends and the answer to the request, whenever it
  moved. The body follows it with `"tracker-and-bodies"`.
- The evidence of two contents is asked for once per stream and epoch
  while the node runs. Which pairs were written is not kept across a
  restart, so a node restarted within the epoch of a pair can write it
  a second time; DESIGN 14.9 says at most one, and a reader of the log
  takes the first.
- The snapshot is asked for on the interval while something changed, at
  every install and at shutdown. Not while a restore waits for the first
  install: the snapshot of the tracks held until then would write over
  the ones read back with nothing. A node that stopped (`Stopped`) still
  writes, at the epoch it installed last.
- `DropBodiesBefore` is asked for at every install with
  `"tracker-and-bodies"`, at the first epoch a held body has or, if the
  store holds none, at the current one. 3.8 has it only where a body is
  held; with none held, the older segments hold nothing the node takes
  and are removed rather than left.

### W35-6 — the shell

`Effect::Persist` runs in order inside the loop, under `block_in_place`
on a multi-thread runtime and directly on a current-thread one. A failed
cursor write ends the loop (`ControlFlow::Break`); the rest of the batch
is not run and `Node::stopped` resolves. Any other failure is logged
(`persistence_failed`, warn) and sets `persistence_degraded`, which
stays set for the life of the node. `PersistError::NotEncodable` is
what a message of the prototype profile gives; the prototype asks for
nothing, so it is never seen.

### W35-7 — the files, and a crash

Every file but the segments and the evidence log is written whole or not
at all (a file beside it, flushed, renamed, the directory flushed); the
recovery directory's entry in the data directory is flushed when it is
made. A segment and the evidence log are cut at their first record that
is not whole and sound when they are next opened. A `.tmp` left beside
a cursor, the snapshot or the `deployment` file is removed at open. A
cursor or `deployment` file that is not sound refuses the start, naming
the file within `recovery/` (`RuntimeError::Persistence`, exit 1); an
unsound snapshot is set aside as `tracker.snapshot.corrupt`. With
`Durability::NoSync` (the tests) nothing is flushed.

### W35-8 — a node that keeps nothing, on a directory that kept cursors

Not in the design. A node with `persistence = "off"` leaves the files
as they stand; a later run that keeps its state would read a cursor from
before this run and number its next publication at a position this run
may have published at. Built: such a node does not start where
`recovery/publisher` holds a cursor (`RuntimeError::StaleRecovery`, exit
2, as the operator resolves it by moving the directory away or by
keeping the state; W28-3). State without a cursor is not in the way.

### W35-9 — the runtime

The refusal of W28-2 is lifted for persistence. Start-up step 4 opens
`FilePersistence` on `<data_dir>/recovery` with `Durability::Sync`, from
`pubsub_node::chain::Durability` (the note of WP16), unless persistence
is off. `RuntimeError::Persistence` carries a reason without a path: the
kind of an I/O error, or the file within `recovery/`.

### W35-10 — tests

Library: `src/recovery/persist/tests.rs` (the cursor vector, the record
of m1, a segment cut at every offset, an unsound record, a torn evidence
record, the corrupt and foreign files, `DropBodiesBefore`, the evidence
log's cap; P16 with a grace before a gap is declared; a snapshot walked
by a generic CBOR reader) and `src/state/tests/cip_persistence.rs` (the
order of the operations, the evidence once per stream and epoch, the
snapshot's moments, a restart in each mode, the bodies held to the
subscriptions, the publishers, the retention and the gap limit, the
bodies a tracker-only node removes, a shutdown before the first install,
a stopped node's snapshot). Integration: `tests/recovery_persistence.rs`
(a restart on memory and on files in each mode; a failed cursor stops
the node and nothing is sent; a failed snapshot leaves it degraded) and
`tests/runtime_start.rs` (a restart on a data directory, a corrupt
cursor, another deployment, a node that keeps nothing on kept cursors).
`tests/recovery_persistence.rs` runs on a current-thread runtime with
paused time; the `block_in_place` path is held by `runtime_start`, whose
restart test reads the cursor file the node wrote.

Shown to fail: restoring the cursors without the tracker made the
restart test report a message told again; each fix of the review and
of its check was reverted in turn and its test failed (W35-11).

### W35-11 — the review, its check, and what was changed

The review (`analysis.md`, addendum 60, F379 to F389) found an empty
snapshot written at a shutdown before the first install (F379), the
stale cursors of W35-8 (F380), a snapshot whose streams said 10 items
and held 9 (F381), a restored body at a position its track kept missing
(F382), bodies taken by a tracker-only node (F383), records not written
(F384), the evidence log's torn tail (F385), two gaps of flushing
(F386) and tests that could not fail (F387); two departures it named are
kept and recorded (F388, F389; W35-5). The rest were changed in
`cb13ba8`. The check (addendum 61, F390 to F392) found that the
snapshot's guard also silenced a stopped node (F390), the refusal of
W35-8 broader than its risk (F391) and `docs/configuration.md` saying
more than the code does (F392); changed in `dc7d398`.

**Counts.** 2,957 tests where 2,922 were after WP28; the six of the pin
pass with their recorded digests.

## WP38 — Ledger-nonce wiring, cross-check, rollback hardening

Starting commit `58b33e0`. ADR 0063 is the package's decision record,
with a section "As built by WP38". It builds `CrossChecked`
(`src/chain/cross_check.rs`), the descriptor check of the indexer reader
(`src/chain/koios.rs`), the windowed reads and the check of the
deployment's rules in the follower (`src/chain/follower.rs`), the ledger
nonces and the second indexer in the runtime (`src/runtime/mod.rs`), and
the refusal's exit (`src/cli/run.rs`). Beyond the plan's file list it
changed `src/chain/source.rs` (`ChainSource::beacon_mismatch`),
`src/config/{raw,mod,validate}.rs` (W38-2), `docs/configuration.md`, and
the test support in `tests/common/` (the indexer stub moved there from
`tests/koios_reader.rs`). No dependency changed and `Cargo.lock` is as it
was; the six pin tests pass with their recorded digests.

### W38-1 — what the cross-check compares, and what it takes

DESIGN 11.9 asks that a second source's answers agree. Built as
`CrossChecked<A, B>`, a `ChainSource` and a `LedgerNonceSource`:
- the block at a height and the full result of a range of transactions
  must be equal; the network must be one;
- the clock is compared when the anchor is read, once, at start: the two
  anchors must have one slot length and place every slot at the same
  time;
- the tip is the lower of the two, so that what is confirmed is
  confirmed on both;
- the nonce of a ledger epoch is had when both have it and agree; one
  that one source has and the other not yet is not had;
- a descriptor is a mismatch if either source finds it one.
A disagreement is `ChainError::Unavailable("sources disagree on …")`,
on which the node holds as on any source that does not answer. A
disagreement on the clock leaves the node starting, with no chain status
(F408).

### W38-2 — each indexer its own token

DESIGN's configuration (15.2) has one `indexer_token_env`. Sent to
both indexers, the first's token would reach the second, which another
party may run (F393). Built: a key `chain.indexer_token_env_secondary`,
refused without `chain.indexer_url_secondary` and with a devnet; each
indexer is sent its own token or none. `RuntimeError::TokenEnv` names
the key whose variable is not set (F406).

### W38-3 — the deployment's rules are the follower's, and stop the node

DESIGN 15.3 steps 5 and 10 check the beacon at start-up, and the note at
this package put the check in `start_with` after the anchor is read.
Built in the follower, which is where the parameter output is first
read (W28-1): when it reads parameters whose beacon, cutoff margin or
least notice differ from those last found sound, it refuses the
deployment (`deployment_refusal`, and the source's
`beacon_mismatch`, W38-4) if
- the beacon is the deterministic test beacon off a devnet;
- the cutoff margin is below the beacon's floor;
- `min_notice` is below `max_cutoff_lead(beacon, cutoff_margin)`
  (appendix B, R-B3; equality is taken);
- the descriptor is not the network's.
It says why as `FollowerOutput::Refused`, last, and asks nothing more;
the loop ends with the reason, and the runtime stops the node with
`StopReason::DeploymentRefused`, which `run` prints and exits 2 for.
Appendix E 2.5 gives 2 to `Config` and `Key` only; 2 here by the
criterion of W28-3, a value the operator (or the deployer) changes.

Before WP38 the test beacon off a devnet left every epoch
`ParameterUnreadable` and the node held; it is now refused. Parameters
whose schedule cannot be read, and the ledger beacon on a devnet, which
has no nonce source, still leave the epochs unreadable, and the node
holds. The addresses of the registrations read in the poll of the
refusal are handed on before it. After a deep rollback that changes the
parameters, the refusal can come after epochs were given.

### W38-4 — the descriptor check

Appendix B 2.8 compares a ledger descriptor with the network. Built as
`koios::descriptor_mismatch(beacon, genesis, tip)`: the length of a
ledger epoch, the stabilisation window `⌈4k·den/num⌉` in integers, and
where the descriptor places the tip against the ledger epoch and slot
the indexer states. `ChainSource::beacon_mismatch` answers it, `None` by
default (a devnet and a chain in memory have no ledger descriptor to
hold to). The Koios endpoints are still unconfirmed against an instance
(T133a, open); the check is tested against the recorded genesis and tip.

### W38-5 — windows that halve and widen again

The note from the review of WP37 has the follower halve a window on
`RangeTooLarge`, and T134 asks that it "not ask for the same range again
on the next poll". Built: the window halves at each refusal, down to one
block, and doubles after four windows (`WIDEN_AFTER`) answered in a row
at its width; a window cut short by the target does not count, and a
refusal ends the run. A width kept for good would hold the reader at one
block after a single dense stretch (F396), so a source may be asked
again for a width it refused, at most once in four answers. The horizon
moves with each window, the addresses are handed on once a poll, and a
read cut short by a deep rollback hands none on (F397).

### W38-6 — the ledger nonces

The runtime gives the follower the indexer as its nonce source (a clone
of the client, which shares the genesis it read), through `CrossChecked`
with a second indexer. A devnet has none. W28-2's refusal of
`chain.indexer_url_secondary` is lifted.

### W38-7 — tests

Library: `src/chain/cross_check/tests.rs` (agreement, a differing block
hash and transaction list, the lower tip, the clocks, the nonces, a
refusal of either source),
`src/chain/koios.rs` (the descriptor of the network, and each way one
differs), `src/chain/follower/tests.rs` (each rule refused and the
deployments of the tests taken, `min_notice` equal to the lead taken,
the halved and widened windows, a rollback met between windows, a
rollback read again in windows, the loop that ends with the reason).
Integration: `tests/cip_in_process.rs` (a ledger epoch boundary whose
nonce comes late, a deep rollback that changes no snapshot and one that
changes the running snapshot), `tests/runtime_start.rs` (a deployment
whose `min_notice` breaks R-B3 stops a running node with exit 2, its
reason carrying no path), `tests/runtime_indexers.rs` (a node over two
stub indexers, each asked with its own token; held when their clocks
disagree; a token variable that is not set named by its key),
`tests/koios_reader.rs` (the descriptor against the recorded genesis and
tip), `src/config/tests.rs` (the second token's key).

The in-process tests run on a chain in memory of a Cardano network, as
the ledger beacon needs, with a confirmation depth of 0: the floor of 10
on a Cardano network is the configuration's, which these tests do not
read. The refusals of the margin, the descriptor and the test beacon on
a Cardano network are tested at the follower and the reader, not with a
running node; the running node's refusal is the same path, tested with
R-B3 on a devnet.

Shown to fail: each fix of the review and of its check was reverted in
a copy and its test failed (W38-8).

### W38-8 — the review, its check, and what was changed

The review (`analysis.md`, addendum 62, F393 to F401) found the first
indexer's token sent to the second (F393), the runtime's wiring without
a test (F394), a rollback test that passed with rollbacks not noticed
(F395), a window that never widened (F396), addresses of a read a
rollback cut short handed on (F397), a refusal printed when a signal
stopped the node (F398), ADR 0063 and the guide saying more than the
code (F399, F400) and these records missing (F401); changed in
`e6a8ae2`. The check (addendum 63, F402 to F411) found a race in the
two-indexer test (F402), a rollback count that was not per reader
(F403), a window helper that did not hold the rule (F404), and smaller
points; changed in `5dba7fd`, F408 kept.

**Counts.** 2,983 tests where 2,957 were after WP35; the six of the pin
pass with their recorded digests.

## WP29 — Devnet tooling

Starting commit `b190f10`. ADR 0061 is the package's decision record,
with a section "As built by WP29". It builds the devnet
(`src/devnet/{mod,tx,ledger,log_clock,writer}.rs`), the commands `devnet
init | tx | tick | show` and `ctl` (`src/cli/{devnet,ctl,mod}.rs`), and
lifts the runtime's refusal of the chain-log clock (`src/runtime/mod.rs`).
Beyond the plan's file list it changed `src/chain/devnet.rs` and
`src/chain/mod.rs` (`DevnetChain::hold`, `Held`; W29-7), made two
describing functions of `src/runtime/mod.rs` crate-visible (the chain's
and a key file's refusal without a path), and added
`tests/devnet_tools.rs` (a node on the chain-log clock, in process). No
dependency changed and `Cargo.lock` is as it was; the six pin tests pass
with their recorded digests.

### W29-1 — the shapes of the library

Appendix E 2.8 gives the builders `&Manifest` and `DevnetLedger::scan` a
`ChainError`. Built:
- the builders take `&tx::Registries` (the three script hashes and the
  operator), which a test makes without a manifest;
  `Manifest::registries()` gives it;
- `update_node` takes the epoch it is made in (`now: EpochIndex`), to
  check that the topics it lists are live then;
- `DevnetLedger::scan` and `init` answer `DevnetError`, whose variants are
  the devnet's own (`Exists`, `Spec`, `Manifest`, `Chain`, `Config`,
  `Key`, `Tx`, `Unrecorded`), each without a path; a chain's refusal is
  described as `run` describes it (ADR 0060);
- `init` takes the clock it writes the genesis at (`&Arc<dyn WallClock>`);
- `TxError` has, beside the rules of DESIGN 16.2, `NoParameters`,
  `AlreadyRegistered`, `NotOperator`, `NotWithdrawing`, `ClaimTooEarly`
  and `NotEnding`: what a validator refuses for a reason of its own;
- the operator's transactions are made by `devnet::transact` (W29-7), the
  devnet is read by `devnet::read`.

### W29-2 — the commands

Appendix E 2.2 is followed, with these differences:
- `devnet up` is WP30's, with the harness it serves;
- `devnet tx claim-node --node` is added: the builder exists, and a
  withdrawn node's entry has to be closable;
- `devnet tick --slots` takes 1 or more, and `register-node --topics` is
  required: a tick of none and a registration on no topic are refused
  anyway;
- `ctl --token-file` names a TCP interface's token file beside
  `--socket`; with `--config` it is read from `[control]`;
- `ctl publish` prints the node's answer whole, `duplicate` included;
- `ctl wait` waits for a node that does not listen yet, trying again every
  50 ms within its deadline (on TCP the token file has to exist, which a
  node writes at its first start); every connection has a deadline of
  10 s; `publish --retry-ms` tries again at every change of the node's
  status and gives up, with the refusal, when the node closes the
  connection;
- exit code 2 also for a token file (`ctl`) and a key file (`devnet tx
  register-node`), as for every file the operator fixes (ADR 0060).

### W29-3 — the claim's epoch

DESIGN 16.2 has `retire_node` set `claimable_from = current epoch +
withdrawal_delay`. That lets a deposit be claimed during an epoch whose
snapshot holds the node active (F412). Built as the CIP and the contract's
requirement (N4; appendix E, C-N6) have it: `max(e_wait + delay, e_last +
1)`, where `e_wait` is the first epoch that starts at or after the
retirement and `e_last` the last epoch whose start is less than
`min_notice` slots after it (`tx::claimable_from`).

### W29-4 — the genesis

DESIGN 16.1 and appendix E 2.8 append the genesis "at the slot the clock
reads when `init` runs". Read at every record, a clock that moves while
the genesis is written put the last entries of a large or fast devnet
after the first epoch's cutoff (F413). Built: the chain of the genesis is
opened with a clock held at its start, so every record is at slot 0
(`s0 = 0`, the slot of `system_start_unix_ms`). The first epoch starts at
slot 4 and its cutoff is slot 1, as DESIGN 16.1 has it; appendix E 2.8
says the cutoff is at `s0`, which the formula of the cutoff (start − lead
− margin) does not give.

### W29-5 — derivations and the manifest

- With `--seed`, the devnet's identifier is the first 16 bytes of the key
  seed of role `"devnet"`, index 0; appendix E 2.8 gives no derivation of
  it.
- Each `--publisher alias=i` is one fresh key, held by node `i`; an alias
  is 1 to 32 letters, digits, `-` and `_`, and not 64 hexadecimal digits.
- The manifest's `clock` is `ManifestClock` (`system`, `chain-log`).
- With `--seed`, the keys, the identifier and the chain's records are the
  same at every run; `genesis.toml` holds the start time, which is not.

### W29-6 — what `node.toml` states

- `node.worker_threads = 2`; `chain.poll_interval_ms` 200 on the system's
  clock, 20 on the log's, so a tick is read soon.
- `[transport.limits]`: `max_pending_per_source = 4(n + 1)` and
  `accept_rate_per_source = [16n, 2n]` for `n` nodes, since every node of
  the devnet is one source to every other (the note of WP28).
- `profile.population_max = max(40, nodes + ghosts)`.
- The tick-counted keys of `[recovery]` are scaled to the slot,
  `ceil(default · 1000 / slot_ms)`, when a slot is not a second.
- `recovery.fresh_start = true` for a devnet of one node (DESIGN 16.1); a
  lone node publishes once its first catch-up round has run its course,
  `catchup_fallback_ticks + request_timeout_ticks` slots into its first
  epoch.

### W29-7 — the operator's lock

Appendix E has the commands open the chain, read and append. Two
operators at once lost manifest entries and spent one fuel input twice
(F414), and a transaction was checked against one slot and written at a
later one (F415). Built: `DevnetChain::hold` takes the chain's lock and
gives a `Held`, which reads and appends (`Held::submit_at`) without taking
it again; `devnet::transact` reads the manifest, the registries, the slot
and the fuel, builds, appends at that slot and writes the manifest, all
while the lock is held. The manifest is written to a per-process
temporary file, flushed and renamed into place. A transaction written
whose manifest is not is `DevnetError::Unrecorded`, which names what the
manifest misses (F430). `Held::chain()` gives the chain itself, through
which an append would wait for the lock the `Held` has (F435).

### W29-8 — the tests

T104 asks for "`ctl` exit codes against an in-process node". The exit
codes are of the binary, so the tests run `pubsub-node run` and `ctl` as
processes (`tests/cli_commands.rs`, module `ctl`); `tests/devnet_tools.rs`
runs a node on the chain-log clock in process. `ctl publish --retry-ms`
giving up when the node goes away has no test: the test cannot know that
the first refusal came before the shutdown (F431).

### W29-9 — the chain-log clock

The refusal of `chain.devnet_clock = "chain-log"` (W28-2) is lifted: the
runtime opens the devnet with `LogClock`, and ADR 0060 says so in a note
"Since WP29".

### W29-10 — the review

The review found three major points (the claim's epoch, the genesis's
slots, two operators at once) and the check of the fixes none; what each
point was and what changed is in `analysis.md`, addenda 64 (F412 to F428)
and 65 (F429 to F435).

## WP30 — Process harness, devnet scenarios, `devnet up`

Starting commit `1893cf4`. ADR 0061 is the package's decision record,
with a section "As built by WP30". It adds the process harness
(`tests/common/procnet.rs`), thirteen scenarios (`tests/devnet_process.rs`),
`devnet up` (`src/devnet/supervisor.rs`, `src/cli/devnet.rs`, a variant
`DevnetError::Nodes` in `src/devnet/mod.rs`), its tests
(`tests/cli_commands.rs`, module `up`, and unit tests in the supervisor)
and a section of `docs/running-a-devnet.md`. The tokio dev-dependency
gains the feature `process`; `Cargo.lock` is as it was; the six pin tests
pass with their recorded digests.

### W30-1 — the harness's shape

Appendix E 2.9 gives `ProcNet` a `ManualClock` and a `DevnetChain` of its
own, and `submit(tx)`. Built: the harness writes to the chain only
through WP29's library, so that it is ordered with any other writer by
the chain's lock: `advance` is `devnet::tick`, `transact(build)` is
`devnet::transact` (the transaction is built while the lock is held, at
the slot it is written at), and `refused(build)` gives a builder's
refusal. Besides:
- `create` is synchronous; `create_on(spec)` keeps the clock the spec
  names, for the system clock, where `advance` moves nothing;
- a started node counts once its first status is read (`follow`), so a
  wait over every running node never passes over one that has said
  nothing yet; `statuses()` is `None` only for a node that does not run;
- `publish_through(candidates, …)` publishes through the first node that
  takes the publication (W30-3); `refusal(i, …)` gives one refusal's
  code; `Recorder::message_in_place` waits with no slot passing (for
  `degraded_hold`, where a tick cannot be appended);
- the nodes are declared before the directory and are killed and reaped
  when the harness is dropped, before the directory is removed.

### W30-2 — the scenarios

Appendix E 4.4 lists twelve process scenarios; three of them are
recovery's and WP36's (`crash_and_catch_up`, `missed_final_publication`,
`publisher_restart_keeps_sequence`). Built here, beside the other eight:
`kill_and_restart` (T108's "a killed and restarted node re-forms its
links and receives new messages") and `two_devnets_do_not_mix` (T108's
last item). Where they differ from the table:
- `publish_and_receive` runs five nodes, as T108 asks, and every other
  node receives both messages. A node hands its application only a
  message whose signature it verified; a delivery is the test of it.
- `rotation` does not assert `admissions_granted` back to 0: the count
  is of the epoch, and admissions are granted again as soon as the links
  of the new epoch form, so no status after the rotation is certain to
  show 0. Delivery after each rotation is to node 4.
- `restricted_topic` does not assert that node 1's refused publication
  "never appears on node 2": a publication refused by the local
  interface is never signed nor sent.
- `revocation_at_tip`: the publisher key is held by node 0 only, which
  refuses to sign with a revoked key, so the receive side (a node
  dropping a message under a key revoked at its tip) is not reachable
  through a local interface; it is tested in process (`src/state/tests/cip_epoch.rs`). The part
  where node 2 is killed before the revocation and does not recover m0
  after it is recovery's, and WP36's.
- `late_joiner` takes the cutoff from the schedule
  (`epoch::schedule::cutoff_slot`) and asserts that the late node has no
  topic through epoch 1 and that no node names it in a link or a
  session.
- `koios_configuration` is not built: it needs a Koios stand-in that
  serves a devnet's chain (`/genesis`, `/tip`, `/blocks`,
  `/credential_txs`, `/tx_info`, `/tx_cbor`, `/epoch_params`) from its
  log, which is more than `tests/common/koios_stub.rs` is. It is left to
  WP39's review, as an open item (`tasks.md`, the note at WP39).

### W30-3 — the gate scenario

E13 asserts links sound, not complete: of 41 registered identities 7
run, and a node's picks fall on ghosts as often as on running nodes. A
link to a ghost stays `awaiting_accept`; a dial to a running node that
failed (its endpoint read before it was registered, or before it
listened) is tried again at a slot tick once its real-time back-off is
over. So the scenario waits, with slots passing, until no link between
running nodes is half made. A node none of whose own picks answered
cannot tell whether it published before (DESIGN 14.6: the catch-up gate
opens on a round its own selections stand behind) and answers
`catch_up_pending` for as long as that lasts: the scenario publishes
through the first node that takes the publication, and asserts delivery
to every node of that node's component, which has at least one other
node (a pick that answered).

### W30-4 — two devnets

The first devnet's node 2 has no process; its registered endpoint is the
address of a node of the second devnet that has the same identity, and
the first devnet's nodes 0 and 1 are registered in the second too. So
only the deployment tells the sessions apart (the handshake's deployment
binding, DESIGN 17). The scenario asserts what the status shows: each
node of the first devnet asked node 2 for a link, which stays
`awaiting_accept` over twenty slots, and no node of either devnet holds
a session with a node of the other. The status cannot show that the
dial reached the twin (a link is `awaiting_accept` from the moment its
request is queued, reached or not); the node's log says so
(`handshake.refused`), and logs are not a test surface.

### W30-5 — `devnet up`

As in Appendix E 2.8, with:
- the children run in a process group of their own, so that a Ctrl-C at
  a terminal reaches `devnet up` only and the stop is the one it makes
  (close every standard input, wait 10 s, kill);
- a second signal kills at once; a signal while a node has not written
  its start-up line stops the nodes started;
- a node that does not start is reported with its exit code (or as
  killed after 30 s), and the nodes started before it are stopped;
- once every node has stopped by itself `devnet up` ends with 1; a stop
  as asked ends with 0, and with 1 if a node had to be killed; `--only`
  naming a node the devnet does not have is a usage error (2);
- `--only` takes indices, repeated or comma-separated.
Not tested: the kill after the 10 s patience (a test of ten seconds), and
`SIGTERM` at the command line (the handler is `runtime::signals::
Terminate`, the one `run` uses, whose `SIGTERM` has a test).

### W30-6 — the time

`tests/devnet_process.rs` runs its thirteen scenarios in 8.6 to 8.9 s
with the default parallelism on this machine (40 s asked); the longest
alone is under 3 s. The measure is recorded, not asserted (`analysis.md`,
C1).

### W30-7 — the review

The review found no major point; the check of the fixes found that the
two-devnet scenario did not yet set only the deployment apart, and an
assertion of `late_joiner` that held whatever the node did. What each
point was and what changed is in `analysis.md`, addenda 66 (F436 to
F448) and 67 (F449 to F456).

## WP36 — Recovery process scenarios and control queries

Starting commit `d28c370`. The package has no ADR of its own. It adds
seven scenarios to `tests/devnet_process.rs`, `ProcNet::persist` to the
harness, and the commands `ctl messages` and `ctl equivocation`
(`src/cli/ctl.rs`, with a test in `tests/cli_commands.rs` and two rows of
`docs/running-a-devnet.md`). The three queries were complete already
(W27-3, W27-4): no file of `src/control/` changed. No dependency changed;
the six pin tests pass with their recorded digests.

### W36-1 — the scenarios

Appendix E 4.4's recovery scenarios, and T127's:
- `crash_and_catch_up`: four nodes; node 3 is killed and restarted with
  nothing kept; it receives m2 first, is told of the gap 0..1, receives
  m1 and m0 by recovery, marked late, the gap closes, and it holds what
  nodes 1 and 2 hold. Appendix E's "and 0 when persistence is off" is the
  case built: the restarted node keeps nothing.
- `missed_final_publication`: node 3 keeps its tracker
  (`tracker-only`) and is stopped gracefully, so that it holds the head,
  sequence 0. The last message, sequence 1, is published while it is
  down; restarted, it receives it by catch-up, no gap is told, and once
  its round has ended it misses nothing. Killed rather than stopped, the
  node would have kept nothing (its tracker is written every
  `snapshot_interval_ticks`, at each install and at shutdown; WP35), and
  the case would be a late joiner's.
- `publisher_restart_keeps_sequence`: with `tracker-and-bodies`, a
  publisher killed after three messages and restarted takes its next
  publication at once, sequence 3, with no slot passing.
- `publisher_restart_without_persistence_catches_up_first`: with nothing
  kept, the publisher's stream shows the head of its own stream, learnt
  by catch-up, before its next publication, sequence 3. Appendix E's
  "first `publish` answers `catch_up_pending`" is not asserted: the round
  can suffice before the first request reaches the node, and numbering
  opens when a round has sufficed, which can precede the round's end
  (`recovery::next_publication`).
- `equivocation_is_delivered_with_its_evidence`: two messages signed by
  one registered identity with no process, for sequence 0, handed to
  nodes 0 and 1 (`publish_signed`); every node delivers both, the one it
  took second naming the other (`conflicts_with`), tells of the
  equivocation, and gives both as `equivocation`'s evidence, byte for
  byte as they were signed.
- `messages_returns_a_retained_range`: seventy messages; `messages` gives
  64 and `next = 64`, and the rest from there.
- `revoked_before_the_restart_is_not_recovered` (`revocation_at_tip`'s
  second half): node 2 is killed, the key removed, node 2 restarted; after
  the rotation and node 2's round of the new epoch it holds nothing of the
  key, while the key listed instead publishes to it. Its peers do not
  name the revoked stream (`serve_heads` skips a publisher not
  acceptable), and node 2 refuses its messages itself; the two together
  are what the scenario shows.

### W36-2 — a publication with no link

A publication made while its publisher holds no link on the topic is
taken, with `forwarded_to: 0`, and nothing sends it when links form: no
handler of a new link sends what the node holds. Its peers learn of it
from the next message of the stream (whose parent reveals the gap) or
from a catch-up round of theirs: `retry_ticks` after a round that did
not suffice, or `catchup_refresh_ticks` after one that did, ten minutes
with slots of one second. A publisher restarted before its links
re-form, whose last publication is its last for a while, is read that
late. This is the design's (CIP: "catch-up discovery can reveal that
final message"), and the scenario waits for the mesh and publishes once
more. `forwarded_to` is the application's sign of it.

### W36-3 — `ctl messages` and `ctl equivocation`

`ctl messages --topic --publisher [--first] [--last]` prints the
`messages` answer (`{"messages":[<CBOR hex>…],"next":…}`; `--first`
defaults to 0, `--last` to the largest number); a range that runs
downwards is a usage error (2). `ctl equivocation --topic --publisher
--sequence` prints `{"evidence":…}`. Appendix E names neither among
`ctl`'s commands; T128 names `src/cli/ctl.rs`.

### W36-4 — the time

`tests/devnet_process.rs` runs its twenty scenarios in 10.8 to 11.2 s on
this machine with the default parallelism (40 s asked).

### W36-5 — the review

The review found four points of weight: three scenarios that did not yet
prove what they said, and the publication with no link (W36-2); the
check found that two of the fixes did not hold (an assertion that a
round ends before numbering opens, which failed two runs in fifteen, and
a final publication whose node had kept nothing). What each point was
and what changed is in `analysis.md`, addenda 68 (F457 to F465) and 69
(F466 to F469).

## WP40 — Signature scheme tags in the registry

Starting commit `2b63369`. ADR 0065 is begun ("As built by WP40"); WP41
and WP42 finish it. CIP-0206 was read at commit
`348bf84cfbf3814d8021abcb8d8e942e6a95b9f8` of the CIPs repository (status
Proposed): `algId` 4 is SLH-DSA-SHA2-128s with 32-byte public keys and
7,856-byte signatures, pure SLH-DSA with an empty context. No dependency
changed; the six pin tests pass with their recorded digests.

### W40-1 — CIP-0206 reserves the identifier 0

Appendix F (F.1.1, decision F-D1) takes `0x0000` for Ed25519 on the
reading that CIP-0206 assigns Ed25519 none. CIP-0206 at the commit read
does more: it **reserves** `0x0000` as never valid. The list keeps 0 for
Ed25519, because a publisher entry is not a CIP-0206 object: no Ed25519
key is ever written as a CIP-0206 envelope by this implementation, and
CIP-0206's own parser would refuse one. If keys of both kinds are ever to
be written in CIP-0206's envelope (WP42's text form for tagged keys
writes SLH-DSA keys only), Ed25519 needs an identifier from the CIP. This
is feedback to the CIP, with F-D1, for WP39.

### W40-2 — the identifier as the datum's integer

App F gives `from_alg_id(id: u16)`. It takes a `u64`, the datum's
integer: an identifier beyond 16 bits is no scheme the node knows, and
the entry is skipped like any other unknown one. An `alg_id` that is not
an integer in `0 ..= 2^64 − 1` (negative, wider, or not an integer) makes
the datum malformed, as every integer field does; App F's skip rule is
for an identifier the node does not know, and none of those is one.

### W40-3 — the scheme beside the policy, not in it

App F suggests `BTreeMap<PublicKey, SignatureScheme>` in place of the
restricted policy's set "or the equivalent the package finds smallest".
`PublicationPolicy` is shared with the prototype profile, so it is not
changed: `TopicRecord::schemes` holds the publishers whose scheme is not
Ed25519, and `TopicRecord::scheme_of` gives Ed25519 for every other key.
Every key in `schemes` is one the restricted policy names (a debug
assertion where the digest is written). The datum keeps the list as
written (`DatumPolicy::Restricted(Vec<PublisherEntry>)`), so that a datum
decoded and encoded again is the same bytes, and
`DatumPolicy::publishers` applies the skip rules and T7.

### W40-4 — the narrowings and a change of scheme

DESIGN's narrowings (a key removed after the cutoff is refused for the
rest of the epoch) were by key bytes. A key listed again under another
scheme would have stayed permitted under the snapshot's. Each narrowing
now records the schemes every observed restricted state lists its keys
under (`TipNarrowing::stated`), and `TipNarrowing::permits_under(key,
node_keys, scheme)` refuses a key some state lists under another scheme
than the one asked: a change of scheme is a revocation and a grant, and
the grant waits for the next snapshot. The node state still calls
`permits`: it does not yet know a publisher's scheme (it builds
`TopicEntry` from the policy alone), and nothing is sent under SLH-DSA
before WP41, which switches it (note at WP41 in `tasks.md`).

### W40-5 — what the design documents still say

`design/epochs-chain.md` (the snapshot layout, `pubsub/snapshot/v1`, and
the topic datum's `List<B32>`) and DESIGN 10.1 and its vector (405
bytes, digest `b03787af…70f2`) describe version 1. They are not edited.
The layout is `pubsub/snapshot/v2` with `alg_id` (u16) before each
publisher key; the design's vector, written again, is 407 bytes with
digest `f6688a08d8888a81626dc9c373700d54cf5ab79c913064723d6d7b7ea70a624c`,
and the three other recorded vectors were written again too
(`src/chain/snapshot.rs`). The datum fixtures `tests/fixtures/datums/
topic.hex` and `topic-indefinite.hex` list one key of each scheme.

### W40-6 — `devnet show`

`devnet show --json` lists a restricted topic's publishers as the reader
reads them, `{"key": <hex>, "scheme": "ed25519" | "slh-dsa-sha2-128s"}`,
sorted by key; an entry the reader skips is not shown. Before, it listed
every key as hex. The devnet's `tx set-policy` still writes Ed25519 keys
only: tagged keys on the command line are WP42's (App F, F.4).

### W40-7 — the review

The review found no bug in the decoder, the encoder, the publisher rules
or the digest, and five mutations were caught; it found the narrowings
blind to a change of scheme (W40-4), `devnet show` listing raw entries,
and a stale module doc. The check found the fixes correct and two paths
no test held: the narrowings of an epoch given after the change, and any
property over schemes. What each point was and what changed is in
`analysis.md`, addenda 70 (F470 to F477) and 71 (F478 to F483).

## WP41 — Message version 2 and the scheme-aware message path

Starting commit `ff724e6`. App F sections F.1.3 (the `SchemeVerifiers`
seam, without SLH-DSA) and F.3. No dependency changed: verification under
SLH-DSA is exercised with a test-only verifier installed for that scheme.
The experiments pin passes unedited with its recorded digests; the
prototype profile never builds a version 2 message.

### W41-1 — the signature as bytes in the core and on the wire

`DecodedMessage` and `PlainMessage` hold the scheme and the signature as
bytes of the scheme's length (`Vec<u8>`); version 1's `[u8; 64]` forms
stay at the call sites that are Ed25519 by construction (links, local
publication). Decoding a message now allocates once more, for the
signature, so the allocation bounds of `tests/wire_allocation.rs` were
stated again: `MOST_REQUESTS` 5 and `HELD` 168. The wire codec still
carries a message as its CBOR, so neither `Publish` nor the recovery
bodies got a new kind; a signature of another scheme's length has no
encoding in the prototype profile.

### W41-2 — the bounds stated in the version 2 value

`MAX_ENCODED_LEN_V2` is 73,522 bytes: the version 1 bound, 65,728, plus
the 7,794 bytes a 7,856-byte signature with its three-byte head and the
identifier's one byte add. Every bound derived from the encoded length is stated in it:
the wire frame's compile-time check, the recovery codec's embedded sizes,
the persistence record bound, the local interface's line (W41-4) and the
configuration's least frame. A side effect: a version 1-shaped input of
65,729 to 73,522 bytes is now read, and refused for its payload
(`PayloadTooLarge`, `payload_too_large` on the local interface) where it
was refused as malformed (`bad_request`) before. Anything over 73,522 is
malformed, as before for anything over 65,728.

DESIGN (section 8, `decode_cbor` at most 65,728), `design/recovery.md`,
and ADRs 0049, 0055 and 0060 still give 65,728 bytes, and ADR 0060 a line
of 140,000. They are not edited; the values in force are the ones here
and in `docs/local-interface.md`.

While restating the recovery codec, `embedded_size` and `embedded_len`
were found computing version 1 lengths for every message. They take the
scheme now; a version 2 message in a range or catch-up body was otherwise
counted short.

### W41-3 — the store counts the signature beyond 64 bytes

The store and tracker budgets charge a message its payload plus 256 bytes
(DESIGN 7.3). A 7,856-byte signature would have ridden inside that
overhead, so `accounted_size` adds the signature's length beyond 64:
`payload + 256 + (signature − 64)`. `LARGEST_ACCOUNTED_BYTES` is 73,584
and `largest_accounted(scheme)` gives 65,792 for Ed25519 and 73,584 for
SLH-DSA. `MIN_STREAM_MAX_BYTES`, two of the largest, goes from 131,584 to
147,168, so a configuration with a stream budget between the two, valid
before, is now refused at startup. The accept bucket's refill
(`ACCEPT_BUCKET_REFILL`, 65,792) is unchanged: it bounds the rate of
version 1 traffic as before, and a version 2 message waits longer for its
tokens.

A range request is sent once the stream has room for the reserve and the
largest message **of the stream's publisher's scheme**
(`ACCEPT_HEAD_RESERVE + largest_accounted(scheme)`, the scheme from the
topic's list, Ed25519 for an unlisted key), so version 1 streams are
recovered at the same moment as before.

### W41-4 — the local interface's request line

`MAX_REQUEST_LINE` goes from 140,000 to 160,000 bytes, so that a
`publish_signed` request carrying the largest version 2 message as hex
still fits (a compile-time check: the message's hex and 4,096 bytes
within it). The refusal of a longer line names the new value.

### W41-5 — a range request names any 32-byte publisher

The wire form of a range request parsed its publisher as an Ed25519 point,
so a range request for an SLH-DSA publisher had no encoding and a
received one was refused. It is now any 32 bytes in both directions; a
field of another length is still not encodable ("the publisher is not 32
bytes"). Found by the check of the review's fixes (F493).

### W41-6 — the order of the message path and the causes

The path, in order: received on a link; subscribed; registered;
**version 2 on an open topic** → `VersionNotAllowed`; the publisher's
standing, now `permits_under(key, node_keys, scheme_of(key))` (F480);
**the stated scheme not the listed one** → `SchemeMismatch`; malformed
for the profile; the duplicate fast path; the signature under the listed
scheme through `SchemeVerifiers`, where **no verifier built** →
`SchemeNotBuilt`. Notes:

- `VersionNotAllowed` comes before the publisher check, as App F orders
  it, so a key unregistered on an open topic is told
  `version_not_allowed`, not `not_authorized`.
- `SchemeMismatch` and `VersionNotAllowed` are always reached before the
  verifier, so both are plain drops; App F's case of a mismatch found
  after the signature does not arise, since the version 2 signature input
  includes the identifier.
- `SchemeNotBuilt` is a plain drop and never a strike, on the link path
  and on recovery: on the recovery path only `InvalidSignature` counts as
  forged.
- Each drop cause's documentation says whether it is reached before or
  after the verifier.

### W41-7 — the seam the runtime does not use yet

`State::install_verifier` installs a verifier for a scheme; the runtime
installs none, so a node built today drops every version 2 message as
`SchemeNotBuilt`. Local publication signs with the node's Ed25519 key, so
a local publication on a topic that lists the node's key under SLH-DSA is
refused with `scheme_mismatch`. App F's "`run` logs once per topic" whose
scheme it cannot verify is not built. All three are WP42's (notes at WP42
in `tasks.md`).

### W41-8 — the application's message event

The message events the local interface sends to an application do not
state the scheme. The publisher key alone no longer says how the message
was signed; WP42 adds the scheme to the event.

### W41-9 — the review

The review found no bug in the encoding, the decoder or the path's order;
it found range timing changed for version 1 streams (W41-3), and paths no
test held: `SchemeNotBuilt` on recovery, `permits_under` in the state,
local publication, and properties and allocation tests that built only
version 1. The check found the range request's publisher parsed as an
Ed25519 point (W41-5), the conversion generators and the over-limit
allocation test still version 1 only, and documentation left partial.
Mutations tried after the fixes, each caught: the range threshold moved
either way, `SchemeNotBuilt` counted as forged, `permits` in place of
`permits_under`, and the range publisher parsed as a point. What each
point was and what changed is in `analysis.md`, addenda 72 (F484 to F492)
and 73 (F493 to F499).

## WP42 — SLH-DSA behind `pq-signatures`, keys and local publication

Starting commit `0356aab`. App F sections F.1.3 and F.4; ADR 0065, "As
built by WP42", has the dependency (`fips205` 0.5.0), the signing choices
and the key forms. Commits `cbbeb2b` (the minimum toolchain), `79e4499`
(the package), `f875b6e` (the review), `c2d8fda` (an older test's bound),
`b21e2f1` (the check). The experiments pin passes unedited with its
recorded digests.

### W42-1 — the number is read again, not reserved

F.4: "sequence and parent are reserved before signing". The node numbers
the message before it is signed but holds nothing: a sequence number is
taken only when a message is accepted (`Recovery::note_publication`), and
while a signature is made a message of the stream may be accepted from
elsewhere: one the application hands in with `publish_signed`, one under
the key from a peer, one that catch-up or recovery brings. A reservation
cannot hold a position against a peer's message. So when the signature
comes back, the core asks `next_publication` again. The same number: the
message is published. Another: the message is checked again as a new
request would be, numbered after what came, and signed again under the
same request; the signature over the old number is dropped, never sent or
stored. A stream that can no longer be continued (`own_equivocation`,
`catch_up_pending`) refuses it, and each publication that waited behind it
in turn. What results is what a publication asked for at the moment the
signature came back would have got.

Re-signing is sound because SLH-DSA is stateless; a stateful scheme (XMSS,
LMS) would need a real reservation. A stream that keeps moving can make a
publication be signed again more than once; each round ends when the
stream stops moving, and nothing bounds the number of rounds. Rejected:
refusing or queuing `publish_signed` on a stream being signed, which holds
the position against the application only.

### W42-2 — the shell hands back the signature alone

F.4: the shell "hands the core the signed message". The core keeps the
message it numbered for each request (`Signing::in_flight`) and the shell
returns only the signature (`Event::PublicationSigned(SignedBack)`, whose
fields only the crate can set), which is verified on the message path as
every signature is.

### W42-3 — Ed25519 publications are signed on the core

F.4 keeps signing off the core because an SLH-DSA signature takes a
tenth of a second and more. An Ed25519 signature takes tens of
microseconds, so `sign_local` still signs Ed25519 publications in the
transition, synchronously, and their order and answers are as before. A
`Signer` must not panic (its documentation says so): an Ed25519 signer
that panics stops the node's loop. A signer of another scheme that panics
is refused at start, or its publication is refused.

### W42-4 — the key file's scheme field is the line's first word

F.4: "Key files (ADR 0050) get a `scheme` field". The key file stays one
line: `slh-dsa-sha2-128s <128 hexadecimal digits>`. A line whose first
word is not a scheme's name is an Ed25519 `pubsub_sk1…` (Bech32 has no
space), so every existing file reads as before. A first word `ed25519` is
refused as needless, so that each key has one form. The node key reader
refuses a file of another scheme, and `key registration-proof` refuses
such a key: the node's own key is Ed25519 (App F, F.1). A public key file
of another scheme holds the key's text form, the CIP-0206 object in
hexadecimal. `MAX_FILE_LEN` is 148 bytes.

### W42-5 — the checks at start

App F leaves open how a node learns that its publisher keys can be used.
The state refuses a publisher key of a scheme with no verifier installed
(`LocalSchemeNotVerified`) and one of the wrong length for its scheme
(`LocalKeyNotOfItsScheme`). The node then signs the tag
`pubsub-node/signer-probe/v1` with each SLH-DSA signer, on a blocking
thread, and verifies the signature under the key; one that does not
verify, or a signer that panics, is refused
(`LocalSignerNotOfItsScheme`), reported as a signer that does not produce
the scheme's signatures. Start-up takes one signature longer per such
key.

### W42-6 — the devnet's publishers of each scheme

F.4 names "the devnet tooling's `topic set-publishers`"; the tooling's
command is `devnet tx set-policy --publisher`, and it takes the text form
of a key of either scheme. `devnet init --publisher alias=i[:scheme]`
makes a publisher key of the scheme from the devnet's seed; the key file
of an Ed25519 key keeps its name (`keys/publisher-<alias>.sk`), another
scheme's has the scheme's name after the alias. A topic takes at most one
key of each scheme, so that `ctl` and the tests name a topic's publisher
by its scheme; the registry allows more.

### W42-7 — `signing_failed`

A signer of another scheme that gives no signature (it panicked on its
thread) is answered `signing_failed`, a new refusal code, and the number
it was to have goes to the next publication. The shell logs
`signing_failed` with the request's id, beside the core's
`publish_refused`. The local interface says not to ask again before the
signer is mended: a deterministic signer that failed fails again. The
publications waiting on a stream have no bound of their own. Through the
local interface they are bounded all the same: a connection handles one
request at a time, and the connections are bounded. An application that
embeds the node and calls `Node::publish_local` is its own bound.

### W42-8 — the log of a scheme the build cannot verify

App F: "`run` logs once per topic" whose scheme it cannot verify. The node
logs `scheme_not_built` when it installs an epoch, once in the process for
each topic it is a member of that lists a key under such a scheme; a topic
it is not a member of brings it no messages to drop. The drops themselves
are `SchemeNotBuilt`, as WP41 built them.

### W42-9 — the message event's `scheme`

The local interface's message event has a `scheme` field (`ed25519`,
`slh-dsa-sha2-128s`) after `publisher`. A line without it is read as
Ed25519, so a client of the earlier version reads both. The recorded
event fixture was written again with the field.

### W42-10 — the dependency in the dev profile, and the vectors kept

`[profile.dev.package.fips205]` and `[profile.dev.package.sha2]` are at
`opt-level = 3`: unoptimised, one SLH-DSA signature takes about nine
seconds. Release builds are unaffected; `sha2` is also the node's own
hash, so debug builds hash faster than before.

Of the ACVP files, the groups of SLH-DSA-SHA2-128s are kept, and of
signing and verification those of the external interface without
pre-hashing, deterministic and hedged. The node's signer is checked
against the one deterministic case with an empty context; the crate is
checked on every kept case, its hedged signing through a randomness source
that gives the case's `additionalRandomness`.

### W42-11 — the minimum toolchain

The crate declares Rust 1.85. It had not built there since WP23: the TCP
session read its fields with const generic arguments inferred by `_`,
which Rust 1.89 first accepts. The arguments are spelled out (`cbbeb2b`)
and the crate checks on 1.85 with and without the feature. CI had built
only with all features on stable; it now also runs clippy and the tests
with the default features and a 1.85 job.

### W42-12 — an older allocation test's bound

The property `reading_any_bytes_allocates_no_more_than_the_bytes_and_a_reserve_at_a_time`
(`tests/wire_allocation.rs`, from WP32) bounded a recovery response's
requests by three for each message the bytes could hold and three beside;
the exact cost the same test asserts for an accepted response is four for
each message (the fourth encodes it again to compare) and two beside. A
run found a response of three messages near the shortest length costing
14 against 12. The bound is four for each message; the case is kept in
`tests/wire_allocation.proptest-regressions`. No decoder changed.

### W42-13 — what is left

- `Bech32Error::WrongPrefix` repeats the prefix of the input outside the
  key text parser: the peer list, the devnet's node names and the key
  file reader (which strips it for unknown prefixes). WP39's. (Fixed by
  WP39, W39-5.)
- `key show` in a build without the feature refuses an SLH-DSA file; its
  public key is in it and could be shown.
- The experiments driver lets `Effect::Sign` go; the prototype profile
  never emits it.

### W42-14 — the review

The review found the number not reserved against a message accepted while
the signature was made, so that the node could publish two messages at one
position of its own stream (W42-1), the core taking back a message from
the shell (W42-2), the probe signing on an async worker, CI without a
default-feature or 1.85 job, and gaps in the tests and the documents. The
check confirmed the fix and found the variant forgeable from outside the
crate, no check before signing again, public documents still promising the
old order of answers, and missing queue tests. Mutations tried after the
fixes, each caught: hedged signing; a context of one byte; the busy check
removed; the probe's refusal removed; the scheme field never read; the
number not read again (twice: the move ignored, and every refusal
ignored); the check before signing again removed. What each point was and
what changed is in `analysis.md`, addenda 74 (F500 to F510) and 75 (F511
to F520).

## WP43 — Frozen-snapshot mode

Starting commit `0ee9e1c`. App F section F.5; ADR 0066, "As built by
WP43", has the design as built and its known limits. Commits `daf49d4`
(the package), `e336f4d` (the operator documents and the ADR), `e1b7656`
(the review), `d123474` (the check). The experiments pin passes unedited
with its recorded digests.

### W43-1 — the settings are in `[epoch]`

F.5.2 shows a `[degraded]` table. The policy already was
`epoch.degraded_policy` (ADR 0052), and the hold beside it
`epoch.max_hold_epochs`; `"freeze"` is a third value of that key, and
`pinned_epoch` and `pinned_snapshot` go beside them in `[epoch]`. A second
table for one policy's settings would split one choice across two. The
configuration refuses a pin without `"freeze"`, and one key of the pin
without the other. WP39's documents say `[epoch]` where App F and the
task's note say `[degraded]`.

### W43-2 — every field of the randomness's input framed

F.5.1: `eta(i) = H(LP("pubsub/frozen-eta/v1") ‖ deployment ‖ eta(i − 1) ‖
be64(i))`. The deployment and the previous randomness are length-prefixed
too (`LP(deployment) ‖ LP(eta(i − 1))`): randomness is of variable length
(1 to 64 bytes, `EpochRandomness`), so without its prefix two different
inputs could give one preimage. The pinned vector is of this form.

### W43-3 — a pin takes nothing from the chain

F.5.2: "the node installs nothing from the chain for an index above
`pinned_epoch`". A pinned node refuses every chain input, the pinned index
and those below it included (`InputsRefusal::Pinned`), and every tip view.
A pin exists for a chain that cannot be trusted; inputs from it for an
earlier index would install an epoch before the pinned one, which the
pin is there to prevent. A diverged snapshot named by the chain does not
stop a pinned node either (W43-6).

### W43-4 — the store, its file and the effect

F.5.3 names `<state>/epochs/<index>-<digest>.cbor`. The file is
`<data_dir>/epochs/<016x index>-<digest hex>.epoch`: the index in fixed
width so that names sort as epochs do, and `.epoch` because the file is
not CBOR alone: a magic, a length, the CBOR body and a check sum, so that
a torn or damaged file is known as one. The core asks for the write with
`Effect::KeepEpoch`, carried out by `RecoveryPersistence::keep_epoch`
(the store wraps the recovery persistence, `KeepingEpochs`): the effect
is emitted only under `Freeze`, so `Hold` and `Stop` write nothing. The
chain's clock is kept beside the epochs (`clock`), which F.5.3 does not
ask for: without it a node restarted while the chain is away has no slot
and cannot freeze (W43-7). The pinned epoch's file is never let go,
however many epochs are kept after it.

### W43-5 — a kept epoch at start-up

F.5.3: "at start-up loads the last". The kept epoch is handed to the core
(`Event::LastChainEpoch`), which keeps it as the base and installs nothing
from it. A node with no epoch installed in the process freezes on it when
it is pinned, or when the chain is known to be away (the reader says it
is not healthy, or its tip is an epoch's length behind the clock) and the
epoch's hold has run out or the next epoch is known to be unreadable: a
node restarted after a long stop does not freeze on a stale base while the
chain is about to give it the current epoch. A kept epoch never takes the
place of a later base, and a chain install below the base does not lower
it (a reader behind the others may give a restarted node such an epoch);
a freeze from such an install carries the base's narrowings. Kept inputs
of another deployment, or whose slots are not the ones their schedule
gives, are no base.

### W43-6 — a diverged snapshot and a frozen node

F.5.1 does not say what a diverged snapshot does to a frozen node. Not
frozen, the node stops as under `Hold` (ADR 0052). Frozen, it stops only
if the chain names the base's own epoch: a frozen epoch's snapshot is the
base's, and the chain's snapshot of the frozen index is another epoch's.
Pinned, it does not stop at all: the operator chose the checkpoint over
the chain. A frozen node takes no tip view for the index it is in: its
narrowings are the base's, which the chain's narrowings of that index do
not narrow. Views of prepared epochs are taken as before.

### W43-7 — the kept clock

A node that freezes and kept the chain's clock starts its slot ticker on
it at once, before the chain's anchor is read, and is told that the chain
is unavailable while the anchor cannot be read. When the anchor is read
and gives the same slots, the kept clock goes on (it is the chain's); when
it gives other slots, the kept ticker is let go, logged, and the chain's
is started. The ticker goes on after the chain reader ends. The slot never
goes back, so a kept clock that ran ahead leaves the node's slot ahead
until the chain's catches up (a known limit, ADR 0066).

### W43-8 — what the status shows

F.5.4: `frozen: Option<FrozenStatus { since_epoch, snapshot_digest,
pinned }>`. The core's `EpochStatus.frozen` has the three; the status
view (`FrozenView`, `ctl status`, the local interface) shows
`{since_epoch, pinned}`, the digest being the epoch's own
`snapshot_digest` beside it. `frozen_entered` carries the digest.

### W43-9 — imports

F.5.2 accepts an imported file "only if its digest, recomputed, is the
pinned one". The file's snapshot is read back from its layout and its
digest computed again (`snapshot_from_layout`), so a file whose snapshot
is not the one its name and body state is refused. Beyond that, an import
the node would not start from is refused and not written: under a pin, any
but the pinned epoch on the pinned snapshot (`NotPinned`); without one,
an epoch before one kept, or the same epoch on another snapshot than the
kept one (`Superseded`), measured against the files a start would take.
A file whose slots are not its schedule's is not an epoch. The randomness
in a file is protected by a check sum, not a signature: the operator who
imports one trusts its source (known limit, ADR 0066).

### W43-10 — the beacon check of WP38

The note from WP38 asks a `Freeze` that takes parameters from elsewhere
to check them with `deployment_refusal`. An epoch file carries no
parameters: its snapshot and randomness only, and a frozen epoch's
randomness is the ratchet of F.5.1, not the beacon's. There is nothing
for the check to read, and none is made.

### W43-11 — "the existing tests pass unedited"

PLAN says the tests of `Hold` and `Stop` pass unedited. Their assertions
and steps are unedited; struct literals gained the new fields (`pin:
None` in `EpochConfig`, `frozen: None` in `CoreStatus`), the status
fixture `"frozen":null`, and the events fixture's cursor of the unknown
event moved from 36 to 38 to make room for the two new events. Recovery
retention counts frozen epochs as epochs: an install is an install.

### W43-12 — the process scenario's outage

PLAN's devnet scenario stops the chain. A devnet's chain cannot be made
away with time passing (its source needs the log, and the tests run as a
user that file modes do not stop), so the test holds the devnet's write
lock (`ProcNet::stall_chain`), which makes every reader's poll fail, and
restarts a node in place during the freeze. `gate_with_ghost_registrations`
failed once in the gates while this package's checks ran, on links seen
from one end only: its wait now asks for the links settled from both ends
before it reads them.

### W43-13 — what is left

- A frozen node leaves only for chain inputs at its frozen index or later
  by its base's schedule; a chain whose epoch length changed during the
  outage can leave it frozen until its index catches up.
- A pinned node that never kept the chain's clock does not tick until the
  chain's clock is read.
- A restarted node whose reader's first poll hangs, or is a long ingest
  after the anchor could not be read, has no status from it meanwhile.
- The η ratchet from the base is linear in the frozen epochs, once per
  boundary now that it goes on from the epoch the node is in.
- `docs/cip-feedback.md` (WP39) carries the exception to "a parameter
  value must not be carried forward" and the unanalysed F-D5.

### W43-14 — the review

The review found a restarted node that could lose its kept base to a
lower chain install and froze on a stale base while the chain was fine, a
diverged snapshot of the frozen index stopping a frozen node and a pinned
one, a pinned node taking tip views, an import pruned at once or written
under another pin, the kept clock overriding a different chain clock and
stopping with the reader, and gaps in the tests and the documents. The
check confirmed the fixes and found a restarted node that would never
freeze on a chain read without fault whose tip had stopped, a freeze from
a chain epoch below the base taking that epoch's narrowings, kept and
imported files whose slots were not checked, an import measured against
file names rather than sound files, and the status acted on before it was
kept. Mutations tried after the fixes, each caught: the ratchet done once;
the pin taking the chain; a diverged snapshot freezing; keeping five; the
name, digest or deployment unchecked; a pin that ignores the digest; no
`LastChainEpoch` at start; the chain-away rule removed or made always
true; the stale-tip rule removed or made always true; the base lowered by
an install; an equal-index install not replacing the base; unreadable at
the base taken as the next; the narrowings of an epoch below the base;
the diverged rule for a pin or for an index other than the base; tip
views while frozen; the slot check of the start or of the end; the pinned
file pruned; an unpinned import before a kept epoch, or on another
snapshot of the same; an import of another pin; the away status not
pushed; the ticker not kept after the reader. Two mutants survive: the
kept ticker not let go on a different chain clock (the slot never goes
back, so it shows only as a later slot; the comparison itself is tested),
and the freeze floor's guard against the base (no reachable state tells
it). What each point was and what changed is in `analysis.md`, addenda 76
(F521 to F535) and 77 (F536 to F545).

## WP39 — Documentation and correspondence update

Starting commit `85a0ede`. DESIGN 20 and 21; the constitution's
traceability and analysis-ledger rules. Commits `1440cf4` (the package)
and the review's fixes with these records. The experiments pin passes
unedited with its recorded digests.

### W39-1 — where the correspondence is, and how it is held

The table of every CIP MUST is `specs/018-cip-reference-node/correspondence.md`.
`docs/cip-correspondence.md`, the prototype's table pinned to an earlier
commit, is kept as it is: it describes the prototype profile, and the
README says so. The new table names each function and test as
`PATH::NAME`. `tests/correspondence.rs` checks that every name is a
function in the file named, that every row cites a line of the CIP's
Specification that holds a MUST, and that every such line but the one
defining the key words is cited. PLAN's test "greps the test names"; this
one checks the CIP side as well, so a MUST added to the CIP text fails it.

### W39-2 — the table's statuses

Each row says whether the rule is implemented, implemented in part (the
departure named), a validator rule (the section of
`contract-requirements.md` named), a deployment rule, or not applicable.
94 rows: 50 implemented, 12 in part, 26 validator rules, 3 deployment
rules, 3 not applicable, none not implemented. The departures in part are
those the design chose: the hold policy keeps an ended epoch's links
(ADR 0052), the freeze policy derives epochs from an earlier snapshot
(ADR 0066), the record of given-up positions is bounded and verified
messages can be refused by the stream's limits (DESIGN 20, items 15 and
25), the byte bounds evict bodies early. l.424 (the timestamp not relied
on for ordering) names no test: nothing reads the timestamp to test.

### W39-3 — the CIP feedback as built

`docs/cip-feedback.md` has the 35 items of DESIGN 20 and eight more
(the registration proof as a bearer token, the two beside items 15 and
25, CIP-0206's identifier 0, the sequence number read again, and what a
CIP change for signature schemes and for frozen-snapshot mode would say,
with the unanalysed attacker of F-D5). Each says what was built, which
in eleven items is not DESIGN 20's wording: 5 (the publisher entry with
`alg_id`, snapshot layout v2), 9 (the largest message, 73,522 bytes), 11
(a third policy, freeze, in `[epoch]`), 13 (tip views folded, a change of
scheme a revocation), 15 (`GapLimit`), 16 (16 hash pairs per stream), 21
(the confirmation depth required, with no default), 24 (SLH-DSA keys as
their CIP-0206 object), 25 (the reserve for old messages, the node's own
publications exempt), 26 (a round that sufficed, `fresh_start` after a
round), 27 (selections kept when a session is lost). The cited Wnn-k
entries are the departures.

### W39-4 — what the records say that was not built

Found while the documents were checked against the code; corrected where
the record is this feature's own document, recorded here otherwise.

- ADR 0065 said a key listed again under another scheme keeps the
  snapshot's scheme until the next epoch. W40-4 and the code refuse it.
  The ADR's item is corrected.
- DESIGN 21, item 8 gives the confirmation depth a default of 30. The
  configuration requires it, with no default; the floor of 10 applies to
  an indexer source. DESIGN is not edited.
- DESIGN 20, item 32 cites l.588-593 for a Request of an epoch not
  installed; the text is at l.399, l.407 and l.414. The feedback cites
  those.
- DESIGN 8, ADRs 0049, 0055 and 0060 and `design/recovery.md` give 65,728
  bytes and a request line of 140,000; W41-2 and W41-4 record the values
  built.
- Appendix A, G14 says acceptance resumes once a re-addition is confirmed,
  and G13 recommends active entries only for publication; the build makes
  the narrowing sticky (DESIGN 20, item 13) and lets a withdrawing entry
  publish (item 20).
- The task's note for this package says the operator documents describe
  a `[degraded]` table; the settings are in `[epoch]` (W43-1), as the
  documents say.

### W39-5 — the prefix a refusal names

W42-13 left `Bech32Error::WrongPrefix` repeating the prefix of its input
(all of a string before its last `1`, so most of a damaged or crafted
input) wherever a key's text is read: the peer list, the devnet's node
names, the key file reader. The variant now holds the prefix found only
if it is one of the crate's two (`found: Option<&'static str>`), and says
"another" otherwise. The key file reader, which dropped
other prefixes itself, matches the `None`.

### W39-6 — what is left

- T133a, the reader against a running indexer, is open; it gates the
  first use on a public network (`docs/configuration.md` says so).
- The Koios process scenario `koios_configuration` (W30-2) is not built:
  it needs a stand-in that serves a devnet's chain over the indexer's
  interface. The final review leaves it open (N-043), and the reader's
  unit and stub tests stand for it.
- The prototype command's registry loaders repeat node and topic
  identifiers and the file's path in their errors. They are the
  prototype profile's, outside ADR 0060, which is the node's.
- `key show` without `pq-signatures` refuses an SLH-DSA file (W42-13).
- l.702's second sentence (a validator accepts a topic created in the
  same transaction) has neither code nor a test: it is the validators'.
- What is open beyond the implementation is `specs/IMPLEMENTATION_NOTES.md`,
  N-043.

### W39-7 — the review

The review read every row of the table against the code: 76 of 94 were
right. The hold policy's departure was named in one row of four it
touches; frozen-snapshot mode was missing from l.744; the refusals of
l.455 and l.477 were incomplete; two rows named a function with no
production caller; four tests checked something beside the rule; four
validator citations named the wrong section. The documents were read
against the code: the status of disagreeing indexers, the exit code 2's
causes, `ctl`'s socket flags and defaults, `run`'s log flags, N-043's
list, and recovery defaults written as constants. The check confirmed
the fixes and found a function named bare in the Notes, the exit code
row still incomplete, and lines past the wrap. What each point was is in
`analysis.md`, addenda 78 (F546 to F560) and 79 (F561 to F564).


## PR 5 review fixes

Two reviews of PR 5 (WP28 to WP43) found the points below; each was
reproduced by a test before its fix where a test could reproduce it, and
each fix was checked by undoing it. A review of the fixes and a check of
that review's fixes followed. What each point was is in `analysis.md`,
addenda 80 and 81.

### R5-1 — the data directory's lock

`src/runtime/lock.rs`. A node takes an exclusive `flock` on
`<data_dir>/node.lock` before anything in the directory is touched, the
local interface's socket check included, and holds it until it has
stopped and written its last state. A second node on the directory is
`DataDirInUse` (exit 1), whatever its local interface: W28-9's "a
second instance on the same directory is `AlreadyRunning`" is now
`DataDirInUse`, and `AlreadyRunning` is left to a node on another
directory that would listen on a running node's socket. DESIGN names the
socket check only. Limits: off Unix, and on a file system that gives no
locks (`ENOLCK`, `EOPNOTSUPP`, `ENOTSUP`, `ENOSYS`), no lock is taken and
the node logs `data_dir_unlocked`; a shutdown given up at a second
signal keeps the lock until the process ends, so no node starts on the
directory in that process.

### R5-2 — `ctl` and the devnet

An unusable token file is a usage error (exit 2). `ctl publish
--retry-ms` bounds only the wait for a status change. `ctl wait` tries
again while nothing listens, and past at most ten connections in a row
closed before an answer (a node that has just bound its socket); more
fail. `devnet up --dir` takes a relative directory; a manifest whose
node indices are out of place is refused.

### R5-3 — the epoch store keeps only its own

`EpochStore::keep` counts and lets go only the sound files of its
deployment, and never the file just kept or the pinned one. A file of
another deployment, or one that is not sound, is left as it is; a
directory reused across deployments keeps at most `KEPT_EPOCHS` of each.
Each `keep` reads the kept files; there are a handful.

### R5-4 — transport

- `ping_after` below 5 s (`MIN_PING_AFTER`) is refused: a peer on
  default settings answers one Ping in that time, and a session that
  pings sooner waits past `dead_after` with nothing else to hear.
- A violation cools the peer off and closes its session under the table
  lock, and an install checks the cool-off under the same lock. The race
  this closes is between threads and has no deterministic test.
- When the handshake queue is full, the oldest place of the most crowded
  network (an IPv4 /24, an IPv6 /48) gives way, not the oldest overall.
- An address a peer lists twice is tried once in a dial.
- Recorded, not changed: frames moved onto a session at its install that
  overflow its control queue are counted dropped and do not close it, the
  peer having had no chance to read.

### R5-5 — the node's own streams

- The node numbers above every message under its key it has seen
  verified, accepted or not (`own_seen`), and two contents seen at its
  head block its next publication (`OwnEquivocation`). A round that has
  sufficed moves its place to the greater of the head accepted and the
  head seen, if one content is known there.
- Restored bodies keep a second content at a position as one.
- Recovery keeps, per own stream, the position up to which the node
  published every message itself (from its first, or from a restored
  cursor). Those positions are never missing, whatever brings a message
  of the stream; a place taken up by following a head ends the run, so
  positions the node never received stay missing. Limit: a restored
  cursor is taken for such a run, though a node may have followed a head
  before it was written. (Lifted by R5-11.)
- Recorded, not changed: an upstream peer that sends every other
  position above the node's head can make it give positions up by the
  count rule before catch-up answers; the tracker's module doc says so.

### R5-6 — `recovery.persistence` defaults to `"tracker-only"`

DESIGN `recovery.md` R17 makes `"off"` the default. A node configured by
a file now keeps its tracker and cursors by default: restarted with
nothing kept, a publisher learns its place from its peers, and once they
no longer hold its last message it may number its stream from 0 again,
a second content for each position it reuses. The library's
`RecoveryConfig::default()` stays `Off`. The operator chose this on the
review (option "Default persistence to tracker-only").

### R5-7 — the chain follower

- After each range read, its end block and the horizon block are read
  again; a change is a deep rollback, so a fork switch between the check
  of the horizon and the read of a range is not taken for the chain.
- A source whose tip is below the horizon is measured by the latest
  horizon of an earlier poll it has reached (64 are kept): a history
  that differs there is a deep rollback at once; otherwise the source
  lags, and is unavailable. One that has reached none is unavailable
  until the chain is as long again. Earlier a shorter chain was always a
  deep rollback, and a lagging indexer made the node read the chain
  from its start.
- A range that fails after earlier ones in a poll leaves those applied:
  what was read stays read, and the recheck makes sure each belonged to
  the chain when it was read.
- The Koios reader sorts an output's tokens, so indexers that order them
  differently agree.

### R5-8 — frozen-snapshot mode

- A chain install of the frozen epoch's own index sends `Terminated` for
  every link it drops, before its dials: a peer checks a link message by
  its index alone. Limit: until a peer's reader gives it the chain's
  epoch, a request it makes under its frozen epoch passes the check at a
  node on the chain's epoch of the same index; the wire carries no
  digest.
- The narrowings in force are held apart from a prepared epoch's, which
  travel in its inputs: inputs, tip views and statuses for the chain's
  epoch of the frozen index no longer change the frozen epoch's.
- Prepared inputs whose index a frozen epoch has passed are dropped when
  due: the node never goes back to an index.
- A restarted node does not freeze before the clock has told it a slot.

### R5-9 — signing

`Profile::sign_message` signs nothing for a signer of another scheme than
the message names.

### R5-10 — what is left

- A review reported that a one-node devnet made with
  `devnet init --epoch-slots 10` can stay `catch_up_pending`. It was not
  looked into in this round.


## PR 5 review of 15 December

A third review of PR 5, at 4834bb3, found nothing that breaks the node
and the four points below. Each fix that a test can show has a test that
fails with the fix undone.

### R5-11 — the node's own run is kept with its cursor

`src/recovery/mod.rs`, `src/recovery/persist.rs`. R5-5's limit is
lifted: the run of positions the node published itself is part of
`PublisherCursor` (`published_through`) and written with it, so a
restarted node keeps it. Before, a restored cursor was taken for a run up
to its last publication: a node that followed a head, published after it
and crashed before its next tracker snapshot took the positions it
followed for its own after the restart, and never filled them.

The cursor file so differs from appendix D 2.10. It is 57 bytes:
`"PSC2"` ‖ next_sequence u64 BE ‖ last_hash ‖ a byte that is 1 if there
is a run and 0 if not ‖ the run's last position u64 BE (0 if none) ‖ the
first 4 bytes of SHA-256 of the preceding 53. A file with another byte
than 0 or 1 there, a position beside the byte 0, or a run above the last
publication is not sound. A `"PSC1"` file of the appendix is still read,
as a run up to its last publication, which is what the node that wrote it
took it for. The vector of 2.10 in the new layout, with a run up to 2:

```text
505343320000000000000003c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e0100000000000000023dff078a
```

### R5-12 — eviction counts an IPv4 network apart from an IPv6 one

`src/network/tcp/admission.rs`. The key of a wider network (R5-4) was six
bytes that an IPv4 /24 (`4, a, b, c, 0, 0`) and an IPv6 /48 beginning
with those bytes shared; it is now an enum with the family in it. The
collision needed IPv6 addresses in 0400::/8, which is not routed.

### R5-13 — no flush under `NoSync` when a torn tail is cut

`src/recovery/persist.rs`. Cutting a torn body segment or evidence log
called `sync_all` whatever the durability; both repairs now follow it, as
the module doc says. No test: a flush cannot be seen from a test.

### R5-14 — rustdoc

`cargo doc --no-deps --all-features` gave six warnings: public docs that
linked to private items, a link that named its target twice, and
`ledger`, both a module and a function. It gives none now, with and
without features. CI does not build the docs.

## PR 6 review of 15 December, fixed 20 December

The contracts of PR 6 (`contracts/`) were reviewed against
`docs/contract-requirements.md` and the CIP. The fixes touch the
contracts, the chain reader and the documents; the design appendices
are not edited, this record carries the differences.

### C6-1 — a script credential authorises by a zero withdrawal only

`contracts/lib/pubsub/authorisation.ak`. A spent input at a script was
taken as that script's authority. Any output the script lets someone
spend handed over every authority naming it, and a registry named as
its own operator or owner authorised itself. ADR 0067 records the
decision and why keys alone were not chosen.

### C6-2 — the parameter token is minted only for a deployment a node runs

`contracts/validators/parameter.ak`. The minting policy checked the
notice against the cutoff lead but not the node's other start-up
refusals (`deployment_refusal`): a `cutoff_margin` below three quarters
of the stability window, rounded up, and an anchor whose cutoff falls
before the beacon's first slot. A token minted for such a deployment
could never be fixed (P2). The test fixture's stability window is now 6
slots (margin floor 5, longest lead 110).

### C6-3 — creation guards for both registries (C-N9, C-T7)

`contracts/validators/node_registry.ak`, `topic_registry.ak`,
`contracts/lib/pubsub/registry.ak`, `src/chain/index.rs`. ADR 0068.
Each registry mints one entry token per entry; the reader requires it
when the deployment has a parameter token. This also fixes three
findings: an entry with a short deposit, an output with a datum hash and
a malformed topic could not be spent and stayed at the registry for
good (each is now no entry, minted none, and is taken back with
`ReclaimNode` or `ReclaimTopic`); C2 counted inputs by inline datum,
now by token; N6 took any live-looking output at the topic registry for
a topic, now only one that holds the topic's token. The design's
requirements C-N9 and C-T7 (runtime-devnet.md, table 7) are met.

With entry tokens, a node output without its token hands nothing on to
an output that continues it: a registration that spends a stray output
of its key is judged as a registration of its own. On a devnet, which
has no tokens, the earlier rule stands (ADR 0054).

### C6-4 — the deposit may be staked (C-N8 dropped)

Requirement C-N8 (no staking credential on an entry's output) is
dropped. Enterprise and base addresses are both accepted and an update
may move a deposit between them; tests cover registration, update,
retirement, claim and reclaim from both. ADR 0046, addendum;
`docs/cip-feedback.md`, item 44.

### C6-5 — notice from the upper validity bound

`contracts/lib/pubsub/schedule.ak`. `with_notice` measured the notice
from the last slot of the validity range, one slot short of P4 and T3,
which measure it from the (exclusive) upper bound.
