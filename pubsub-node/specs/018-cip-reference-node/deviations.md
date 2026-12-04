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

