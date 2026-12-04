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
  package found it (`analysis.md`, F29).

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
  measured twice that (`analysis.md`, F30). There is **no limit on the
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
- **After the review** (`analysis.md`, Addendum 6): the test that a big
  integer beyond 128 bits is refused became the test that it is held as
  the end of its range (W10-1), and two tests were added to `datum.rs`
  that write such an integer as bytes, since no `PlutusData` holds one:
  in each of the 18 integer fields, and in five places of an element of
  the endpoint list. All three were written first and failed against the
  reader as it was. No change was tried against them in a copy of the
  source; what they were seen to fail for is the old behaviour.
