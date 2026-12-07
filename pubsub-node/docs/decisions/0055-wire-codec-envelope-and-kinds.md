# ADR 0055: Wire codec: deterministic CBOR envelope and message kinds

**Status**: Accepted
**Date**: 2026-12-06
**Feature**: 018-cip-reference-node (work package WP19; the four bodies of message recovery, kinds 2 to 5, are added under this record by WP32; the network that carries the bytes is WP22's)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 12, 13.3, 13.5 and 19; `design/transport-wire.md` decisions D5 and D11, sections 2.3, 4.1, 4.2 and its appendix A

## Context

The prototype profile runs over a network in memory that moves `Message`
values between nodes of one process. Nothing is ever written as bytes to be
read by another process, so the crate has no transmitted form of a message
at all: `PlainMessage::signed_bytes` and `PlainConnection::signed_bytes` are
what is signed, not what is sent.

The CIP says what a published message consists of and leaves the rest of
the transmitted form open:

- It gives the message as CDDL, an array of seven fields ("Messages").
- Its encoding rules "define those cryptographic inputs, independently of
  the format used to transmit messages" ("Canonical encoding and domain
  separation"), and the message vector says of the signature input that
  "neither the signature nor any framing used to transmit the message is
  included in this input".
- It gives no transmitted form for a link handshake message, only its
  signature input, and no numbers for the four actions.
- "The framing and session layer remain open."

A second implementation has to be able to write these bytes from a
description, so the form cannot be whatever a Rust serialisation library
produces. And the bytes come from a peer: the session a frame arrives on
proves which peer wrote it (ADR 0057), not that the peer is honest.

This record decides how one protocol message is written as bytes, how new
kinds of message are added without breaking the nodes that do not know
them, and where the values of the core become those bytes.

## Decision

**A protocol message is one CBOR item, the array `[kind, body]`, in
deterministic form: arrays and byte strings of definite length, every
integer and length in its shortest form, no tags, floats, maps or text,
and nothing after the item. The decoder accepts that form and no other: it
reads an item in whatever width its integers are written and then requires
the bytes to be the encoding of what it read. Kind 0 is a published
message, whose body is the CIP's `message` array byte for byte; kind 1 is
a link handshake message; kinds 2 to 5 are assigned to message recovery. A
message of a kind the code does not know is skipped, and the body of an
existing kind never changes: a changed body is a new kind. The values of
the core and the values of the wire meet only in `wire::convert`, which
refuses every value of the prototype profile. The codec is pure functions
in `src/wire/`.**

### The envelope

```cddl
protocol_message =
    [ 0, message ]             ; dissemination; the CIP's `message`, unchanged
  / [ 1, link_control ]
  / [ 2, catch_up_request ]    ; kinds 2 to 5: message recovery (WP32)
  / [ 3, catch_up_response ]
  / [ 4, range_request ]
  / [ 5, range_response ]
  ; kinds 6 and above are unassigned; any uint is a syntactically valid kind

link_control =
  [ emitter   : bytes .size 32
  , action    : 0 / 1 / 2 / 3      ; Request, Accepted, Terminated, Rejected
  , topic     : bytes .size 32
  , epoch     : uint
  , signature : bytes .size 64     ; over the link signature input (ADR 0051)
  ]
```

One protocol message is the content of one Protocol frame of a session
(ADR 0057). `cip` owns the bytes that are hashed or signed; `wire` owns the
bytes that are transmitted.

`wire::encode(&WireMessage) -> Vec<u8>` writes a message and
`wire::decode(&[u8]) -> Result<Decoded, WireError>` reads one. A
`WireMessage` holds raw arrays of fixed sizes (`cip::message::DecodedMessage`
for kind 0, `wire::LinkControl` for kind 1), not the identifiers of the
core. Each kind's body is a type that implements `WireBody`: its kind
number, the class of a frame that carries it (`FrameClass`: control, data,
recovery request, recovery response, for the queues and limits of the
transport), and its two directions.

### The strict decoder

`decode`, in order:

1. An input longer than `MAX_MESSAGE_LEN` (1,048,575 bytes) is `TooLarge`.
   The length is looked at before the first byte.
2. The outer item must be an array of two (`BadType`, `BadLength`), and the
   kind an unsigned integer (`BadType`).
3. The input must begin with that header in its shortest form, else
   `NonCanonical`, whatever the kind. The body is what follows it.
4. A kind the code does not know is `Ok(Decoded::UnknownKind(kind))`. The
   body is not looked at: it may be anything, or nothing.
5. The body of a known kind is read by `WireBody::decode_body`, which may
   accept an integer or a length in any width, and is then compared with
   `WireBody::encode_body` of what was read. A difference is `NonCanonical`.

Steps 3 and 5 together are the design's rule that `encode(parsed)` must
equal the input. Comparing with the encoding refuses every non-shortest
form in one place, however a body's reader is written, and makes the
property "no two inputs decode to the same message" a consequence of
`encode` being a function. For kind 0 the body's reader is the CIP
decoder of `cip::message`, which is strict on its own; the comparison is
made for it as for every other kind.

An indefinite length and the three reserved values of a head are `BadType`:
this encoding never uses them, so they are not another form of something it
does use. Bytes after the item are `TrailingBytes`, an input that ends
inside an item `Truncated`, a byte string of the wrong size `BadLength`, an
action above 3 `BadValue`. For a published message the CIP decoder has
three answers and they are mapped: malformed in any way is `BadType` with
the field `message`, a payload over the limit `TooLarge`, a non-shortest
form `NonCanonical`. So a published message that is cut short or followed
by bytes is `BadType`, not `Truncated` or `TrailingBytes`.

One answer for a published message is this module's own. A body longer
than the longest published message there is (`cip::message::MAX_ENCODED_LEN`,
65,728 bytes) is `TooLarge` with the field `message`, before the CIP
decoder is called. That decoder answers such an input as malformed without
reading it, so on its own it names a payload over the limit only while the
whole body is within 65,728 bytes: up to 65,552 bytes of payload behind two
integers of one byte, and not even 65,537 behind two of nine bytes. With
the check here a payload over the limit is `TooLarge` at every length,
with the field `payload` where the decoder reaches it and `message` where
the body is too long to be read. Any other body over that length, the
largest message with a byte behind it for one, has the same answer.

What a refusal means for the session is decided where the bytes are read
(DESIGN 13.3): the frame's tag verified, so the peer wrote the bytes, and a
body that fails `decode` is a violation by that peer. An unknown kind is
not a failure.

### Kinds are additive

A node that receives a kind it does not know skips the message and keeps
the session. That is what lets a later version send a new kind to every
peer without first learning which of them know it. The price is that a
kind's body can never change, because a node that knows the kind would
read the changed body as the old one or refuse it: a change to a body is a
new kind number.

The header must be in its shortest form even for an unknown kind. A node
that skipped `[24-in-two-bytes, …]` while a node that knows kind 24 refuses
it would make "skipped" depend on the version of the reader.

Kinds 2 to 5 are the four bodies of the recovery exchange (below). Until
WP32 added them they were unknown to the code and skipped like kind 6,
which is what a node built before them does with them now.

### The link handshake message

```text
82                      array(2)
01                      kind 1
85                      array(5)
58 20 <32 bytes>        emitter
0x                      action, x in 0..=3
58 20 <32 bytes>        topic
<1, 2, 3, 5 or 9 bytes> epoch, in its shortest form
58 40 <64 bytes>        signature
```

139 bytes for an epoch below 24, at most 147. The fields are in the order
of the link signature input and the action is the byte that input holds
for it (ADR 0051; the CIP fixes no numbers for the actions). The recipient
and the deployment the signature binds are not carried: the receiver
builds the signature input with its own.

A published message is `82 00` and the CIP's array of seven: 188 bytes for
the field values of the CIP's message vector, 65,730 at most.

### Limits

| Constant | Value | What it bounds |
| --- | ---: | --- |
| `wire::MAX_FRAME_PAYLOAD` | 1,048,576 | the payload of a session frame: one type byte and one protocol message |
| `wire::MAX_MESSAGE_LEN` | 1,048,575 | a protocol message |
| `wire::MAX_MESSAGE_PAYLOAD` | 65,536 | the payload of a published message (`cip::message::MAX_PAYLOAD_LEN`, declared once) |

The CIP states no limit. These are the reference implementation's own, and
they have to be the same in every node of a deployment: a node with a
smaller limit would cut larger messages out of everything it forwards. That
the largest published message fits a frame is checked when the crate is
built.

### What a peer's bytes can make the decoder do

- No input makes `decode` panic. The reader takes bytes off the front of a
  slice and answers `Truncated` when they are not there; no index is
  computed from the input, and the only arithmetic on a number the input
  states is a comparison.
- Nothing is allocated whose size the input states. A byte string that
  announces more bytes than follow is `Truncated` before anything is
  copied, and the fixed-size fields are arrays, not allocations.
- What is allocated is measured, by `tests/wire_allocation.rs`, whose
  allocator counts the requests of the thread that decodes. An input
  refused by the envelope costs nothing, and so does a link body that
  cannot be read. A link message that is accepted costs one request of its
  body's length (137 to 145 bytes), for the comparison. A published message
  that is accepted costs four requests, three if its payload is empty, none
  larger than the input plus 18 bytes: the CIP decoder encodes what it read
  to compare and copies the payload, once, and the envelope encodes the
  body once more, through the CIP's encoder, into a buffer of the body's
  length. A published message that is refused for its structure costs
  nothing or one request of at most 32 bytes.
- A body that is read and refused as `NonCanonical`, because it is in
  another form than its encoding, costs that one encoding, since encoding
  it is how the form is found. For a link message that is one request of
  the body's length: the 140 bytes of a message with its epoch, 7, written
  as `18 07` cost one request of 138. For a published message it is one
  request of 192 bytes and the payload, made by the CIP decoder; a body in
  another form is at least one byte longer than the shortest, so the
  request exceeds the input by 17 bytes at most. A header in another form
  is refused before the body is looked at and costs nothing.

Where the 18 bytes come from: the encoder of `cip::message` reserves, for
every message it writes, the bytes around a payload at their widest, 192,
with both integers in nine bytes and the payload's length in five. The
shortest message has one byte for each of the three, 172 around its
payload, and the two bytes of the envelope are input that is not encoded
again: 192 − 172 − 2. So the largest request is 192 bytes and the payload,
whatever the message. It exceeds the input by 18 bytes when both integers
and the payload's length are below 24, by less for each head that is
wider, and is two bytes short of the input when all three are at their
widest. The test takes the figure from the constants of `cip::message` and
from the length of the shortest message, and holds it at 18.

The 32 bytes are something the measurement found. `cip::message` says of
its reader that nothing is allocated there; `minicbor` builds its error
for an item of the wrong type with a short fixed text, held in a `String`.
The size does not depend on the input, so the property that matters holds.
It is a bound of its own and not within the other: `82 00 87 00`, four
bytes, costs one request of 32 bytes, the text "expected bytes (definite
length)", which is the longest of the texts the CIP decoder's calls can
produce.

The plan's wording for the test is "never allocate more than the input
length". What holds and is asserted: no request is larger than the input's
length and 18 bytes, or than 32 bytes where that is more; there are at
most four; and a message that is accepted costs exactly the requests named
above, so a second copy of a payload would be seen.

### Where core values and wire values meet

`wire::convert` has two functions, crate-internal:

- `to_wire(&Message) -> Result<WireMessage, WireError>`. Only a value of the
  CIP profile has an encoding: a message on a topic that is a 32-byte
  identifier, under a 32-byte publisher key, with an opaque payload and a
  64-byte signature; and that profile's link message with an emitter that
  `parse_public_key` accepts, an identifier topic and a 64-byte signature.
  A named topic, a mock signature, a `Ping` payload, a publisher key of
  another length than 32 bytes, a mock identity as emitter and the three
  connection messages of the prototype are `NotEncodable`, with a text
  that says which. A payload above the limit is `TooLarge`: no peer would
  accept it. So `encode` never has to fail, no link message of the
  prototype profile reaches a socket, and a published message does only if
  it has the whole form of the CIP profile around a key that is not one
  (see "What the review of the package changed").
- `from_wire(WireMessage) -> Result<Message, WireError>`. The emitter of a
  link message and the publisher of a published message become values of
  the core only through `parse_public_key` (ADR 0050); bytes it refuses are
  `BadValue`. A parent hash of 32 zero bytes is no parent. Signatures are
  not verified here: that is the core's check, against the bytes it builds
  itself.

A message of the core that is converted, encoded, decoded and converted
back is the same message, with one exception that is not a difference in
the CIP profile: a parent hash that is present and all zero comes back as
absent, and both have the same signature input.

`NetworkError` gains `NotEncodable(WireError)`, for a network that sends
bytes and is handed a message without an encoding.

### Vectors

Pinned in the tests of `src/wire/`:

- The link Request of key 1 of RFC 8032 for the topic `00` to `1f` in epoch
  7, with the signature of `cip::link`'s pinned vector (deployment `c0` to
  `db`, recipient key 2): 139 bytes. The design's appendix has the same
  message with a signature over the CIP's draft input `pubsub/link/v2`,
  computed before the version 3 input was pinned, and says the final
  fixture should carry the version 3 signature. Both are pinned; they
  differ in the 64 signature bytes.
- The CIP's message vector with the signature of `cip::message`'s pinned
  vector: 188 bytes, beginning `82 00 87 58 20`.

Every signature is derived again in its test from the seed and the
signature input before the bytes are compared, as the appendix asks. The
three byte strings were also recomputed with code that shares nothing with
the crate: Ed25519 from OpenSSL through Python's `cryptography`, and the
CBOR heads written out from RFC 8949. All three were reproduced, with the
lengths for each width of the epoch (139, 140, 141, 143, 147) and the
length of the largest published message (65,730).

The tests hold an encoder of their own, written from RFC 8949 and from the
layouts above and not from the code, which can also write any head in a
wider form. The properties compare `encode` with it for arbitrary messages
and feed `decode` what it writes.

### Where the design documents differ, and what was built

`DESIGN.md` wins over appendix C where they differ: the two response limits
of appendix C 2.3.3 (`RESPONSE_MAX_MESSAGES`, `RESPONSE_BODY_BUDGET`) are
not declared, because DESIGN 2.2 deletes them in favour of the recovery
area's. No byte of the design was changed and every vector it gives was
reproduced. Beyond that:

- **The module is public**, `pub mod wire`, where appendix C has `mod wire`.
  The codec is pure functions over bytes, like `cip`, and a description of
  the transmitted form that a second implementation can test against is the
  reason the form is CBOR at all. `NetworkError::NotEncodable` puts
  `WireError` in the crate's interface in any case, and the allocation test
  is a test binary of its own, which reaches only what is public.
  `wire::convert` stays crate-internal, as designed.
- **`MAX_MESSAGE_LEN` and the first step of `decode`** are added. The
  design declares `MAX_FRAME_PAYLOAD` in the codec and has the frame layer
  enforce it. A frame's payload is a type byte and a message, so the
  longest message is one byte less; `decode` refuses a longer input itself,
  so that every length the codec meets has a bound in the codec, also for
  an unknown kind, whose body nothing else looks at.
- **The envelope and the link body are read and written by a few functions
  of the module, not through `minicbor`.** DESIGN 18 lists `minicbor` for
  the wire. What is needed is the head of an item (a major type and an
  argument in one of five widths), for three major types. Written here, a
  failure is known exactly (`Truncated`, `BadType`, `BadLength`,
  `BadValue`, `TrailingBytes`, each with its field), nothing is allocated
  for an input that is refused, and there is no behaviour of a library on
  malformed input to rely on. Kind 0 goes through `cip::message`, which
  uses `minicbor`, unchanged. The rule that the encoding is compared stays
  as designed, although the reader could reject a wider form where it
  meets it: one rule in one place holds for every body, including the
  four that WP32 adds with readers of their own.
- **The header and the body are compared separately**, the header against
  its shortest form and the body against `encode_body`, where the design
  has one comparison of the whole message. An unknown kind has no body to
  encode, and its header has to be in the shortest form all the same.
  Together the two are the design's comparison.
- **`from_wire` parses the publisher key.** DESIGN 12 has "identifiers
  through the edge parsers", and appendix C names the emitter and the
  topic. Appendix A says of the CIP decoder that it does not check the
  publisher to be a curve point, "the authorisation check rejects unknown
  keys and the verifier rejects invalid ones". Both stand: the decoder does
  not check, and the conversion does, because ADR 0050 makes
  `parse_public_key` the only way bytes from outside become a publisher
  key. An honest peer never forwards a message under a key that is not
  one: it verified the signature first, and verification refuses such a
  key. So the refusal is rightly a violation by the peer that sent it.
  `to_wire` checks the length of the publisher key only, and parses the
  emitter of a link message (see "What the review of the package
  changed").
- **`to_wire` answers `TooLarge` for a payload above the limit**, where the
  design names `NotEncodable` for the values of the prototype only.
  `encode` cannot fail, so the conversion is where a message that no peer
  would accept is stopped. `from_wire` makes the same check, for a
  `WireMessage` that was built and not decoded.
- **A `Ping` payload has no encoding**, as the design says, although
  `Profile::message_preimage` gives it a CIP form (ADR 0049). Written as
  its nine opaque bytes it would come back as an opaque payload: the same
  signature input, another value of the core. A node of the CIP profile
  publishes opaque payloads (WP26); a `Ping` handed to a network of
  sessions is `NetworkError::NotEncodable`.
- **`WireMessage` is `#[non_exhaustive]`.** WP32 adds four variants, and a
  match outside the crate should not break when it does.
- **`NetworkError` gains one variant here**, `NotEncodable`. The other two
  of DESIGN 13.5 (`Closed`, `IdentityMismatch`) come with the network that
  produces them.
- **No fixture files.** Appendix C 4.2 stores the vectors under
  `tests/fixtures/wire/`. They are in the tests as hexadecimal text, where
  the other vectors of the crate are (`cip`, the session handshake), and
  the plan lists no fixture for this package. The sealed frame of the
  dissemination vector, which appendix C 4.2 also names, belongs to the
  frame layer's tests; that layer treats a payload as opaque bytes and is
  pinned with the link message (ADR 0057).

### What the review of the package changed

The review made eight findings, which are seven (`analysis.md`, F86 to
F92). All are confirmed.

- **The reserve is 18 bytes, not 17** (F86), and **the text of an error is
  a bound of its own** (F87). Both are in "What a peer's bytes can make the
  decoder do" above, which said 17 and stated one bound for every result.
  The message of commit `0b6c5d7` says 17 as well. Nothing in the decoder
  changed: what a peer can make it allocate is bounded by the input and a
  constant, as before. The tests were wrong, and passed because they could
  not reach the cases: the fixed messages had a sequence number of two
  bytes and a timestamp of nine, the property drew both integers from all
  of `u64`, where one below 24 next to never occurs, and no input was a
  short one that the CIP decoder refuses for an item's type. The integers
  are now drawn over the five widths of a head, the shortest message and
  the two inputs of four bytes are fixed cases, and the property has a
  branch for the first bytes of a published message followed by a few of
  any kind. Since the check of these fixes (below) it also draws, on their
  own, published messages with both integers and the payload's length in
  one byte each.
- **A payload over the limit is `TooLarge` at every length** (F88), by the
  check of the body's length described under "The strict decoder". It was
  `BadType` for most such payloads, against appendix C 2.3.2 rule 4 and
  against this record. The outcome for the session is the same, a
  refusal; the cause given is now the one the rule names.
- **What an accepted message costs is asserted exactly** (F89). The test
  held `total >= len`, which no decoder that encodes once can fail, under
  a comment that said the payload is copied once. It now compares the
  whole measurement with the three figures a message's length and its
  payload's length give, for each of ten payload lengths at three widths
  of the integers and for every accepted message of the property.
- **A link message is encodable only if its emitter is a valid key** (F92).
  `to_wire` looked at the length of both keys only, so it built, for 32
  bytes that are not a key and for the mock key of a 25-byte alias, a
  message that the peer's `from_wire` refuses, which is a violation that
  closes the session and starts a cool-off for the sender. For the emitter
  the conversion now asks `parse_public_key`, as `from_wire` does: link
  messages are few, and the emitter is the node's identity. For the
  publisher the length stays the only check, and the documentation and
  this record no longer say otherwise. The core hands a message to a
  network after `authenticate` verified its signature, for a publication
  of its own as for one it forwards, and the verifier parses the key; a
  message under a key that is not one cannot get there. Parsing the key
  once more in the conversion would cost what is measured below for every
  copy sent, a sixth of a verification each, for a case the core excludes.
  If a later package hands the conversion a message that was not
  verified, the peer refuses it; the test
  `a_publisher_key_is_checked_for_its_length_only_on_the_way_out` holds
  both halves of that sentence.
- **What `from_wire` costs, and where** (F91). Measured in a release build
  on the machine that built the package, for a published message of 174
  bytes: `decode` 0.2 to 0.3 µs; `parse_public_key` 7.7 µs;
  `Ed25519Verifier::verify` 48 to 52 µs, which parses the key again. So
  reading a frame into a value of the core costs about 8 µs where reading
  its bytes costs a quarter of one, and most of it is the decompression of
  the publisher key. DESIGN 13.3 makes a message that fails `from_wire` a
  violation of the session, so the conversion runs where the frame is
  read: before step 0 of DESIGN 8.1, which drops a message from a peer
  without a link after a lookup, and before the duplicate fast path of
  8.2, which exists so that a repeated copy costs a hash and no operation
  on the curve. With the parse in the conversion every copy costs one
  decompression, the copies of a message the node already holds included.
  A peer with a session and no link can make a node spend it: the data
  limit of a session (appendix C 2.7.4: 256 frames a second, 2,048 at once)
  bounds that at about 2 ms of processor time per second and session. The
  parse stays, because DESIGN 5.1 names wire frames among the places where
  `parse_public_key` is the only way bytes become a publisher key, and
  appendix A, which leaves the key to the verifier, gives way to it. It is
  recorded for WP21 and WP22, which give the conversion its caller and
  decide in which order a frame meets the session's checks: if the cost
  shows under load, the remedy is theirs (a key that was parsed once need
  not be parsed again), and it would be a correction to DESIGN 5.1 to
  record there.
- **A documentation comment named a section of the design** (F90). It is
  an ordinary comment now.

The check of these fixes made three findings (`analysis.md`, F93 to F95),
all minor and all confirmed; none is in the code.

- **A figure recorded as measured was not** (F93). This record and the
  ledger said that with the reserve at 17 five of the eleven tests of the
  allocation test fail, the property among them. Measured again, in 200
  runs of the tests as they stood: three fail on every run, and the
  property in 64. Only four of the eleven can fail on that constant; the
  fifth that uses it asserts that a text is larger than the input and the
  reserve, which a smaller reserve leaves true. The sentence under
  "Consequences" is corrected in place.
- **The property could draw the extreme and seldom did** (F94). A
  published message with both integers and the payload's length below 24
  was one in 75 of those drawn, and reached the decoder unchanged in fewer
  cases still: with the reserve at 17 the property passed two runs in
  three. The three fixed tests held the constant; the property alone did
  not. Such messages are now drawn on their own, a quarter of all messages,
  and with the reserve at 17 the property failed in each of 400 runs.
- **Two summaries said "costs nothing" of what costs one request** (F95):
  the list above, of an input "refused by the envelope or by the link
  body", and the comment at the head of the test. A link message in
  another form than its encoding is read, encoded and then refused, and a
  published message in another form costs the CIP decoder's encoding,
  which the list did not name. The property's arm for `NonCanonical`
  already allowed one request, and the statement of what holds was right.
  The list has an item for it, and a fixed test,
  `a_message_in_another_form_than_its_encoding_costs_that_encoding`, holds
  the three cases: the link message, the published message, and a header
  in another form, which costs nothing.

### The four bodies of the recovery exchange (WP32)

Kinds 2 to 5, each an array of fixed length in the order of the design's
CDDL (DESIGN 14.5). An embedded message is a byte string that holds the
message's own encoding, the CIP's array of seven, and nothing else.

```text
82 02  84                 catch-up request
  <uint>                  request id
  <uint>                  epoch
  58 20 <32 bytes>        topic
  f6 | 58 20 <32 bytes>   after: no bound, or the bound

82 03  84                 catch-up response
  <uint>                  request id
  00..03                  status
  <array of at most 128>  heads, each 58/59/5a <len> <message>
  f6 | 58 20 <32 bytes>   next: present exactly when the status is 1

82 04  86                 range request
  <uint>                  request id
  <uint>                  epoch
  58 20 <32 bytes>        topic
  58 20 <32 bytes>        publisher
  <uint>                  first
  <uint>                  last: first <= last, last - first < 64

82 05  84                 range response
  <uint>                  request id
  00..03                  status
  <array of at most 64>   run
  <array of at most 64>   conflicts
```

The status is 0 complete, 1 partial, 2 empty, 3 busy. A response whose
status is empty or busy carries no message: its lists are empty. None of
the four is signed: a request is attributed to the authenticated session it arrives
on, and what a response carries is authenticated by the publishers'
signatures on the messages inside it. Requests and responses each have a
class of frames of their own (`FrameClass::RecoveryRequest`,
`FrameClass::RecoveryResponse`).

**Limits**, which are part of the exchange and the same at both ends
(`recovery`): `MAX_RANGE_LEN` 64 sequence numbers in a range request;
`MAX_RUN_MESSAGES` 64 messages in `run` and in `conflicts`;
`MAX_HEAD_MESSAGES` 128 in `heads`, two for each of `MAX_HEAD_PUBLISHERS`
64; `cip::message::MAX_ENCODED_LEN` 65,728 bytes for an embedded message;
`MAX_RESPONSE_BYTES` 262,144 for the embedded messages of one response
together, counted as the lengths of their encodings. A response at every
limit is below `wire::MAX_MESSAGE_LEN`.

**The decoder holds a body to all of it**, the rules the CDDL states in
comments among them: a status above 3, a `next` beside another status than
partial or none beside a partial one, a range that is reversed or longer
than 64, a list beyond its limit, a message behind a status that is empty
or busy, an embedded message longer than the longest and messages beyond
262,144 bytes together are refused, each with the name of its field. A
body that was built and not read is held to the same rules by its
`validate`, which `to_wire` and `from_wire` call. So a body that no honest
node writes does not reach the core from a session.

The rules of a list are stated once (`MessageList` in
`src/recovery/wire.rs`) and applied in one order by the reader and by
`validate`: the number of messages against the list's limit; no message
behind a status that carries none; then for each message the length of
its encoding against the longest, the bytes of the response so far
against 262,144, and what the CIP's decoder requires of the message, of
which a message that was built can break one rule, the length of its
payload. A body that breaks more than one rule is refused for the same
one by both, and two properties hold that: one over bodies of any
content, one over responses around their limits.

The review of WP32 changed two things here (`deviations.md`, W32-1 and
W32-9). A status that is empty or busy was held against `next` only, so
a peer could put as many messages behind "ask again" as a response may
hold, to be read at every retry; the design has the rule as the
requester's first structural check (appendix D 3.5 and 3.6, C1 and V1),
and it is now
the reader's, at the head of the list and before a message is looked
for. And `validate` looked at a payload before the length of the
message and the bytes of the response, so the two named different
limits for a response that broke two; a property that drew four short
messages at most could not see it.

**What a peer's bytes can make the decoder do.** A request has no list
and costs what a link message costs: one request of its body's length
when it is accepted, for the comparison, and nothing when it cannot be
read. For a response:

- A list is counted against its limit at its head, before anything else
  is looked at. One that announces more costs nothing, and neither does
  one that announces a message behind a status that is empty or busy,
  whether or not the messages follow.
- A list within its limit is given room for the messages the bytes behind
  its head can hold and not for the number it announces: the lesser of the
  announced count and the remaining bytes divided by 174, the shortest
  embedded message. The list holds 200 bytes for each message, so the room
  is at most the input and a sixth of it. That is the one request of the
  codec that can exceed the input by more than the 18 bytes of the
  envelope's reserve, and a test holds the ratio at compile time.
- The length an embedded message announces is checked against the longest
  message and then against the bytes that are there, and is added to the
  response's count, before the message is read. A message that takes a
  response over its limit is not read.
- Each message read costs what a published message costs the CIP decoder:
  its widest buffer and the payload.
- A response that is accepted costs, exactly: for each list that is not
  empty its room, for each message the two requests above (one if its
  payload is empty), the body once for the comparison, and each message
  once more through the CIP's encoder. The test computes this from the
  lengths and compares.

The property of `tests/wire_allocation.rs` asserts, for any bytes under
the kinds 3 and 5: no request larger than the input and a sixth of it (or
the input and 18 bytes, or the 32 bytes of an error's text, where that is
more); at most three requests for each message the bytes could hold and
three beside; all of them together at most six times the input and 32
bytes. The arm for "a message that is not a published one", which expected
one request, now covers link messages and recovery requests; responses
have the arm described here.

**Core values.** `Message::Recovery(RecoveryMessage)` is the one variant
the core gains. `to_wire` and `from_wire` convert it. The publisher of a
range request and the publisher of every embedded message become values
of the core only through `parse_public_key`, like the publisher of a
published message. `after` and `next` do not: they are bounds in the order
of the keys' bytes, a page may begin below any key, and a bound that is
not a valid key is as good a bound as one that is. They cross as 32 bytes.
Signatures are not verified in the conversion.

**Vectors**, pinned in `src/recovery/wire.rs`:

- the four request vectors of appendix D 2.7, byte for byte;
- the two responses without a message, `82 05 84 09 02 80 80` and
  `82 03 84 07 03 80 f6`;
- the two response vectors with messages, `{9, complete, run [m1, m2],
  conflicts [m1x]}` (558 bytes of body) and `{7, partial, heads [m2], next
  = the publisher}` (222 bytes). The appendix gives the SHA-256 of each
  body computed with 64 bytes `aa` in the place of every signature, and
  asks for the final fixture to carry signatures. Both are pinned: the
  appendix's digests are reproduced with the filler, which shows the
  layout is the design's, and the digests with the signatures of the
  first test key of RFC 8032 are
  `2a1273936d35f379bbbc07f562ad153cdf9a12bfa600e2967290142807daa577` and
  `b39d1a77a26bf9b6d1bb5924d475784f7c39f36e90f93b4e3dacb6bd2b396f11`.
  The test verifies each signature against the message's signature input
  and pins the hashes of the three messages and the signature of `m1`.

**Where the design documents differ, and what was built.** Appendix D 2.7
has decode functions of its own with a `RecoveryDecodeError`, and an
`encode_body(&RecoveryMessage)`. DESIGN 12 puts the bodies under the one
codec, and that was built: four types that implement `WireBody`, the
codec's reader and `WireError`. The reader and the writers of `wire` are
visible in the crate for it, and the reader gained three calls: an array
whose length is bounded and not fixed, a byte string of bounded length,
which checks the limit before it looks for the bytes, and a field that is
`null` or 32 bytes. `WireError::TooLarge` now also counts messages, and its
text says "is … , limit …" where it said bytes. Appendix D's decode rules
do not list `next` and the length of a range; the CDDL does, and the
decoder follows the CDDL. `MAX_HEAD_MESSAGES` is a constant the appendix
writes as `2 * MAX_HEAD_PUBLISHERS`.

**Tests first.** The tests of the bodies were written first and run
against bodies that write nothing and read nothing: 31 of the 35 then
written failed. The four that passed compare the tests' own encoder with
the vectors, read constants, or hold vacuously when nothing decodes. Two
single changes were tried on the reader afterwards: room for as many
messages as a list announces fails two tests of the allocation test, and
counting a message after reading it fails one there and one in the
module.

## Consequences

- The experiments' output is unaffected: the module is new and nothing in
  the core calls it. The pin (ADR 0064) passes with its recorded digests.
- N-004 in `specs/IMPLEMENTATION_NOTES.md` asked which canonical encoding
  the first cross-language consumer would need. For what is signed, ADR
  0049 answered; this record answers for what is sent. The note's
  resolution text is WP39's.
- `wire::convert` has no caller until the TCP network sends and receives
  (WP21, WP22). Outside the test build the module carries one
  `expect(dead_code)`, which has to go when its two functions have
  callers.
- A node that is handed a published message with a key that is not a valid
  Ed25519 key refuses the frame at the conversion. Before, in the network
  in memory, such a message reached the core and was dropped there
  (unauthorised, or an invalid signature, which severs the link). The
  outcome for the peer is the same in kind: a violation.
- WP32 adds a kind by a type that implements `WireBody`, a variant of
  `WireMessage`, and one arm each in `encode`, `decode`, `to_wire` and
  `from_wire`. Its bodies carry lists, so its readers bound the number of
  items before allocating; the reader of this module is there for them to
  use. The last arm of the allocation property, which expects one request
  for a message that is not a published one, is to be revisited then.
  WP32 did all of it; see "The four bodies of the recovery exchange".
- `tests/wire_allocation.rs` is a test binary with an allocator of its
  own, and the one file of the crate's tests that contains `unsafe`: an
  allocator cannot be written without it. The library keeps
  `#![forbid(unsafe_code)]`. The allocator hands every call to the system
  allocator unchanged and counts.
- The tests were written first and run against bodies that return a
  constant: of 59 unit tests 53 failed, and of the 7 of the allocation test
  6. The seven that passed compare the test's own encoder with the pinned
  vectors, read the constants, test the instrument, map the CIP decoder's
  errors (three lines that were already written), or hold vacuously when
  nothing decodes (two properties and the truncation of a link message,
  which the constant happened to answer).
- After the code was written, single changes were made to it, one at a
  time, in a copy outside the checkout, and the tests of the module and
  the allocation test were run against each: 57 changes, 32 to the
  envelope and its reader and writer, 9 to the link body and 16 to the
  conversion. Every one fails at least one test; twelve fail exactly one.
  A list of changes is a sample and not a proof: it says that these 57
  mistakes would be seen, and nothing about a mistake that is not on it.
  The review showed what was not on it: no change to the buffer the CIP's
  encoder reserves was among them, and none could have failed.
- After the review, single changes were again made one at a time in a copy
  outside the checkout, to what the review changed and to what it found
  unheld. Eight to the code: the check of a body's length made `>=`,
  removed, and given another `got` and another `limit`; the emitter
  checked for its length only; a second copy of the payload in the CIP
  decoder; the CIP encoder's reserve one byte larger; the buffer of the
  envelope's comparison 19 bytes larger. Every one fails at least two
  tests. Two to the tests: with the reserve at 17, three of the eleven
  tests of the allocation test fail on every run, and the property in
  about one run in three (64 of 200); without the bound for the text of an
  error the property fails (200 of 200). At the reviewed commit the tests
  passed with the reserve at 17 and with one bound. This item said "five
  of the eleven, the property among them" until the check of the fixes
  (F93).
- After that check the property draws the shortest messages on their own
  and a twelfth test holds what a refusal for the form costs. With the
  reserve at 17, five of the twelve fail, the property among them, in each
  of 400 runs: the three as before, the property, and the new test, which
  asserts that a published message in another form stays a byte below the
  reserve. The new test also fails with the CIP encoder's reserve one byte
  larger and with the buffer of the envelope's comparison one byte larger.

## Alternatives considered

- **The signature inputs as the transmitted form.** One encoding instead of
  two, but the link input has no place for a signature and does not carry
  what the receiver must not be told (it supplies recipient and deployment
  itself), and the CIP separates the two on purpose.
- **A Rust serialisation format (bincode, postcard).** Not specified
  independently of the library; a second implementation would have to
  reverse-engineer it.
- **Protocol Buffers.** A schema language and a code generator beside the
  CDDL the CIP already uses, and no canonical form without further rules.
- **A lenient decoder.** Accepting any well-formed CBOR would make the
  bytes of a message a matter of taste: two nodes could hold different
  bytes for the same message, and anything that compares or counts frames
  would have to normalise first. With one encoding per message a frame can
  be compared as bytes.
- **Rejecting a non-shortest form where the reader meets it, and no
  comparison.** Possible for the two bodies here. The comparison costs one
  buffer of the body's length and covers every body with one rule; see
  above.
- **An unknown kind as an error.** Every new kind would then need a
  negotiation, or a flag day.
- **Reading the body of an unknown kind far enough to see that it is one
  well-formed item.** It would need a reader for all of CBOR, with a bound
  on nesting, for bytes the node does nothing with.
- **A version field in the envelope.** The kind number is the version of a
  body. A second number would say nothing the first does not.
- **The action as text, or the fields as a map.** Longer, and a map needs a
  rule for the order of its keys to be deterministic. The array follows
  the order of the signature input.
- **Carrying the recipient or the deployment in the link message.** They
  would be bytes a receiver must ignore in favour of its own, and an
  invitation to verify against what the sender says.
- **Checking allocation by looking at what the decoder returns.** It cannot
  see an allocation that is made and dropped, and one of a gigabyte for an
  input of a hundred bytes succeeds where memory is handed out before it is
  backed. The counting allocator sees both.
