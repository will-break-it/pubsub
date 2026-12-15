# ADR 0057: Session authentication and frame integrity

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP20; the listener, the dial procedure and the tasks that run a session are built under this record by WP22 and WP23, the pending-handshake table and the limits by WP24)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 13.1 to 13.3, 17, 18 and 19; `design/transport-wire.md` decisions D6 to D9, sections 2.4, 2.5, 4.1, 4.2 and its appendix A

## Context

The prototype profile runs over a network in memory that stamps every frame
with its sender, so the core can take the sender of a frame as given. A
deferred note says what that leaves open for a transport over sockets
(N-013 in `specs/IMPLEMENTATION_NOTES.md`): the core keys its receive gate
and its severance on the sender of a frame, which carries no signature of
its own, so "a spoofed frame could get a message admitted via another
peer's link or get an innocent peer's link severed".

The CIP ("Link handshake") leaves the layer open and says what it must do:

- "The framing and session layer remain open."
- "A transport-independent handshake must also authenticate the recipient
  and deployment bindings described above; taking the emitter from signed
  bytes alone is insufficient."
- A link is logical, and carrying every link to a peer "over a single
  transport connection" is RECOMMENDED.
- "Identity is the raw Ed25519 public key … A hash of the key is not a
  substitute", and "every preimage begins with a length-prefixed domain tag
  naming what is hashed or signed, so a signature valid in one role cannot
  be replayed into another".
- The proposal "provides no confidentiality": messages are delivered to
  every node that registers for a topic.

So the reference implementation has to decide how two nodes prove their
identities to each other on a connection, what binds a connection to a
deployment, and what makes a frame on it attributable to the peer that was
authenticated. This record decides those three, and builds the part of the
answer that does no I/O.

## Decision

**A session between two nodes is set up by three fixed-size messages in
which each side signs, with its node identity key and under the tag
`pubsub/session/v1`, the deployment, both identities, two ephemeral X25519
keys made for this handshake and its own role. Each direction of the session
then has a key derived from the Diffie–Hellman value and the transcript, and
every frame carries a 16-byte keyed BLAKE2b tag over an implicit sequence
number, its length and its payload. Nothing an unauthenticated connection
sends affects another connection. Payloads are not encrypted in session
version 1. The handshake and the frame layer are pure functions in
`src/network/tcp/session.rs` and `src/network/tcp/frame.rs`. Adds
`x25519-dalek`.**

### The handshake

```text
Hello   I -> R   129 bytes:  "PSUB" (4) ‖ session_version 01 (1) ‖ deployment (28)
                             ‖ initiator_id (32) ‖ responder_id (32) ‖ eph_i (32)
Reply   R -> I    96 bytes:  eph_r (32) ‖ sig_r (64)
Finish  I -> R    64 bytes:  sig_i (64)

T        = LP(deployment) ‖ LP(initiator_id) ‖ LP(responder_id) ‖ LP(eph_i) ‖ LP(eph_r)     176 bytes
S(role)  = LP("pubsub/session/v1") ‖ T ‖ role                                                198 bytes
sig_r    = Ed25519 by responder_id over S(0x01)
sig_i    = Ed25519 by initiator_id over S(0x00)
dh       = X25519(own ephemeral secret, the peer's ephemeral key); the all-zero value is refused
k_i2r    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x00 )
k_r2i    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x01 )
session_id = the first 16 bytes of SHA-256( LP("pubsub/session/v1/id") ‖ T )
```

I is the side that opened the connection, R the side that accepted it. `LP`
is the CIP's length prefix. The three tags are declared with every other tag
in `src/cip/tags.rs` (ADR 0049).

What the handshake establishes:

- Each side has shown that it holds the private key of the identity the
  other expects, in a signature that covers the other side's fresh
  ephemeral key. A Reply or a Finish recorded from one handshake is refused
  in every other.
- Both signatures cover both identities and the deployment. A session
  cannot be passed on to another recipient, attributed to another initiator
  or moved to another deployment. This is the recipient and deployment
  binding the CIP asks of the handshake, for everything the session
  carries: link messages, whose own signature binds them as well (ADR 0050),
  and dissemination and recovery messages, which carry no signature of the
  peer that forwards them.
- The role byte keeps a responder's signature from being shown as an
  initiator's, and the other way round.
- The frame keys depend on `dh` and on `T`. Whoever replaces an ephemeral
  key on the path cannot write a frame that opens. A key of small order,
  which would make `dh` the same for every secret, is refused
  (`NonContributory`).
- The first frame whose tag verifies shows that the peer holds the keys;
  there is no separate confirmation message.
- `session_id` names a session in logs and statistics. Nothing is decided
  by it.

The order of the work, and why:

1. The accepting side reads exactly 129 bytes. `Hello::decode` compares the
   magic, then the version; `Hello::check_addressed_to` compares the
   deployment, then the responder named, then that the initiator is not the
   node itself. Up to here bytes were compared and nothing else was done.
2. The caller's policy comes next: who may hold a session (DESIGN 13.2
   and 13.4). The check that the initiator is registered is WP22's; the
   admission policy and the pending-handshake table are WP24's, recorded
   in ADR 0056.
3. `Responder::reply` makes the comparisons of step 1 on the deployment
   and the initiator a second time, and compares its signer with the
   responder named; then it makes one ephemeral key and one signature. An
   unauthenticated Hello that passed the comparisons and the policy costs
   that much and no more.
4. `Responder::on_finish` verifies the initiator's signature, and only when
   it holds computes `dh`. No Diffie–Hellman value is computed for a peer
   that has not proven its identity.
5. The dialling side, in `Initiator::on_reply`, compares its signer with
   the identity it dialled as, verifies the responder's signature under
   the identity it dialled, then computes `dh` and refuses the all-zero
   value, and only then signs. A Reply that fails gets no signature.

`Responder::reply` is the one place where a node's key signs as a
responder, so the binding of a session to a deployment does not rest on
its caller: it takes the node's deployment and refuses, before anything
is made or signed, a Hello that names another (`WrongDeployment`) or that
claims the responder's own key as its initiator (`SelfInitiator`). Were
the deployment checked by the caller alone, a caller that left the check
out would sign a transcript naming another deployment, and a peer whose
key is registered in both could complete a session across them, carrying
dissemination and recovery frames that have no binding of their own.

How the order is held. That `reply` computes no Diffie–Hellman value is a
matter of types: the ephemeral secret is an `EphemeralSecret`, private to
a module of `session.rs`, whose one operation computes the value and
takes the secret by value; `reply` hands the secret on to `on_finish`, so
it has computed nothing with it, and the library's function is not
reachable from the handshake. That `on_finish` and `on_reply` compute the
value only after the signature verified, and that `on_reply` looks at its
signer first, is held by tests: the computations are counted in the test
build, in that one operation, and a wrong signer is answered
`SignerMismatch` also where the Reply does not verify.

No length in the handshake comes from the peer. The messages are arrays of
129, 96 and 64 bytes that the caller fills, the transcript and the signature
inputs have fixed sizes, and nothing is allocated whose size the peer
chooses.

The handshake signs and verifies through the `Signer` and `Verifier` traits
(ADR 0009). With the Ed25519 pair of ADR 0050 an identity is a raw 32-byte
key and verification is strict: an initiator identity that is not a valid
key (off the curve, not canonical, of small order) has no signature that
verifies, so its handshake ends at the Finish with `BadSignature`. The
strictness is what decides it. Under the identity element of the curve as
the key, the signature with R the identity and S zero satisfies the
verification equation for every message; the test offers that Finish under
the identity element's canonical encoding and the two others the library
reads as the same point, shows that a verifier that is not strict accepts
it, and that the handshake does not. The mock pair of the prototype
profile cannot complete a handshake, because its keys are not 32 bytes.
TCP sessions are for the CIP profile only.

The ephemeral secret is passed in as 32 bytes; the handshake reads no
random number generator and no clock, so every rule is tested as a function.
The bytes are taken as `Zeroizing<[u8; 32]>`, by value: the caller draws
them into the `Zeroizing` it passes, and they are overwritten as soon as
the secret is made from them. An array would be copied at each call and
only the innermost copy could be overwritten. The secret is held in an
`x25519_dalek::StaticSecret`, which overwrites itself when dropped, inside
the `EphemeralSecret` described above, and is used for one Diffie–Hellman
computation. The buffer the keys are hashed from is overwritten, and
`SessionKeys` derives `ZeroizeOnDrop`, which overwrites both keys when the
value is dropped; it prints only the session identifier. What the compiler
copies when a value is moved is not tracked by any of this.

### An unauthenticated Hello touches nothing else

A Hello is a claim. Everything in it can be written by anyone who can open
a TCP connection, including the identity it names as the initiator. So the
functions here take one connection's bytes and return one connection's
state; none of them has an argument through which another connection could
be reached, and `resolve_collision` takes two identities, which the manager
has only for sessions whose handshakes have both completed.

The rule the manager follows with it (DESIGN 13.2; built in WP23): an
inbound Hello never cancels, delays or otherwise touches the node's own
outbound attempt to the identity it claims. Both handshakes run to
completion. Only when the node holds two authenticated sessions with one
peer does it apply `resolve_collision(self_id, peer_id)`: the session
initiated by the smaller raw key survives, the order being that of the raw
bytes from the first, which is the CIP's own order for a pair of keys. Both
ends compute the same answer from the two keys alone.

Appendix C (decision D3, and step 5 of its responder procedure) applied the
rule earlier, between an inbound Hello and an outbound attempt in progress.
The review of the design found that this lets anyone who can connect
suppress sessions between two honest nodes by sending Hellos in the name of
the smaller key of the pair (or of either key while the victim's outbound
attempt is still resolving or connecting): under that rule the session
initiated by the smaller key survives, so a forged Hello that claims it
makes the victim drop its own attempt, and one that claims the larger key
loses the tie. DESIGN 13.2 replaced the rule, and that is what is recorded
here.

### Frames

```text
frame   = len (4 bytes, big-endian) ‖ payload (len bytes) ‖ tag (16 bytes)      1 <= len <= the cap
tag     = BLAKE2b( key = k_dir, 16-byte digest, no salt, no personalisation,
                   input = seq (8 bytes, big-endian) ‖ len (4 bytes, big-endian) ‖ payload )
          k_dir = k_i2r for frames the initiator writes, k_r2i for the responder
          seq   = the number of frames sent before this one in this direction, from 0
payload = type (1 byte) ‖ data
  0x00 Protocol   one protocol message
  0x01 Ping       a nonce, 8 bytes
  0x02 Pong       the nonce of the Ping it answers
  0x03 Close      a reason, 1 byte: 0 Shutdown, 1 Duplicate, 2 Busy, 3 Violation, 4 Unlinked, 5 Timeout
```

- The sequence number is not transmitted; both ends count. A frame that is
  dropped, repeated, reordered or cut short fails its tag, and so does a
  frame written under the other direction's key. The length is under the
  tag, so a frame cannot be shortened by rewriting its length field.
- The reader hands the four length bytes to `Opener::expect` before it
  reads or allocates anything more. A length of zero or above the cap is
  refused there; the answer is otherwise how many bytes follow, at most
  the cap plus sixteen. `Opener::open` checks the length again, so a frame
  cannot be opened past a refused length, refuses what follows the header
  unless it is exactly as long as the header announces, and compares the
  tag in constant time. The comparison of the lengths is not implied by
  the tag: the peer holds the key and can tag a payload of another length
  than its header states.
- What a failure means, for the code that reads the socket: a refused
  length and a failed tag close the connection and are not held against the
  peer, because anyone on the path can cause them. A payload that passed
  its tag and is malformed (an unknown frame type, a Ping, Pong or Close
  of the wrong length, a Close with an undefined reason) was written by the
  peer, and is a violation by that peer. The cool-off that follows is the
  manager's (DESIGN 13.4).
- Unknown frame types are violations; unknown message kinds inside a
  Protocol frame are skipped by the wire codec. Frame types belong to the
  session version and change with it; message kinds are added without one.
- The cap is a parameter of the sealer and the opener. Its value, 1 MiB, is
  a constant of the wire codec (DESIGN 12).

### Not encrypted in version 1

Frames are sent in the clear with a tag (decision D6 of appendix C):

1. Everything a frame carries is available to the parties encryption would
   exclude. Membership, topic interests and endpoints are public registry
   data; under the hash baseline, which pairs are eligible on which topic
   can be recomputed by anyone; payloads go to every node that registers for
   the topic.
2. Encryption would not hide what the CIP calls private, the selection. The
   endpoints are public, so an observer on the path maps each connection to
   a pair of identities whatever the bytes inside look like.
3. Integrity is what the core needs, and it needs a shared key against an
   attacker on the path either way. The choice was between a tag and an
   authenticated cipher, not between a key exchange and none.
4. Plain frames can be pinned byte for byte as vectors and read in a packet
   capture, while a second implementation does not exist.
5. One dependency fewer.

A captured link message is of no use to the observer: it cannot be put into
the session it was captured from (tag, sequence number), and over the
observer's own session the core of the CIP profile refuses a link message
whose emitter is not the session's peer (DESIGN 7.2, check 1a; built in
WP07).

The upgrade path is session version 2 under `pubsub/session/v2`: the same
three messages, frames sealed with an authenticated cipher keyed by the
same derivation and nonced by the frame sequence number. The version byte of
the Hello and the suffix of the tag change together.

### Vectors

Pinned in the tests of the two files, from appendix A of
`design/transport-wire.md`: identities are the keys of RFC 8032, tests 1 and
2; ephemeral keys those of RFC 7748, section 6.1; the deployment is the
bytes `00` to `1b`.

- The Hello (129 bytes), the transcript (176), both signature inputs (198),
  `sig_r`, `sig_i`, `dh` (the shared secret of RFC 7748), `k_i2r`, `k_r2i`
  and the session identifier.
- A link Request of 139 bytes sealed as the first frame from the initiator
  (160 bytes, tag `812b4bab030b0ab13c1bd9e47aa6d64c`), a Ping with nonce
  `0102030405060708` as the second (29 bytes), and, added here, a
  `Close(Duplicate)` as the first frame from the responder (22 bytes, tag
  `80fac56d22b9b20e24ebe1824697807e`).

Every value was recomputed before it was pinned, as the appendix asks, with
implementations that share no code with this crate's: Ed25519 and X25519
from OpenSSL, SHA-256 and keyed BLAKE2b from Python's `hashlib`. All of the
appendix's values were reproduced. The tests also hold the design's
formulas a second time, written out over raw bytes with their own length
prefix and their own copies of the tags, and compare the code with them for
arbitrary inputs.

### Dependencies and the minimum Rust version

| Crate | Version and features | Used for |
|---|---|---|
| `x25519-dalek` | 2, default features (`alloc`, `precomputed-tables`, `zeroize`) plus `static_secrets` | the ephemeral keys and the Diffie–Hellman value, in `session.rs` only |
| `zeroize` (in the tree since ADR 0050) | 1, now with `derive` | `SessionKeys` derives `Zeroize` and `ZeroizeOnDrop` |

`static_secrets` gives the type that is built from 32 bytes passed in; the
crate's ephemeral type draws its own randomness, which a pure function
cannot. `blake2`, `sha2` and `zeroize` are in the tree already (ADRs 0049,
0050); the frame tag uses `blake2::Blake2bMac`, whose comparison is the
constant-time one of the `digest` crate.

Two entries are added to `Cargo.lock`: `x25519-dalek` 2.0.1, and
`zeroize_derive` 1.5.0, a procedural macro that `x25519-dalek` asks of
`zeroize` (its secrets derive their overwriting). The crate now declares
that feature of `zeroize` itself, since `SessionKeys` uses it; nothing is
added to `Cargo.lock` by that. `curve25519-dalek` 4.1.3
is shared with `ed25519-dalek`, so the curve arithmetic is compiled once; a
major version of one of the two forces the other.

The minimum Rust version is 1.85 (ADR 0049), not the 1.75 the design and
the plan name for this check. No older toolchain is installed where the
package was built and none is to be added, so **no build with the minimum
toolchain was made**. The check made, as the note on the task group asks:

- Declared `rust-version`, from `cargo metadata`: `x25519-dalek` 2.0.1
  declares 1.60; `zeroize_derive` 1.5.0 declares 1.85 and edition 2024,
  exactly the minimum, as `zeroize` 1.9.2 already did.
- Build scripts: neither added crate has one.
- Clippy's `incompatible_msrv` lint runs on this crate's own code against
  1.85 in the lint gate.

### Where the design documents differ, and what was built

`DESIGN.md` wins over appendix C where they differ; the collision rule
above is such a case. No byte of the design was changed and every vector it
gives was reproduced. Beyond that:

- **The module is declared in `src/network.rs`**, which is still one file
  here: `mod tcp;`, with the files under `src/network/tcp/`. The plan lists
  `src/network/tcp/{mod,session,frame}.rs` and no file to declare them in.
  `analysis.md` (I3) has WP17 move `src/network.rs` to `src/network/mod.rs`
  unchanged; this package does not depend on WP17 and leaves the move to
  it. The declaration is one line and moves with the file.
- **The three tags are read from `cip::tags`** (`SESSION_V1`,
  `SESSION_KEY_V1`, `SESSION_ID_V1`), where DESIGN 4.1 puts every tag and
  WP04 declared them. Appendix C 2.4.6 declares `SIG_TAG`, `KEY_TAG` and
  `ID_TAG` in `session.rs`; they are not declared a second time.
- **`Sealer::new` takes the cap and `Sealer::seal` returns a `Result`.**
  Appendix C 2.5 has `Sealer::new(key)` and an infallible `seal`. A payload
  that is empty or above the cap would be written as a frame the peer must
  refuse, closing the session; a payload above 4 GiB has no length field at
  all. `seal` refuses both with `BadLength`, appends nothing and uses no
  sequence number.
- **`FrameError::SequenceExhausted`** is added. A direction carries at most
  2⁶⁴ − 1 frames; the sealer and the opener refuse the next one. The design
  is silent on the end of the counter, and an addition that wraps would
  reuse a sequence number under one key. No session reaches it; the rule is
  there so that the arithmetic on a counter the peer drives is checked.
- **`Opener::open` refuses a `rest` whose length is not what the header
  announces** with `BadTag`, before it computes anything. The comparison
  is what holds the opener to the announced length and to the cap. The tag
  is computed over the header and whatever precedes the last sixteen
  bytes of `rest`, and the peer holds the key: it can make a tag that
  verifies for a payload longer or shorter than its header states. Without
  the comparison `open` would return that payload, longer than the cap
  where the peer wants it so. A reader that reads exactly what `expect`
  answered never passes such a `rest`; the opener does not rely on that.
- **`parse_payload` on an empty payload is `BadControl`.** `Opener::open`
  never returns one (`len` is at least 1); the function is total all the
  same. A Close whose reason byte is above 5 is `BadControl` too.
- **`SessionError::SignerMismatch`** is added. `Responder::reply` and
  `Initiator::on_reply` compare the signer's public key with the identity
  their side has in the Hello and sign nothing when they differ. Appendix C
  leaves it to the caller, who has run `check_addressed_to`. With the check
  a node's key never signs, as a responder, a transcript that names another
  responder, whatever the caller did; it is also where the mock signer
  stops.
- **`Responder::reply` takes the node's deployment and repeats the
  comparisons of `check_addressed_to`**: `reply(hello, deployment,
  eph_secret, signer)`, where appendix C has `reply(hello, eph_secret,
  signer)` and leaves all three comparisons to the caller. The signer check
  covered a Hello addressed to another node and nothing else; the
  deployment and the Hello's own initiator are now refused by the function
  that signs. `check_addressed_to` stays a step of its own, as the
  appendix has it, and stays the caller's first: the policy step sits
  between the two and belongs to the manager, and a Hello for another
  deployment should be refused before any policy is asked. `reply` repeats
  three comparisons of bytes for a caller that made them.
- **`Initiator::start` and `Responder::reply` take the ephemeral secret as
  `Zeroizing<[u8; 32]>`**, where appendix C has `[u8; 32]`. An array is
  `Copy`; overwriting the copy that arrived in the innermost function left
  the caller's and the one in between as they were.
- **`EphemeralSecret`** is added, private to `session.rs`: the secret with
  the one operation that computes the Diffie–Hellman value and uses the
  secret up. The appendix's `shared_secret(secret, peer)` is that
  operation.
- **Where a field lies in a message is checked at build time.** The
  private `field` takes the length of the message, the offset and the
  length of the field as parameters of the type and asserts in a constant
  that the field lies inside the message; it indexes nothing and adds
  nothing when it runs. A wrong offset does not build.
- **Added constants and derives**: `DEPLOYMENT_LEN`, `EPHEMERAL_LEN`,
  `SESSION_ID_LEN` and `frame::KEY_LEN` beside the appendix's lengths;
  `Collision` and `FramePayload` derive `Debug`, `Clone`, `Copy`,
  `PartialEq` and `Eq`; `SessionKeys` has a `Debug` that prints the session
  identifier alone, and derives `Zeroize` and `ZeroizeOnDrop` with the
  session identifier left out.
- **`MAX_FRAME_PAYLOAD` is not declared here.** DESIGN 12 gives it to the
  wire codec (WP19). The sealer and the opener take the cap as a parameter,
  as appendix C's `Opener::new` does, and the tests use 1,048,576.
- **The vectors are in the test modules**, not under `tests/fixtures/wire/`
  (appendix C 4.2). DESIGN 3.1 lists no such directory and the plan's file
  list has none. The 139-byte Request inside the pinned frame is the
  appendix's, carried as bytes: the frame layer reads none of them, and
  which signature a link fixture carries is the wire codec's concern.
- **Not built here**, because the plan gives them to later packages:
  `limits.rs` (appendix C's commit 3 has it with these two files; the plan
  puts it in WP24, with the pending-handshake table, the admission policy
  and the limits), `TcpNetwork`, `TcpConfig`, `TcpSender` and
  `TransportError` (WP22, with the deadlines and the registered check of
  DESIGN 13.2), and the collision and replacement rule in the manager
  (WP23).

## Consequences

- The experiments' output is unaffected: the two files have no caller, and
  `src/network.rs` gains one module declaration. The pin (ADR 0064) passes
  with its recorded digests.
- N-013 has its answer for the CIP profile, in two parts. This record
  supplies the first: the sender of a frame is the identity proven in the
  handshake, for every frame. The second is the core's check that a link
  message's emitter is the session's peer (DESIGN 7.2; WP07). Neither is
  wired by this package: the first arrives with the TCP network (WP22).
- The modules are crate-internal and have no caller until WP22. Outside the
  test build the `tcp` module carries one `expect(dead_code)`, which has to
  go when its last function has a caller.
- The tests were written first and run against bodies that return a
  constant: of 32 tests of the frame layer 30 failed, of 39 of the
  handshake 36. The five that passed compare a helper that was not replaced
  (the tag from its parts), two outputs of the same sealer, the constants,
  and the pinned inputs and values with the formulas held in the tests.
- After the code was written, two properties over arbitrary bytes were
  added to the handshake's tests (arbitrary bytes are a Hello exactly when
  they begin with the magic and the version; arbitrary bytes as a Reply or
  a Finish complete no handshake), and single changes were made to the
  code, one at a time, in a copy outside the checkout: 38 to the frame
  layer and 50 to the handshake. 87 failed a test. One passed every test:
  `Opener::open` without the comparison of the length of what was read with
  the announced length. It was recorded here as changing no result, on the
  ground that the tag covers the length. That was wrong, as the review of
  the package showed: no test offered a frame whose tag is right for
  another length than its header states, which the peer can make. The
  tests now do, and the change fails two of them.
- The review of the package (`analysis.md`, F51 to F60) changed the code
  in the ways listed above under "Where the design documents differ": the
  comparisons in `Responder::reply`, the `Zeroizing` secret,
  `EphemeralSecret`, the derived overwriting of `SessionKeys`, and `field`.
  It also found behaviour that no test held; the single changes that show
  it were made in a copy outside the checkout, fifteen in all.
  Eleven fail a test: `open` without the comparison of the lengths;
  `expect` refusing every length, and the tag not looked at (each now
  fails a property whose accepting side was next to never generated); a
  verifier that is not strict; `reply` without its comparisons; either key
  of `SessionKeys` left out of the overwriting; the Diffie–Hellman value
  computed before the signature in `on_finish`; the signer compared after
  the Reply's signature, after the key exchange, or not at all. Four do
  not build: `SessionKeys` without `ZeroizeOnDrop`, a field one byte
  further on, and a Diffie–Hellman value computed in `reply`, by the
  secret's own operation or by the library's function. The frame layer has
  34 tests, the handshake 45.
- A handshake costs the accepting side one X25519 key generation and one
  signature before the peer has proven anything, and one verification and
  one Diffie–Hellman computation after. The first two are what an
  unauthenticated Hello can make a node spend; DESIGN 13.2 bounds how often:
  by the deadline for the Hello, in WP22, and by the accept rate and the
  pending-handshake table, in WP24.
- A frame costs 20 bytes and one keyed hash on each side. The sealer and
  the opener key the hash again for every frame; keeping the keyed state
  would save one compression per frame and is left until a measurement asks
  for it.
- **Sessions are not confidential.** A passive observer on the path reads
  link actions, recovery requests and payloads of the topics two nodes
  share. Operators may assume otherwise of a protocol with a key exchange;
  the documentation of the transport has to say so.
- **The handshake is this project's own.** It is a standard construction,
  signed ephemeral Diffie–Hellman with both identities under each
  signature, specified byte for byte and pinned by vectors, and it has not
  been reviewed by a cryptographer. It should be, before a deployment that
  matters, or be replaced by a standard framework when the CIP settles the
  session layer.
- There is no forward secrecy to lose in version 1, since nothing is
  encrypted; the ephemeral keys already give it to version 2.
- A session ends when either counter does, after 2⁶⁴ − 1 frames in one
  direction. The manager then closes it as it closes any session.

## Alternatives considered

- **TLS 1.3 with a certificate carrying the Ed25519 identity.** `rustls`
  with a cryptography provider is a large dependency, the identity binding
  lives in an X.509 extension every implementation must reproduce, and the
  deployment binding would still need a message of its own.
- **Noise XX.** Its static keys are X25519, so the Ed25519 identity would
  have to be converted or attested by a signature anyway, and it always
  encrypts.
- **A signature on every frame and no key exchange.** 64 bytes and one
  verification per frame, about double the signature work of a node that
  already verifies one publisher signature per message.
- **Authentication at connection start only.** An attacker on the path
  could then insert frames attributed to the authenticated peer, which is
  what N-013 is about.
- **The link handshake's signature as the session proof.** It has no
  freshness, and the dissemination and recovery frames it does not cover
  are the ones N-013 names.
- **HMAC-SHA-256 for the tag and HKDF for the keys.** Two more crates for no
  gain where the input is a fresh X25519 value and the hash is modelled as
  the CIP models it. BLAKE2b and SHA-256 are the two hashes the CIP already
  requires.
- **An authenticated cipher now.** The reasons under "Not encrypted in
  version 1"; it is the upgrade path.
- **An explicit sequence number in each frame.** Eight more bytes per frame
  and a field the reader would have to check against its own count; the
  count alone is enough on an ordered stream.
- **Resolving a collision when the Hello arrives.** Appendix C's first
  rule; it lets an unauthenticated Hello cancel an honest connection.
- **A check of the ephemeral key against a list of small-order points
  before the signature.** It would refuse the same keys earlier and need
  the list kept right; the all-zero test on the result is the definition,
  and it runs only for a peer that has authenticated.
- **A typestate for a checked Hello** (a second type that only
  `check_addressed_to` returns and `Responder::reply` takes). It would make
  the order unskippable, at the price of a name the design does not have
  for later packages to learn. `reply` making the comparisons itself gives
  the same guarantee where it is needed, at the signature, for one more
  argument; the first version of this record relied on the signer check
  alone, which covers a Hello addressed to another node and not one for
  another deployment.
