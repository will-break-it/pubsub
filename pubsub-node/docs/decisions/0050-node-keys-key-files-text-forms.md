# ADR 0050: Node keys, key files and text forms

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP05)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 4.6, 4.8, 5, 17 and 19; `design/encodings-keys-profile.md` decisions D5, D6, D9 and D14, sections 3.3 to 3.5
**Amends**: ADR 0017 (the string form of a peer identity, its section 2: a 32-byte key that does not stem from an alias prints as Bech32 under `pubsub`, not as hex, and a string that is the Bech32 text of a valid Ed25519 key is parsed as that key, not as an alias; see "Text forms" below)

## Context

The prototype profile signs with mock keys: a public key is the private
bytes with a suffix, and anyone can forge a signature. The CIP's identity is
"the raw Ed25519 public key" ("Requirements for identity anchoring"): peers
verify handshake signatures with it, the gate preimage consumes its raw
bytes, and a publisher signs each message with one. A reference
implementation that runs as separate processes therefore needs four things
the crate did not have:

- Ed25519 signing and verification behind the existing `Signer` and
  `Verifier` traits (ADR 0009), with criteria that every node applies
  identically. A node that rejects a signature another node accepted severs
  the link the message arrived on, so "valid" must have one meaning. The
  common Ed25519 libraries do not agree on it: they differ on public keys of
  small order, on encodings that are not canonical, and on signatures whose
  scalar or point is not canonical.
- One place where bytes from outside (a registry datum, a wire frame, a
  key file, a command-line argument) become a key, so that no other code has
  to ask whether a key is valid.
- A place to keep a key between runs, which for the secret means a file
  that other users of the machine cannot read and that a mistake cannot
  overwrite.
- A text form. The CIP displays a node identity "as Bech32 under the
  human-readable prefix `pubsub`", for display and interchange only.

Two signature inputs under the identity key belong to the same package
because their vectors need real signatures: the registration proof, which
the CIP fixes ("Registration authorisation and proof of possession"), and
the link handshake, for which the CIP gives a draft that it forbids as a
deployment handshake because it binds neither the recipient nor the
deployment ("Wire-format status").

Finally the CIP requires the randomness of a node's own pick to be "private
to the node, unpredictable to others" and not derived from the epoch
randomness. The prototype's stand-in is an operator-supplied 64-bit seed
(ADR 0040). A node that has a secret key has a better source.

## Decision

**Identity and publisher keys are raw 32-byte Ed25519 public keys, parsed
at the edge and verified strictly. Keys are kept as Bech32 text files, the
secret one created exclusively with mode 0600. The node's private selection
secret is derived from the seed.**

### Which keys and signatures are valid

`crypto::ed25519`, on `ed25519-dalek` 2:

- **A public key is accepted iff** it is 32 bytes, decodes to a point of the
  curve, is the canonical encoding of that point, and the point is not one
  of the eight of small order. `parse_public_key` is that check and the
  only way untrusted bytes become a key in the CIP profile. The error says
  which rule failed (`WrongLength`, `NotOnCurve`, `NonCanonical`,
  `SmallOrder`).
  - The canonical rule is a comparison of the input with the re-encoded
    point. The library decodes a `y` coordinate that is not reduced (`p + k`
    for `k < 19`) and a zero `x` with the sign bit set. Ten of those `y`
    values are points of large order (`y = 3` is the pinned one), so no
    other rule refuses them: without this rule one key would have two
    encodings, and the gate, which consumes raw key bytes, would see two
    identities.
  - A key of small order is refused because a signature under it can be
    made to verify for almost every message.
- **A signature is accepted iff** the key passes the parser, the signature
  is 64 bytes, and `verify_strict` accepts it: the scalar is canonical
  (below the group order), the signature's point is not of small order, and
  the cofactorless equation holds with a byte comparison of the point.
  `Ed25519Verifier` is that, behind `Verifier`.
- **Signatures are those of RFC 8032**: deterministic, no randomness at
  signing time. `Ed25519Signer` is that, behind `Signer`.

`PeerId::from_ed25519` and `PeerId::from_bech32` wrap the parser;
`PeerId::ed25519_bytes` and `PublicKey::ed25519_bytes` return the 32 bytes
of a key of that length. `PublicKey` stays an uninterpreted byte string
(ADR 0009): the prototype's mock keys are not 32 bytes, and both profiles
share the type.

### The secret in memory

- The secret is the 32-byte seed. `Ed25519Signer` holds it in the library's
  signing key, which overwrites itself when dropped (the library's `zeroize`
  feature; a test fails to compile without it).
- `Ed25519Signer` has no `Display`, no `Clone` and no serialisation. Its
  `Debug` prints `Ed25519Signer([REDACTED])`.
- Every copy this crate makes of the seed, of its text form, or of the
  bytes read from a secret key file is held in a buffer that is overwritten
  when dropped (`zeroize::Zeroizing`), sized once so that it does not move.
  The seed accessor is private to the crate and exists for the key-file
  writer.
- No error value carries key material. Errors about text name the prefix
  they found and lengths; errors about files name the path, the mode and
  the operating system's error. Tests format every error of the key-file
  and text-form code, with its whole source chain, in both formats, and
  search the result for the secret.
  - The prefix of a Bech32 string is everything before its last `1`, so
    "the prefix they found" can be most of the input: a seed's text
    followed by `1` and the six characters of the checksum that fits is a
    well-formed string whose prefix is the whole seed text. Only the
    holder of the seed can compute that checksum (a damaged file has it
    with probability about 2⁻³⁰), so this is a rule to keep and not a
    practical leak. The key-file readers therefore pass on a found prefix
    only when it is `pubsub` or `pubsub_sk`, which says that the file
    holds a key of the other kind, and report any other prefix as text
    that is not valid. The text decoder itself still names what it found:
    its other input is a display form typed or pasted by a person.
- What this does not cover, stated so that nobody assumes more: copies the
  compiler leaves on the stack when a 32-byte array is returned by value;
  the working buffers inside the two libraries; the selection secret once
  it has been handed to its caller as a plain array (the design's
  signature); swap and core dumps. Version 1 has no encrypted keystore.

### The private selection secret

`Ed25519Signer::selection_secret()` is
`SHA-256(LP("pubsub-node/selection-secret/v1") ‖ LP(seed))`. It is the
secret from which the CIP-profile selection strategy (WP06) seeds the
node's pick order. It depends on the seed alone, so a restarted node picks
the same peers within an epoch; it does not read the epoch randomness; and
nobody without the seed can compute it. The tag is one of this
implementation's own (ADR 0049): nothing outside the node depends on the
value.

### Text forms

`cip::bech32`: Bech32 (BIP-173, not Bech32m) over 32 bytes. Public keys
carry the prefix `pubsub`, as the CIP says; secret seeds carry `pubsub_sk`,
so that a secret cannot be taken for a public key by eye or by a parser.
For RFC 8032 test 1 the public key is
`pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7` and
the seed
`pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt74`.

A string is read as the text of 32 bytes under a prefix iff:

1. it is at most 90 characters, the limit of BIP-173 (checked before
   anything is parsed);
2. it is well-formed Bech32 with the original checksum: a Bech32m string,
   mixed case, a character outside the alphabet and a missing separator
   are all refused;
3. its prefix is the expected one;
4. it holds exactly 32 bytes;
5. it is the text those 32 bytes encode to.

Rule 5 is not in the design. The library converts the data characters to
bytes five bits at a time and drops what is left over without looking at
it, so for every key fifteen further strings with valid checksums (the four
padding bits not zero) would read as that key. Encoding again and comparing
leaves one lowercase text per key, the same device as the strict CBOR
decoder of ADR 0049. A string entirely in uppercase is read as its
lowercase form, as BIP-173 requires of a decoder.

`decode_public_key` also runs the key parser, so a text form never yields a
key the node would refuse elsewhere. `PeerId`'s `Display` gains one rule
between the two it had (ADR 0017, section 2, which this amends):

1. (unchanged) a key that stems from an alias prints the alias;
2. (new) a key of exactly 32 bytes prints as Bech32 under `pubsub`;
3. (unchanged) any other key prints as lowercase hex.

`PeerId`'s `FromStr`, and with it `Deserialize`, gains one rule before the
one it had (the second amendment of ADR 0017, section 2):

1. (new) a string that `from_bech32` reads, that is, the Bech32 text of a
   valid Ed25519 key under `pubsub`, is that key;
2. (unchanged) any other non-empty string without a NUL is an alias.

Without the new rule the text of rule 2 of `Display` was read back as an
alias: a mock key of 72 bytes, another identity, which printed as the same
text. A peer written by serde came back as a different peer with no error,
and two identities had one printed form. The design leaves `FromStr` as it
was; the rule was added after the review of this package. What it changes
for the prototype profile is the meaning of a string that is the
checksum-valid text of a valid key, which is no alias in the tree and
which nobody writes by accident; the experiments pin passes on its
recorded digests. A string that only looks like a key (a mistyped
character, mixed case, a key the parser refuses) is still an alias, so
`FromStr` is not the way to read a key that must be one: that is
`from_bech32`, which refuses.

`PublicKey`'s `Display` stays hex; `PublicKey::to_bech32` gives the display
form of a 32-byte key.

### Key files

`crypto::keyfile`. A key file is the text and a line feed: `pubsub_sk1…`
for a secret, `pubsub1…` for a public key.

- **Created exclusively.** A file is created by one call that fails if
  anything exists at the path, a dangling symbolic link included. Nothing
  is ever replaced: not a key, not another file, not an empty file.
- **Mode at creation.** The secret file's mode, 0600, is set by the call
  that creates the file, so there is no moment at which the file exists
  with a wider mode. The public file is created with 0644. The process's
  file creation mask can only narrow either.
- **Mode read back before the seed is written.** Some file systems ignore
  modes. The open file's mode is read back; if it grants anything to group
  or other, the file is removed and nothing secret has been written. The
  content is written by a closure that the private writer runs only after
  that check, so a test can see whether it ran.
- **A failed write leaves no file.** If writing or syncing fails, the file
  this call created is removed.
- **Only a regular file is read.** A directory, a socket, a device or a
  named pipe at the path is refused by both readers, as an I/O error that
  says "not a regular file". What the path names is looked at before it is
  opened, because opening a named pipe waits until something opens it for
  writing and the node would stop there at start-up; the open file is
  looked at again, because the path can name something else by then. A
  symbolic link to a key file is followed. What is left: a pipe put at the
  path between the two looks still makes the open wait, which takes write
  access to the directory.
- **A secret open to others is not read.** `read_secret` refuses a file
  whose mode has any group or other bit set, read from the open file (not
  from the path, which could be swapped between a check and the open), and
  reports that before it looks at the content.
- **Bounded reading.** A file longer than 92 bytes (the longest Bech32
  string and a two-byte line end) is refused. To tell such a file from one
  of exactly 92 bytes, at most 93 bytes are read, into a fixed buffer,
  whatever the file's size. One trailing LF or CRLF is accepted and nothing
  else around the text.
- **`write_public` validates and does not replace.** It refuses, before
  creating anything, a key that the parser refuses. The design does not say
  whether it may replace a file; it may not, because a public key file can
  be written again from the secret and a clobbered file cannot be brought
  back.
- The mode rules apply on Unix. Elsewhere files get the platform's default
  permissions and the mode check is not made; the documentation of the
  module says so.
- Key files are read and written by the shell only. Nothing in `apply`
  touches them.

### Link signature input, version 3

`cip::link::preimage_v3`, 167 bytes, signed by the emitter's identity key:

| Offset | Size | Content |
|---:|---:|---|
| 0 | 4 + 14 | `LP("pubsub/link/v3")` |
| 18 | 4 + 28 | `LP(deployment)`: the script hash of the parameter output |
| 50 | 4 + 32 | `LP(emitter key)` |
| 86 | 4 + 32 | `LP(recipient key)` |
| 122 | 1 | action: `00` Request, `01` Accepted, `02` Terminated, `03` Rejected |
| 123 | 4 + 32 | `LP(topic)` |
| 159 | 8 | epoch index, big-endian |

This package builds the bytes and pins them. Why version 3 exists, what the
receiver checks and the admission rule are ADR 0051's (WP07).

### Registration proof

`cip::registration`: `LP("pubsub/register/v1") ‖ LP(node id) ‖
LP(operator)`, 90 bytes, signed by the node identity key; the operator is
the raw 28-byte hash of the payment credential. `sign_proof` gives no proof
for a signer whose key is not 32 bytes or whose signature is not 64;
`verify_proof` refuses a proof of any other length before it copies it or
asks the verifier, because the proof comes from the chain.

### Vectors

Pinned in the unit tests, each computed with an independent script (a
second Ed25519 implementation, the reference algorithm of BIP-173, and
curve arithmetic written out for the points) before it was written into a
test:

- RFC 8032 section 7.1, tests 1 to 3: public key and signature.
- The signature of test 1's key over the CIP's message vector
  (`aaa77e66…1309`), which closes the 186-byte CBOR of ADR 0049.
- The link vector (167 bytes) and its signature (`a5f868aa…f60a`); the
  registration vector (90 bytes) and its proof (`ceabc60d…1006`).
- The two Bech32 strings above; a Bech32m string; another prefix; 31 and 33
  bytes; non-zero padding.
- The eight points of small order; eight non-canonical encodings, two of
  them of a point of large order; a point off the curve.
- Test 1's signature with the group order added to its scalar; and a
  signature whose point is the identity and whose scalar is chosen so that
  the verification equation holds, which only the rule about the order of
  the signature's point refuses.
- The selection secret of test 1's seed.

### Dependencies and the minimum Rust version

| Crate | Version and features | Used for |
|---|---|---|
| `ed25519-dalek` | 2, default features (`std`, `fast`, `zeroize`); `zeroize` is named so that it cannot be lost with a change of defaults | signing, strict verification |
| `bech32` | 0.11 | the text forms |
| `zeroize` | 1 | the buffers that hold a seed or its text |

`ed25519-dalek` and `bech32` are justified in ADR 0049. `zeroize` is not in
the design's list: it is the crate `ed25519-dalek` already builds with, so
it adds no package, and it is named as a direct dependency because this
crate's own buffers need it. Without it the seed's copies in the key-file
code would be left in freed memory, and the design's "zeroised in memory"
(section 17) would hold for the signing key alone.

Fourteen entries are added to `Cargo.lock`. Seven are compiled into the
node: `ed25519-dalek` 2.2.0, `curve25519-dalek` 4.1.3 with its procedural
macro `curve25519-dalek-derive` 0.1.1, `ed25519` 2.2.3, `signature` 2.2.0,
`zeroize` 1.9.2 and `bech32` 0.11.1; `rustc_version` 0.4.1 is compiled for
a build script, with `semver` 1.0.28, which was locked already. Six are
optional dependencies that are locked and not compiled (`pkcs8`, `spki`,
`der`, `const-oid`, `base64ct`, and `fiat-crypto`, which only a backend
selected by hand uses).

The minimum Rust version is 1.85 (ADR 0049), not the 1.75 the design names.
No older toolchain is installed where the package was built and none is to
be added, so **no build with the minimum toolchain was made**. The check
made, as the note on the task group asks:

- Declared `rust-version` of every added entry, from `cargo metadata`:
  `zeroize` 1.9.2 and `base64ct` 1.8.3 declare 1.85 (and edition 2024);
  `ed25519-dalek` 2.2.0 declares 1.81; `semver` 1.68; `der`, `pkcs8` and
  `spki` 1.65; `curve25519-dalek`, `ed25519` and `signature` 1.60;
  `const-oid` 1.57; `rustc_version` 1.32. None is above 1.85. `zeroize` is
  exactly at it: ADR 0049 looked at `ed25519-dalek` alone and found 1.81,
  and the crate that reaches the minimum is one of its dependencies.
- Three declare none: `bech32` 0.11.1 (its README states 1.48),
  `curve25519-dalek-derive` 0.1.1 and `fiat-crypto` 0.2.9 (not compiled).
- Build scripts, read, since WP04's failure was the build script of a crate
  that declares no minimum: of the added entries only `curve25519-dalek`
  has one. It prints `cargo:rustc-cfg=…` lines in the single-colon form
  that every Cargo accepts, and reads the compiler's version through
  `rustc_version`. No added crate prints the `cargo::` form.
- Clippy's `incompatible_msrv` lint runs on this crate's own code against
  1.85 in the lint gate.

Cargo rewrote `Cargo.lock` in its format version 4 (it was 3). Cargo
chooses the format from the manifest's `rust-version`; version 4 is read by
Cargo 1.78 and later, which the minimum of 1.85 covers.

### Where the design documents differ, and what was built

No byte of the design was changed and every vector it gives was reproduced.
Where `DESIGN.md` and appendix A differ, `DESIGN.md` wins. The differences
from what the two list:

- **`cip::bech32::encode` and `decode` are over `[u8; 32]`**, not a slice
  and a `Vec` (appendix A 3.4). Every text form in the design is 32 bytes.
  With a fixed size `encode` has no failure case for long input (the
  design's signature returns a `String` and cannot report one), and a
  decoded seed never reaches the heap.
- **`cip::bech32::encode` and `decode` are private to the crate**, not
  public as appendix A 3.4 lists them. `encode` panics for a prefix that
  is not valid Bech32, and as a public function of a public module it took
  any `&'static str` from a user of the library: `encode("", ..)` and
  `encode("Pubsub", ..)` panicked. Inside the crate both callers pass one
  of the two constants, the same kind of unreachable case as the length
  prefix's (ADR 0049). The public functions are `encode_public_key` and
  `decode_public_key`, and for a seed the key-file functions. A closed
  type for the two prefixes, or a `Result`, would have kept the functions
  public at the cost of a signature the design does not have; nothing
  outside the crate needs text under another prefix.
- **Two rules are added to `decode`**: the 90-character limit and the
  canonical-text rule (above). Both only refuse.
- **`Ed25519Signer::seed` returns `Zeroizing<[u8; 32]>`**, not a plain
  array (appendix A 3.3), so that the copy is overwritten.
- **`zeroize` is a direct dependency** (above). The plan lists the two
  crates of ADR 0049 only.
- **`write_public` does not replace a file and validates the key**; the
  secret writer reads the mode back and removes a file it failed to write;
  the readers are bounded, read only a regular file, and pass on no prefix
  but the two this crate writes. The design gives only the signatures and
  "`create_new`, mode 0600", "refuses group/other bits".
- **`PeerId`'s `FromStr` reads the display form of a key as that key**
  (above, "Text forms"). The design adds `from_bech32` and leaves `FromStr`
  alone.
- **The draft link preimage is not built.** Appendix A (3.4) has a
  test-only `preimage_v2_draft` under a test-only tag `LINK_V2_DRAFT`;
  `DESIGN.md` (4.1) lists no such tag, the plan lists no test that uses it,
  and ADR 0049 records what declaring it would take. How version 3 differs
  from the draft is in the table of appendix A, D9, and will be in ADR
  0051.
- **The tests are unit tests in the files they test**, not in
  `tests/cip_vectors.rs` (appendix A 5.3), as in WP04 and for the same
  reason. Every function under test is public but the seed accessor, the
  text functions under a given prefix and the private file writer.
- **Files the plan's list for this package does not name are changed**:
  `src/cip/mod.rs` (three module declarations and their lines of
  documentation), `src/cip/tags.rs` (the `dead_code` allowance on
  `SELECTION_SECRET_V1` is removed, as ADR 0049 says its first caller
  does), `src/lib.rs` (documentation, and the re-export of
  `parse_public_key`, `Ed25519KeyError`, `Ed25519Signer` and
  `Ed25519Verifier` that appendix A, section 4, lists). `crypto::keyfile`
  is reachable as `pubsub_node::crypto::keyfile` and has no alias at the
  crate root.
- **`cip` names more of `crypto` than its traits.** `DESIGN.md` (3.1) says
  `cip` depends on "nothing in the crate but `crypto` traits". The listing
  of appendix A has `cip::bech32` name `crypto::ed25519`'s error type and,
  through `decode_public_key`, its parser, and has `crypto::keyfile` name
  `cip::bech32`; `crypto::ed25519` uses `cip::lp` and `cip::tags` for the
  selection secret. Built as listed. The two modules refer to each other;
  neither refers to the state, the messages, peers or topics.
- **RFC 8032 test 3 is pinned** beside tests 1 and 2 (the plan names two,
  appendix A three), and two vectors are added to what either lists: the
  non-canonical encodings of a point of large order, and the signature with
  the identity as its point. Without the first, removing the
  canonical-encoding rule fails no test; without the second, replacing
  strict verification by the library's permissive one fails no test,
  because the library refuses a non-canonical scalar in both.
- **Constants added**: `PREIMAGE_LEN` in `cip::link` and
  `cip::registration`, `PROOF_LEN`, and `DATA_LEN` and `MAX_TEXT_LEN` in
  `cip::bech32`.
- **The plan's EXP text is wrong on one point**, already recorded
  (`analysis.md`, F4): the experiments' keys do not take the alias branch
  of `PeerId`'s `Display`. They are 39 bytes and print through the hex
  fall-through, beside which the new rule was placed.

## Consequences

- The experiments' output is unaffected. `PeerId`'s `Display` is the one
  line of the prototype profile this package touches, and the new rule
  applies only to a key of exactly 32 bytes that fails the alias rule. The
  pin (ADR 0064) passes with its recorded digests; unit tests beside it
  guard the alias rule for a 32-byte alias key and the hex form for the
  experiments' key shape.
- The tests were written first and run against bodies that return nothing
  or a constant: of the 111 tests of that first run, 98 failed. The 13
  that passed could not tell an empty body from a correct one (a refusal
  that the empty body also gives, a property that holds vacuously, a
  compile-time bound) or are guards of behaviour that must hold before and
  after.
- After the code was written, 65 single changes were made to it, one at a
  time, and the unit tests run on each: a rule of the key parser or of the
  verifier removed, a field of a preimage moved, swapped, dropped or left
  without its length prefix, a tag exchanged, each rule of the text decoder
  and of the key files removed or weakened, the order of the display rules
  changed. 62 fail a test. Three change no result:
  - *The verifier takes any 32 bytes that decode as a key*, in place of the
    parser's result. Strict verification refuses a key of small order by
    itself, and a signature that verifies under a non-canonical encoding of
    a large-order key cannot be made for a test: the key's bytes enter the
    signature's hash, so it would have to be forged. The parser's rule is
    tested on the parser; that the verifier applies it is read from the
    code. No test is named as if it showed this (see the review, below).
  - *A public key file is created with mode 0666.* The creation mask of the
    test process (022) gives 0644 for both, and the mask cannot be changed
    from safe code. Modes 0600 and 0755 in its place fail a test.
  - *The reader's length check is removed.* The buffer still ends the read
    one byte past the limit, and the text decoder refuses what is longer
    than 90 characters with the same error. The check is kept as the
    statement of the bound, so that the bound does not rest on the decoder.

  Three tests were added after that first round because a change left the
  tests green without them: the signature with a point of small order
  (permissive verification), and the two that ask the private file writer
  for a mode wider than a secret may have, which stands in for a file
  system that ignores the mode. Those two showed that the refusal is made
  and that the file is removed after it. They did not show that the mode
  is read back *before* the seed is written, although this record said so:
  see the review, next.
- The review of the package made thirteen findings (`analysis.md`, F16 to
  F28), all confirmed; one is left to the owner (the owner of a secret
  file, below). What they change in the record above:
  - *A fourth change that no test noticed*, not among the 65: the mode
    check of the secret writer moved to after the write. The refusal and
    the removal still happened, so both tests passed with the seed already
    in a file open to others. The content is now written by a closure, and
    a test asks the writer to fill a file widened with `chmod` (which does
    not depend on the creation mask of the test process) and asserts that
    the closure did not run and the file is empty. The change now fails
    two tests. A writer that fails shows the removal, also whatever the
    mask.
  - *Four tests could not fail for the rule in their names.* Two
    properties asserted only inside a branch that no generated case
    reached (a text of random characters that decodes; a secret file with
    one byte changed that is still read); one property compared the
    parser's output with its input, which the library returns unchanged,
    over uniform bytes, which are never a non-canonical encoding; one test
    was named for the verifier refusing every key the parser refuses,
    which is the first survivor above. The first three now assert on
    inputs that reach the rule, and fail when it is removed; the fourth is
    two tests named for what they show.
  - Changes made one at a time after the fixes, with the unit tests run on
    each: 14, of which 12 fail a test. The two that change no result: the
    verifier taking any 32 bytes that decode (the first survivor above,
    unchanged), and the second look at whether the open file is a regular
    file, which is for a path that names something else by the time it is
    opened and changes nothing while the first look is there.
- An Ed25519 identity whose last seven bytes are `_public` after 25 bytes
  of valid UTF-8 prints as that text, because the alias rule comes first
  (the design's order, which keeps the prototype's output). A random key
  has that shape with probability below 2⁻⁵⁶, and a key can be ground to
  it. Equality and ordering are by bytes, so only the printed form is
  affected. If that matters for an operator-facing surface of the CIP
  profile, that surface should print through `PublicKey::to_bech32`, which
  has no alias rule.
- `PeerId`'s `Serialize` writes the display form and its `Deserialize`
  goes through `FromStr`, as before. With the rule added to `FromStr` an
  Ed25519 identity round-trips through serde. A mistyped key in a file
  read that way becomes an alias, not an error, so the CIP profile's
  configuration reads keys through `from_bech32` (the configuration layer
  has its own raw structures, `DESIGN.md` 15.2).
- An alias that is the Bech32 text of a valid Ed25519 key can no longer be
  written: `FromStr` reads it as the key. The mock key such an alias would
  have derived can still be built from its bytes, and prints as the same
  text as the Ed25519 key; `FromStr` of that text gives the Ed25519 key.
  Nothing builds one.
- A key file made on a file system without modes cannot be created at all
  as a secret. That is intended: such a file would be refused on reading
  anyway.
- A secret file whose write was interrupted by a crash, not by an error,
  can be left empty or partial. It has mode 0600, fails the checksum when
  read, and has to be removed by hand before the key is generated again.
- Verification costs two point decompressions more than the library's own
  check (the key is parsed on every call). Nothing caches a parsed key yet;
  the verifier is stateless as ADR 0009 requires. A signature that is not
  64 bytes is refused before the key is parsed, so input that its length
  alone refuses costs no curve arithmetic.
- **The owner of a secret file is not checked**, only its mode. A process
  that may open other users' files (a node run as root) reads a secret
  file of mode 0600 that belongs to another user, who can read the seed as
  well, and nothing is refused. The review asked for a refusal unless the
  file's owner is the effective user of the process. Not built here, for
  the owner to decide, for three reasons. The design's rule is the mode
  alone ("refuses group/other bits"), and the new rule would refuse
  set-ups that work today, such as a node started as root in a container
  that reads a key file mounted from the host and owned by the host's
  user. The standard library has no call for the effective user and the
  crate forbids unsafe code, so the check needs either a dependency with a
  safe wrapper in the node's build (`rustix` has one and is in the lock
  file for the tests only) or the owner of `/proc/self`, which exists on
  Linux alone and only where `/proc` is mounted. And the error the design
  gives for a mode problem says "restrict it to 0600", which is the wrong
  advice for a file of that mode with another owner, so the rule needs an
  error variant the design does not list. The module documentation states
  the limit.
- **The registration proof is a bearer token for its pair of node key and
  operator credential.** The signed bytes are the CIP's and hold neither
  the deployment nor anything that dates them. The proof is published in
  the registry datum, so whoever controls that operator credential can
  present it again without the holder of the node key taking part: in
  another deployment, or in the same one after the holder withdrew.
  Because an identity may hold one entry, that is the squatting the proof
  exists to prevent, open to an operator the holder authorised once. The
  design binds the deployment into the link preimage, the session
  transcript, the epoch randomness, the snapshot digest and persisted
  state (`DESIGN.md` 17), not into the proof, and its list of CIP feedback
  (section 20, 35 items) has no entry for this. The bytes are not changed
  here: they are the CIP's, and the on-chain validator must compute the
  same. It is feedback for the CIP, to be written with the others by WP39
  (a note on that task group): a later version of the proof should bind
  the deployment's script hash, and say whether a proof outlives a
  withdrawal.
- `generate` panics if the operating system cannot supply randomness. No
  input from a peer, a file or the chain reaches it.
- The registration proof and the topic identifier must also come out the
  same in the on-chain validator, which cannot be compiled here; they are
  pinned off chain only (contract requirements, WP39).

## Alternatives considered

- **The library's permissive `verify`.** It accepts keys of small order and
  signatures whose point has small order, which leaves room for two
  implementations to disagree on a crafted signature; a disagreement here
  severs a link.
- **ZIP-215 verification rules.** They are a consistent choice, made for
  batch verification, and accept non-canonical points. `verify_strict` is
  closer to what the ledger's own Ed25519 check does, which matters for the
  registration proof.
- **Refuse small-order keys in the verifier only**, and let any 32 bytes be
  a key. Then every reader of the registry, the gate and the wire would
  carry keys that can never verify, and one point would have several
  identities.
- **A typed `Ed25519PublicKey` in place of `PublicKey` in the core.** It
  cannot hold an invalid key, which is the property wanted, but the core,
  the strategies, both registries and the experiments are written over
  `PublicKey`, and the prototype's keys are not 32 bytes. The property is
  obtained at the edges: every constructor that takes outside bytes parses.
- **Raw 32-byte key files, or hex.** No checksum, and nothing that tells a
  secret from a public key.
- **The cardano-cli text envelope.** A JSON wrapper around CBOR for a key
  that never signs a transaction.
- **An encrypted keystore.** Out of version 1; a file with mode 0600 is the
  stated protection.
- **Create the secret file, then restrict its mode.** There is a moment at
  which the file exists with the default mode.
- **Write to a temporary file and rename it into place**, to make the
  content appear at once. Renaming replaces whatever is at the destination,
  which is the thing this code must never do; linking instead of renaming
  does not work on every file system. A partial file is refused by its
  checksum.
- **Bech32m.** The CIP names Bech32 (BIP-173), and Cardano's other
  human-facing identifiers use it.
- **Accept any padding, as the library does.** Sixteen texts per key, in a
  form whose purpose is to be compared by eye and pasted.
- **Fresh operating-system randomness for the selection secret at each
  start.** A node restarted within an epoch would pick a second set of
  peers and spend admissions on them.
- **Keep the operator's 64-bit selection seed (ADR 0040) in the CIP
  profile.** Low entropy, and one more secret to manage, where the node
  already holds one.
