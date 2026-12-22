# ADR 0049: Two protocol profiles and the CIP encodings

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (written by work package WP04; also the record for WP02, WP03 and WP06)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 1, 3.2, 4, 18 and 19; `design/encodings-keys-profile.md` decisions D1 to D4, D7 and D8, sections 3.4 and 3.5
**Amends**: ADR 0001 (the minimum Rust version, 1.75 there, is 1.85; see "Minimum Rust version" below)

> **Proposed amendment (2026-12-22).** ADR 0075 (Proposed) would replace the CIP's bucket table by a numbered sizing profile with 12 picks, its own table and an admission budget for each row.

## Context

The node's core (`NodeState` and `apply`) was built as a prototype. It signs
with mock keys, encodes messages and handshakes in its own byte layouts with
no domain tags, names topics by strings, takes its epoch randomness as a
`u64`, and reduces its gate hash little-endian under four tags of its own.
The experiments framework drives that core directly, and its results are
byte-reproducible (ADR 0036): the prototype's preimages feed the sort keys
and the realised topologies, so changing one byte of them changes every
recorded result. ADR 0064 pins that output.

The CIP (`docs/cip/README.md` at the repository root) fixes other bytes. Its
section "Canonical encoding and domain separation" requires that
implementations construct every hashed or signed input identically:
"otherwise they can disagree about permitted links or topic identifiers, or
reject each other's signatures." It gives the message preimage and hash with
a test vector, the message's CBOR shape, the relay gate with its sorted pair
and big-endian reduction, the bucket table (Table 2), the small-topic rule
and the topic identifier derivation with a test vector. A reference
implementation has to produce exactly those bytes, and has to keep producing
the prototype's.

The crate had no CBOR codec, no BLAKE2b, no Ed25519 and no Bech32.

## Decision

**The node has two protocol profiles, selected when the state is built. The
CIP's bytes live in `src/cip/` as pure functions pinned by vectors, and every
domain tag is declared in one file.**

### Two profiles

- `Profile::Prototype` is what exists: mock signing, the prototype's own
  encodings and gate tags, a `u64` nonce. `NodeState::new` and `Node::new`
  keep their signatures and mean this profile. Its control flow and its
  bytes do not change; the experiments run on it.
- `Profile::Cip` is the reference implementation's profile: Ed25519 keys,
  32-byte topic identifiers, byte-string epoch randomness with an explicit
  epoch index, opaque payloads, and the encodings of `src/cip/`.
- One core serves both. Every byte construction and every profile-dependent
  rule in the core goes through the profile; a change to a handler is
  guarded by it. Exactly two configurations of the state are reachable (ADR
  0062 records the constructors).
- The shared types that make this possible keep the prototype's bytes by
  construction: a `TopicId` is a name or a 32-byte identifier, and a name's
  bytes are its UTF-8 as before; the epoch randomness is 1 to 64 bytes, and
  a prototype nonce is its eight little-endian bytes, written exactly where
  the nonce was written; `MessagePayload::Opaque` gets a payload tag of its
  own beside `Ping`.

This record is the decision for the whole of that seam. The types arrive in
WP02 (epoch context) and WP03 (`TopicId`, opaque payload), the encodings in
this package, the profile and the CIP strategies in WP06.

### The `cip` module

- `src/cip/` holds only functions from fixed-size arrays and byte slices to
  bytes, and Table 2. It imports nothing from the state, the message types,
  peers or topics. The adapter from core types to these functions is the
  profile (`src/profile.rs`, WP06). Each function is therefore a conformance
  target that is tested against a vector with no node, and that a second
  implementation can be compared with function by function.
- `cip::tags` is the only file that may declare a domain tag. It holds two
  blocks: protocol tags, which another implementation must reproduce, and
  the tags of this implementation and of its devnet. All tags of both
  blocks are declared from the start, those of later packages included, so
  that one test covers the final set: the tags are pairwise distinct and
  their length-prefixed forms are pairwise prefix-free. A tag may be a
  textual prefix of another (`pubsub/session/v1`, `pubsub/session/v1/key`)
  because a tag only ever enters a preimage behind its length prefix. A
  second test compares the declared set with the design's list, so a tag
  cannot be edited, added or dropped without failing a test.
- `cip::lp` is `LP(x)`: a four-byte big-endian length, then the bytes.
- `cip::message`: the signature input (`145 + |payload|` bytes), the message
  hash (SHA-256 of that input, signature excluded), and the message's CBOR
  form. Encoding is deterministic. Decoding is strict: at most 65,728 bytes
  of input; a definite-length array of exactly seven items; topic, publisher
  key and parent hash of exactly 32 bytes; a payload of at most 65,536
  bytes, checked before anything is copied; a signature of exactly 64 bytes;
  no trailing bytes; and the decoded value, encoded again, must equal the
  input. The last rule is what rejects non-shortest integers and lengths,
  which the CBOR library accepts. The decoder does not check that the
  publisher bytes are a curve point: authorisation rejects unknown keys and
  the verifier rejects invalid ones.
- `cip::gate`: the sorted-pair preimage under `pubsub/gate/relay/v1`, the
  draw (the first eight digest bytes, big-endian), and the predicate: the
  pair passes iff the bucket count is at most 1 or the draw is a multiple of
  it.
- `cip::table2`: Table 2 as a constant, and three functions of the topic
  population `N_T` (every active entry listing the topic, the evaluating
  node included). The bucket count is looked up, never configured: two nodes
  with different bucket counts refuse each other. Where the table turns the
  gate off, the effective admission budget is `max(C, N_T − 1)`, and a node
  with at most ten peers picks all of them. The pick count `k` and the
  budget `C` stay configured values.
- `cip::topic_id`: BLAKE2b with a 32-byte digest over
  `LP("pubsub/topic/v1") ‖ tx_id ‖ uint32be(index)` for the smallest
  ordinary spending input, in the CIP's order (transaction identifier bytes,
  then index).
- The link preimage, the registration proof and the key text forms belong to
  the same module and arrive with the keys (WP05, ADRs 0050 and 0051).

The pinned vectors are the CIP's own two (the message preimage with its
hash, the topic identifier) and the design's computed ones (the 186-byte
CBOR of the CIP's message, two gate vectors with their outcome at every
bucket count of Table 2). Each was recomputed for this package with an
independent script before it was written into a test.

The payload limit of 65,536 bytes is a limit of this implementation. The
CIP states none; the question is on the feedback list.

### Dependencies

| Crate | Version and features | Used for | Added in |
|---|---|---|---|
| `minicbor` | 0.25, `alloc` | the message's CBOR form; later the wire envelope, datums, the devnet log and persistence | WP04 |
| `blake2` | 0.10 | BLAKE2b-256 for the topic identifier; later the frame tag | WP04 |
| `hex` | 0.4 | hex text of byte strings: test vectors now; later topic identifiers, configuration and the control interface | WP04 |
| `ed25519-dalek` | 2, default features plus `zeroize` | Ed25519 signing and strict verification | WP05 |
| `bech32` | 0.11 | the Bech32 text forms of keys | WP05 |

- `minicbor` is a small codec without a data model of its own: the code
  states each item it reads and writes, which is what a strict decoder
  needs, and decoding borrows from the input, so nothing is allocated for
  bytes that have not been checked. The `alloc` feature gives the `Vec`
  writer; `std` and `derive` are not needed.
- `blake2` is the RustCrypto implementation, from the same family as the
  `sha2` crate already in use, and shares its `digest` dependency. The CIP
  prescribes BLAKE2b for the topic identifier because that is the ledger's
  hash.
- `hex` replaces nothing in the prototype. Until WP03 reads topic
  identifiers from hex, only tests call it; it is a normal dependency from
  now on because its later callers are in the library.
- `ed25519-dalek` and `bech32` are justified here, ahead of their use, so
  that the reason precedes the dependency: the first because the CIP's
  identity is a raw Ed25519 key and `verify_strict` gives the strict
  criteria the design fixes (ADR 0050); the second because the CIP displays
  an identity as Bech32 under the prefix `pubsub`.
- All are unconditional. The `cip` module is always compiled, so the plain
  test run covers it with no feature flag.

In `Cargo.lock` the three crates of this package add `subtle` (through the
`mac` feature of `digest`, which `blake2` turns on) and an entry for
`minicbor-derive`, an optional dependency of `minicbor` that is locked and
not compiled.

### Minimum Rust version: raised to 1.85

The crate declared `rust-version = "1.75"` (ADR 0001: the first version with
`async fn` in traits). The design asks this package to check that the crate
still builds with 1.75 and to raise the minimum by ADR if it does not
(`DESIGN.md` section 21, item 9). It does not, for two separate reasons, and
**the declared minimum is now 1.85**, the lowest version that builds the
committed `Cargo.lock`.

Only the current stable toolchain is installed where the package was built,
and none is to be added (`specs/018-cip-reference-node/analysis.md`, U1), so
**no build with an older toolchain was made**. What follows was read from
the published sources of the crates and of Cargo (the `cargo` crate at
0.76.0, 0.77.0 and 0.78.0, the Cargo of Rust 1.75, 1.76 and 1.77).

1. **The dependency this package adds needs Cargo 1.77.** The build script
   of `minicbor` 0.25.1 prints `cargo::rustc-check-cfg=cfg(atomic64,
   atomic32)` on every target and `cargo::rustc-cfg=atomic64` on 64-bit
   targets, x86-64 and AArch64 among them. Cargo 1.75 and 1.76 stop the
   build at any build-script line that begins `cargo::` ("unsupported
   output in build script … a `cargo::key=value` build directive which is
   reserved for future use"; `src/cargo/core/compiler/custom_build.rs`, the
   same file in both). Cargo 1.77 is the first to accept the form; the
   `rustc-check-cfg` instruction, not yet stable there, it passes over
   without a warning. The `minicbor` releases 0.24.3, 0.24.4, 0.25.0,
   0.25.1 and 0.26.0 all print this form; 0.24.2 prints `cargo:`.
2. **The committed lock file needs 1.85, and did before this feature.**
   `Cargo.lock` holds six releases in the node's build that declare
   `rust-version = "1.85"` and edition 2024: `clap` 4.6.1, `clap_builder`
   4.6.0, `clap_derive` 4.6.1, `clap_lex` 1.1.0, `indexmap` 2.14.0 (through
   `toml`) and `hashbrown` 0.17.1 (through `indexmap`); the test build adds
   `proptest` 1.11.0 and `getrandom` 0.4.2 (through `tempfile`). These
   entries have not changed since the lock file's commit of 2026-07-20,
   before this feature began. A Cargo older than 1.85 cannot read an
   edition 2024 manifest, and Cargo refuses to compile a dependency whose
   declared minimum is above the toolchain. So `cargo build --locked`, which
   is what the gates and CI run, already failed with 1.75: the declared
   minimum was not true of the lock file this package started from.

The manifest's requirements alone (`clap = "4"`, `toml = "0.8"`,
`proptest = "1"`) admit older releases, so a lock file resolved for an old
toolchain could build with 1.77, the floor that `minicbor` sets. The
declared minimum is nevertheless the lock file's, because the locked build
is the one that is tested: a minimum of 1.77 would replace one number that
build cannot meet with another.

What 1.85 rests on:

- Of the packages `Cargo.lock` gives the build on Linux, macOS and Windows
  (81 beside the crate itself; 102 with the tests), the highest declared
  `rust-version` is 1.85. No one platform builds all of them: `cargo tree`
  on the lock file, with all features, gives 77 (98 with the tests) for
  Linux, 77 (97) for macOS and 78 (97) for Windows, on x86-64 and on
  AArch64 alike. The entries that declare 1.87 are built for WebAssembly
  targets only. 19 of the 81 (26 of the 102) declare no minimum, the same
  ones on every platform, the three crates of this package among them:

  | Crate, locked version | Declared `rust-version` | Stated elsewhere |
  |---|---|---|
  | `minicbor` 0.25.1 | none | nothing |
  | `blake2` 0.10.6 | none | README: 1.41 |
  | `hex` 0.4.3 | none | nothing |
  | `subtle` 2.6.1 (transitive) | none | README: 1.41 |

- Clippy's `incompatible_msrv` lint, which reports any use of a standard
  library item newer than the declared minimum, runs on this crate in the
  lint gate, now against 1.85. On a scratch copy of each of `minicbor`
  (feature `alloc`), `blake2` and `hex` it was run against 1.75 and
  reported nothing. The lint looks at library items, not at language
  features.
- Not made: a build with a 1.85 toolchain. CI builds with the current
  stable toolchain only; whether it should also build with the minimum is
  the owner's call (U1).

What the raise changes:

- Clippy applies the lints it holds back below a given Rust version. One
  fired: `Option::map_or(true, f)` in `src/experiments/metrics.rs` is now
  written `Option::is_none_or(f)`, which is the same function (stable since
  1.82). The pin test (ADR 0064) passes with its recorded digests. The plan
  gives this package as "EXP: new module only", and this line is the one
  exception: with the old form the lint gate fails
  (`clippy::unnecessary_map_or`), and the other ways to pass it either
  change the same file (an `allow` at the line) or weaken the gate for the
  whole crate (the lint switched off, or clippy told an older minimum than
  the manifest declares).
- Code written on another branch while the minimum was 1.75 can pass the
  lint gate there and fail it once merged with this change, on a lint of
  the same kind. The answer at the merge is the form clippy names, not a
  lower minimum.
- The design still names 1.75 and is left as written, because the files
  under `specs/018-cip-reference-node/design/` are kept byte-identical to
  the documents they were copied from (`analysis.md`, pass 2). The places
  are `DESIGN.md` section 18 (its last paragraph) and section 21, item 9;
  the WP04 and WP20 sections of `PLAN.md`, which `tasks.md` carries word
  for word in T018 and T075; appendix A, section 5.4; and appendix E, E9,
  whose argument holds with 1.85 as well (it rejects a function that is
  stable since 1.89). Read 1.85 in each. Item 9 of section 21 is on the
  owner's list, and its rule ("raise it by ADR if not") has now been used:
  the next revision of the design should say 1.85.
- `ed25519-dalek` 2.2.0, the release `"2"` resolves to today and the one
  WP05 adds, declares `rust-version = "1.81"`; 2.1.1 declares 1.60. Both
  are within the new minimum, so WP05 has nothing to hold back. `bech32`
  0.11.1 declares none and its README states 1.48.
- A lower minimum remains possible and is the owner's to choose: it means
  holding the lock file at older releases of the eight crates above, and
  either 1.77 as the floor or `minicbor` held at `=0.24.2`.

### Where the design documents differ, and what was built

No byte, layout, limit or rule of the design was changed, and every vector
it gives was reproduced. The design is `DESIGN.md` with appendix A beside
it; the two differ in five places that touch this package, and `DESIGN.md`
wins:

- `minicbor` is built with the `alloc` feature (`DESIGN.md` section 18), not
  with `std` (appendix A, section 3.1).
- The tests are unit tests inside the files of `src/cip/`. Appendix A
  (section 5.3) puts the vectors in `tests/cip_vectors.rs`; that file is in
  neither the file list of `DESIGN.md` nor the plan's list for this package.
  Every function under test is public, so the vectors can be moved behind
  the public interface without changing them.
- `cip::table2::CANDIDATE_PICK_COUNT` is kept from appendix A (section
  3.4), which `DESIGN.md` (section 4.5) does not repeat. It is the pick
  count Table 2 was sized for and nothing reads it: the node's pick count
  is configured.
- `cip/mod.rs` declares the modules and re-exports nothing (appendix A,
  section 3.1, says "re-exports" without naming any). The functions are
  named for their module (`message::preimage`, `gate::preimage`), so a flat
  re-export would only fit the types, and no caller needs one yet.
- `cip::tags` has no `LINK_V2_DRAFT`. Appendix A (section 3.4) declares
  that tag (`pubsub/link/v2`, test builds only) for a test-only preimage of
  the CIP's draft link handshake, which pins how version 3 differs from it;
  the tag list of `DESIGN.md` (section 4.1) has twenty tags and not this
  one, and the test `the_declared_set_is_the_design_set` fails on a
  twenty-first. If WP05 keeps the draft preimage as a comparison vector,
  it declares the tag in `cip::tags` under `#[cfg(test)]` and adds it to
  that test's list in the same commit, with the reason recorded in ADR
  0051; it does not write the tag's bytes anywhere else.

Two things were added to what the design lists. The topic identifier has a
second pinned vector (transaction identifier `00 01 … 1f`, index
`0x01020304`), computed independently, because in the CIP's vector the index
is zero and so says nothing about its byte order. The tags are declared
through a small macro that also produces the list the tests iterate, so that
a tag added to the file cannot be left out of the distinctness checks.

## Consequences

- The experiments' output is unaffected by this package. It adds a module
  nothing in the prototype profile calls, and the one line it changes in
  their source (`src/experiments/metrics.rs`, see "Minimum Rust version")
  is the same function under its newer name. The pin test (ADR 0064)
  passes with its recorded digests.
- A change to any CIP byte fails a vector test, and the vectors are the
  interoperability contract until a second implementation exists.
- The tests of the message, the gate, the table and the topic identifier
  were written first and seen to fail against bodies that return nothing.
  The length prefix and the tags, a three-line function and constants, were
  written with their tests. After the code was written, 37 single changes
  were made to it, one at a time (a byte order, a missing length prefix,
  the key order in the gate, each rule of the strict decoder, the band edge
  rule, the choice of the seeding input, an edited or duplicated tag, and so
  on). Thirty-six fail a test. One of those passed at first: with an
  indefinite-length array accepted, another rule of the decoder still
  refused the test's input, so the test was given the input that only the
  array rule refuses.
  The change that fails no test is not a defect: dropping "the gate is off"
  from the pick-count rule changes no result, because with this table the
  gate is off for every topic of at most eleven registrations. The
  condition stays because the CIP states the rule that way.
- The review of the package found two of the message properties too weak,
  and both were rewritten. "The hash ignores the signature" compared a
  value with itself; it now encodes one message under two signatures,
  decodes both and compares each hash with SHA-256 of the signature input
  laid out by hand. "Arbitrary bytes never panic" drew uniform bytes, which
  are refused at the array head 255 times in 256; it now draws five kinds
  of input, four of them built from a valid encoding. Twelve further single
  changes (a panic at seven places in the decoder, from the array head to
  the comparison with its own encoding; a non-deterministic encoding
  accepted; a signature byte taken into a signed field, three ways; a
  little-endian sequence) each fail the rewritten property they were aimed
  at. A thirteenth passes the hash property: a signature bit that
  `fields()` XORs into the timestamp cancels between encoding and decoding.
  It fails ten other tests of the file, the comparison with the reference
  encoder among them.
- The bucket table is code. A change to Table 2 in the CIP is a change to
  `cip::table2::BANDS` and to the test that writes the table out a second
  time, in one commit, and is a protocol change: nodes with different
  tables refuse each other's links.
- A new domain tag is declared in `cip::tags` or nowhere, and its addition
  fails the test that compares the declared set with the design's list
  until that list is changed with it.
- `cip::lp::lp_into` panics for a field longer than `u32::MAX` bytes. No
  caller can reach that: every field is a tag, a fixed-size key or
  identifier, the epoch randomness, or a payload bounded at decoding.
  `cip::message::encode_cbor` unwraps the result of writing into a `Vec`,
  which cannot fail. Nothing else in the module can panic.
- Three tags (`SELECTION_SECRET_V1`, `SELECTION_DRAW_V1`,
  `CATCHUP_OFFSET_V1`) are private to the crate and have no caller yet;
  each carries a `dead_code` allowance that the package adding its first
  caller removes.
- The strict decoder encodes every message it accepts a second time. The
  input is at most 65,728 bytes, so the cost is bounded, and it buys one
  rule ("the bytes are the deterministic encoding of what they decode to")
  in place of a list of forms to refuse.

## Alternatives considered

- **Replace the prototype's encodings with the CIP's.** Every recorded
  experiment result would change, because the mock preimages, the gate tags
  and the little-endian reduction feed the sort keys and the topologies.
- **A core generic over the profile's types**, so that a named topic could
  not reach a CIP encoder at all. It rewrites the signature of every
  strategy trait, the view, the link keys, both registries, the events, the
  messages and the whole experiments module for a property that is obtained
  at the edges instead, and it puts every line of the driver at risk.
- **A trait object for the encodings.** Two profiles are known and no third
  is on the roadmap; an enum match is exhaustive and costs nothing per gate
  evaluation.
- **Methods on the message and handshake types** in place of a `cip`
  module. It mixes the two profiles' bytes in one `impl` and invites a
  silent edit of the prototype's.
- **The bucket count as an operator setting, or read from the chain.** Two
  nodes with different settings refuse each other; the CIP has nodes look
  the value up locally from the agreed table and leaves an on-chain record
  open.
- **A list of non-canonical CBOR forms to refuse**, in place of encoding
  again and comparing. The list has to be complete to be correct, and the
  CBOR library accepts forms (non-shortest integers and lengths) that are
  easy to leave out of it.
- **A CBOR library with a data model (`ciborium`, `serde_cbor`)**. Decoding
  into a value tree allocates before the limits are checked and hides the
  wire form the strict rules are about.
- **Hand-written hex and BLAKE2b.** Both are a few dozen lines, and both are
  where a transcription error produces an identifier that no other
  implementation derives.
- **Raise the minimum Rust version to 1.77 only**, the floor the new
  dependency sets. The committed lock file does not build below 1.85, so
  the declared minimum would still not be true of the build the gates make.
- **Hold `minicbor` at `=0.24.2`**, the last release whose build script
  Cargo 1.75 accepts. It departs from the design's dependency list to keep
  a minimum that the lock file has not met since before this feature.
