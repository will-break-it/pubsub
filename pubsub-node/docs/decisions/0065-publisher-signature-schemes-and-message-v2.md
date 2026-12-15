# ADR 0065: Publisher signature schemes and message version 2

**Status**: Accepted (in part: WP40 builds the registry's half; WP41 and WP42 add the message and the scheme)
**Date**: 2026-12-11
**Feature**: 018-cip-reference-node (work packages WP40, WP41, WP42)
**Source**: `specs/018-cip-reference-node/design/post-quantum-frozen.md` (appendix F) sections F.1, F.2 and F.3; CIP-0206 as read at commit `348bf84cfbf3814d8021abcb8d8e942e6a95b9f8` of the CIPs repository (status Proposed); `specs/018-cip-reference-node/deviations.md`, WP40

## Context

Every key in the CIP profile is an Ed25519 key: node identities, session
keys and the publishers of a topic. A topic whose messages have to stay
trustworthy for longer than Ed25519 is expected to (alerts, governance)
needs a publisher whose signatures a quantum computer cannot forge.
CIP-0206 proposes how Cardano names post-quantum keys and signatures: an
envelope of a version byte, a 16-bit algorithm identifier (`algId`), a kind
(public key or signature) and the body, with SLH-DSA-SHA2-128s as
`algId` 4 (32-byte public keys, 7,856-byte signatures, pure SLH-DSA with
an empty context).

Which scheme a publisher signs with has to come from somewhere every node
reads alike, and both schemes have 32-byte public keys: key bytes alone do
not say which scheme they belong to.

## Decision

1. **A publisher key has a scheme, and the registry states it.**
   `SignatureScheme` (`src/crypto/scheme.rs`) is Ed25519 or
   SLH-DSA-SHA2-128s, each with its identifier, key length, signature length
   and message version. A restricted topic's publisher list is a list of
   entries `Constr 0 [alg_id, key]`: `alg_id` 4 is CIP-0206's identifier for
   SLH-DSA-SHA2-128s; 0 is this implementation's for Ed25519.
2. **The reader keeps the list as written and reads the publishers out of
   it.** The datum's decoder keeps every entry, so a datum decoded and
   encoded again is the same bytes. An entry whose identifier is no scheme
   the node has, or whose key is not of its scheme's length, is skipped and
   the rest stands; the publisher it would have named is not authorised.
   Of entries with the same key bytes, under any schemes, the first the
   node can use names the publisher (rule T7). An entry that is not of the
   entry's shape, the bare 32-byte key of before among them, makes the
   datum malformed.
3. **The snapshot carries each publisher's scheme, and its digest covers
   it.** `TopicRecord::schemes` holds the publishers that are not Ed25519;
   every other key is Ed25519, which is what every node identity and every
   publisher of an open topic and of the prototype profile is. The
   prototype's `PublicationPolicy` is not changed. The snapshot digest's
   layout writes `alg_id` (16 bits) before each publisher key, under the
   new tag `pubsub/snapshot/v2`.
4. **Message version 2 and the SLH-DSA scheme** follow in WP41 and WP42
   (appendix F, F.3 and F.4): Ed25519 publishers send version 1 messages
   unchanged; SLH-DSA publishers send version 2 under `pubsub/message/v2`
   with the scheme in the signed bytes; one signature per message; SLH-DSA
   behind the `pq-signatures` feature and checked against the CIP-0206 and
   NIST vectors. Node identity and sessions are unchanged.

## Consequences

- A listed SLH-DSA key is known to every node after WP40 and changes the
  snapshot's digest, but nothing can be sent under it until WP41.
- A node that does not know a scheme a list names fails closed for that
  publisher alone; the topic and its other publishers are unaffected.
- The bare-key list of before is no longer read. There is no deployment
  that holds one; the devnet tooling and every fixture write the new form.
- Every recorded snapshot digest changed with the layout and was recorded
  again. The experiments pin is not a snapshot digest and did not move.
- The narrowings of an epoch (a publisher removed after the cutoff) record
  the schemes each confirmed state lists its keys under. A key listed again
  under another scheme after the cutoff is refused until the next epoch: a
  change of scheme is a revocation and a grant, and the grant waits for the
  next snapshot (`deviations.md`, W40-4; this item said before that the key
  kept the snapshot's scheme, which is not what was built).
- No validator can check an SLH-DSA key until the network has the builtins
  CIP-0206 proposes, so the list is the owner's statement and nothing
  proves possession (`docs/contract-requirements.md`, T7 and the note after
  it).

## Alternatives rejected

- **A second field for post-quantum publishers beside the key list.** Two
  forms to read, and a contract requirement for each; the layouts are not
  final and no deployment exists.
- **Refusing the whole datum for an entry the node cannot read.** One
  unknown entry would silence the topic for the nodes that do not know its
  scheme, and only for them.
- **Ed25519 with no identifier, inferred from an absent tag.** Every entry
  then has two forms and decode-then-encode is no longer the identity.
- **A CIP-0206 envelope as the key field.** The envelope carries a version
  and a kind that the list has no use for, and CIP-0206 gives Ed25519 no
  identifier to put in it.

## As built by WP40

- CIP-0206, at the commit above, **reserves identifier 0** ("never valid")
  rather than leaving it unassigned, as appendix F assumed (decision F-D1).
  The list keeps 0 for Ed25519, because the list is not a CIP-0206 object:
  an Ed25519 key is never written as a CIP-0206 envelope by this
  implementation, and CIP-0206's own parser would refuse one. This is
  recorded as feedback to the CIP (deviation W40-1).
- `SignatureScheme::from_alg_id` takes the datum's 64-bit integer: an
  identifier beyond 16 bits is unknown, not an error. An `alg_id` that is
  not an integer in `0 ..= 2^64 − 1` makes the datum malformed, like every
  other integer field (W40-2).
- `TopicRecord::schemes` holds the non-Ed25519 publishers only, and
  `TopicRecord::scheme_of` gives Ed25519 for any other key (W40-3).

## As built by WP41

- Version 2 messages are built, decoded, relayed, stored and recovered
  (`src/cip/message_v2.rs`); the decoder tells the versions apart by the
  array's length, and every version 1 vector is unchanged.
- `MAX_ENCODED_LEN_V2` is 73,522 bytes and every bound derived from the
  encoded length is stated in it. A version 1-shaped input between the two
  bounds is now refused for its payload rather than as malformed (W41-2).
- The store charges a signature's length beyond 64 bytes
  (`payload + 256 + (signature − 64)`), so the least stream budget is
  147,168 bytes; a range is asked for once the stream has room for the
  largest message of its publisher's scheme (W41-3).
- The local interface's request line is 160,000 bytes (W41-4), and a range
  request names any 32-byte publisher (W41-5).
- The path's new drops (`VersionNotAllowed`, `SchemeMismatch`,
  `SchemeNotBuilt`) are all plain drops, reached before any verifier is
  asked; only a bad signature under the listed scheme severs a link or
  counts as forged on recovery (W41-6).
- `SchemeVerifiers` and `State::install_verifier` are the seam; the
  runtime installs no SLH-DSA verifier yet and local publication signs
  Ed25519 only, both WP42's (W41-7). An application's message event does
  not yet state the scheme (W41-8).

## As built by WP42

**The dependency.** SLH-DSA-SHA2-128s is the `fips205` crate, pinned at
`=0.5.0` with its `slh-dsa-sha2-128s` feature only, behind the cargo
feature `pq-signatures` (off by default).

| | |
| --- | --- |
| Crate | `fips205` 0.5.0, by Integrity Chain (`github.com/integritychain/fips205`) |
| Licence | MIT OR Apache-2.0 |
| Minimum Rust | 1.85, the crate's own |
| Audit | none stated by the crate; treated as unaudited |
| New lock entries | `fips205`, `sha3`, `keccak`; `rand_core` 0.6 and `sha2` 0.10 were the crate's already |

RustCrypto's `slh-dsa` 0.2.0 was the alternative: its README says it has
never been independently audited, it needs Rust 1.87, and it would have
brought `rand_core` 0.10 and `sha2` 0.11 beside the versions in use.

The acceptance test is NIST's ACVP known answers for FIPS 205 (keyGen,
sigGen, sigVer of the parameter set, external interface, pure), fetched
from `usnistgov/ACVP-Server` at `c719d09b`, and CIP-0206's vectors at
`348bf84c` (`tests/vectors/slh-dsa/`, `tests/slh_dsa_vectors.rs`). Neither
is generated by the crate.

**The signing choices.** Pure SLH-DSA (the message itself, not a digest)
with an empty context string, and the deterministic variant: one key signs
one message to one signature, as CIP-0206's vectors are made, and no
random source is needed to sign. The secret is the FIPS 205 private key,
64 bytes; reading one recomputes `PK.root` and refuses a secret whose
stored root does not match. The crate's key type wipes itself; the node's
wrapper keeps the bytes it hands out in `Zeroizing`, though the crate's
`try_from_bytes` takes the array by value and leaves a stack copy that is
not wiped (accepted).

The dev profile builds `fips205` and `sha2` at `opt-level = 3`: unoptimised,
one signature takes about nine seconds and the tests that sign would take
minutes. Optimised, a key takes about 35 ms, a signature 0.28 s and a
verification 0.3 ms on the machine of the build.

**Keys.**

- A secret key file of another scheme is one line, the scheme's name and
  the secret's hexadecimal digits: `slh-dsa-sha2-128s <128 digits>`, mode
  0600. A line without a scheme's name is an Ed25519 `pubsub_sk1…`, so
  every existing file reads as before; `ed25519 …` is refused as needless.
  The node's own key is Ed25519 always; an SLH-DSA key can only be a
  `[[publisher]]` key.
- The text form of a key that has no Bech32 form is its CIP-0206 object in
  hexadecimal: `01 ‖ algId (big-endian u16) ‖ 01 ‖ key`, 72 digits for
  this scheme, starting `01000401`. `key show`, `ctl --publisher` and the
  devnet's `set-policy --publisher` read both forms.
- `key generate --scheme slh-dsa-sha2-128s` makes one; `key
  registration-proof` refuses one.

**The node.**

- The runtime installs the verifier of every scheme the build has
  (`crypto::built_scheme_verifiers`). A node refuses to start with a
  publisher key of a scheme it cannot verify, with a key of the wrong
  length for its scheme, or with a signer whose probe signature (over the
  tag `pubsub-node/signer-probe/v1`, made on a blocking thread) does not
  verify under its key.
- A local publication under an SLH-DSA key is checked and numbered on the
  core, signed on a blocking thread, and published when its signature
  comes back; the core keeps the message and the shell hands back the
  signature alone. A second publication on the stream waits for the first.
- The number is read again when the signature comes back, not reserved
  (W42-1): if a message of the stream was accepted meanwhile, the
  publication is checked again, numbered after it and signed again; if the
  stream can no longer be continued, it is refused. The node never
  publishes a second message at a position of its own stream. Re-signing is
  sound because SLH-DSA is stateless; a stateful scheme would need a real
  reservation.
- A signer that fails is answered `signing_failed`, and the number goes to
  the next publication. A publication still signing at shutdown is answered
  `node_stopped`. Ed25519 publications are signed on the core as before.
- A node logs once for each topic it is a member of that lists a key under
  a scheme it cannot verify (`scheme_not_built`).
- The application's message event states the message's `scheme`.

**The devnet.** `devnet init --publisher alias=i:slh-dsa-sha2-128s` makes
an SLH-DSA publisher key from the devnet's seed; a topic takes at most one
key of each scheme.

**The minimum toolchain.** The crate declares Rust 1.85 and had not built
there since WP23; it does now, with and without the feature, and CI checks
it, and runs clippy and the tests without the feature (W42-11).

Deviations W42-1 to W42-14; analysis addenda 74 and 75.
