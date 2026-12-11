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
- The narrowings of an epoch (a publisher removed after the cutoff) are by
  key bytes. A key listed again under another scheme after the cutoff keeps
  the snapshot's scheme until the next epoch.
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
