# Feedback to CIP-0201 from the reference node

This document is for the authors of CIP-0201. It lists the gaps and ambiguities that building the
reference node found in the CIP text in this repository (`docs/cip/README.md`; line numbers are
cited as `l.NNN`), with what the node does about each and what the CIP should say or decide. Each
"As built" paragraph describes what the reference node does in the code as it stands, which in some
places differs from the design it was built from; those places cite the deviation record
(`specs/018-cip-reference-node/deviations.md`, entries `Wnn-k`), the review findings
(`analysis.md`, `Fnnn`) and the decision records (`docs/decisions/`, ADR 0049 to 0068).

Items 1 to 35 follow the list of DESIGN section 20 in its order. Items 36 to 45 were found later.
Items 46 to 49 come from the readiness review of 2026-12-22 and rest on Proposed records (ADR 0074 to
0078); nothing in them is built.
The last section lists the decisions that are still open.

## Items from the design

### 1. The link preimage binds neither recipient nor deployment

**Gap.** The `pubsub/link/v2` preimage covers emitter, action, topic and epoch (l.388). The CIP
says it must not be used as a deployment handshake because recipient and deployment are not bound,
and leaves the binding open (l.382-392).

**As built.** Preimage version 3 under the tag `pubsub/link/v3`: `LP(tag) ‖ LP(deployment) ‖
LP(emitter) ‖ LP(recipient) ‖ action ‖ LP(topic) ‖ be64(epoch)`, 167 bytes. Recipient and
deployment are not transmitted; the verifier builds the input with its own key and deployment
(`src/cip/link.rs`; ADR 0051). The receiver also requires the emitter to be the authenticated
session peer.

**Feedback.** Adopt a completed preimage and reserve its version. Say which layer is normative for
the binding: the preimage, the session, or both. The deployment identifier in it needs a definition
(item 36 and l.641).

### 2. Link action byte values

**Gap.** `action` is "one byte" (l.390); its values are not given.

**As built.** 0 Request, 1 Accepted, 2 Terminated, 3 Rejected (`src/cip/link.rs`, ADR 0051). Any
other value is malformed.

**Feedback.** Fix the four values in the CIP.

### 3. The link message has no wire form

**Gap.** Only the published message has CDDL (l.427-436). Which fields of a handshake message
travel is undefined.

**As built.** `link_control = [emitter, action, topic, epoch, signature]`: a 32-byte key, a byte
0 to 3, a 32-byte topic, an unsigned epoch index and a 64-byte signature, carried as kind 1 of the
wire envelope (`src/wire/mod.rs`; ADR 0055).

**Feedback.** Give the handshake message a CDDL, and say whether recipient and deployment travel
or are implicit as here.

### 4. The encoding of `op` in the registration proof

**Gap.** The proof signs `LP(op)`, the operator's payment credential (l.534). The schema gives
`credential = $hash28` (l.1612), which drops the key-hash or script-hash distinction that l.538
needs.

**As built.** `op` is the raw 28-byte hash with no discriminator. The preimage is
`LP("pubsub/register/v1") ‖ LP(node key) ‖ LP(op)`, 90 bytes (`src/cip/registration.rs`, ADR
0050). The datum carries the credential with its kind (`C0 [B28]` key, `C1 [B28]` script) and the
proof as a 64-byte field.

**Feedback.** Say "28 bytes, no discriminator", or add one byte for the kind. Say where the proof is
carried; the node datum has no field for it (l.1562-1569).

### 5. Registry and parameter datum layouts

**Gap.** The registry CDDL uses plain arrays for sum types, `null` and `text` (l.1531-1622), which
an inline Plutus datum cannot hold. The validator implementation is left to the deployment (l.493).

**As built.** The Plutus Data layouts in `src/chain/datum.rs`, proposed to the contracts in
`docs/contract-requirements.md`. They add a `proof` field, the beacon descriptor, the cutoff margin,
`min_notice`, the deposit and the withdrawal delay. One change since DESIGN 11.2: a restricted
topic's list holds entries `C0 [alg_id, key]` rather than bare keys, and the snapshot digest moved
to `pubsub/snapshot/v2` to cover each key's scheme (ADR 0065; W40-3, W40-5).

**Feedback.** Specify the datum layouts as Plutus Data, or state that they are the deployment's and
which fields every reader depends on.

### 6. Transport, session authentication and framing

**Gap.** "The framing and session layer remain open" (l.392).

**As built.** TCP. A three-message handshake in which each side signs, under `pubsub/session/v1`,
the deployment, both identities and two ephemeral X25519 keys. Each direction then has a derived
key, and every frame carries a 16-byte keyed BLAKE2b tag over an implicit sequence number. Frames
are not encrypted in session version 1 (ADR 0056, ADR 0057).

**Feedback.** Adopt a session specification, or state the properties any session must have: mutual
authentication of node identity keys, deployment binding, and per-frame integrity with replay
protection. Say whether link traffic needs confidentiality.

### 7. Envelope, message kinds and unknown kinds

**Gap.** Nothing tells a receiver whether bytes are a message, a link action or a recovery
exchange. Wire encodings are an activation requirement (l.1163).

**As built.** One deterministic CBOR item `[kind, body]`. Kind 0 is the CIP `message`, 1 the link
message, 2 to 5 the recovery bodies. An unknown kind is skipped, so kinds can be added; the body of
an existing kind never changes (`src/wire/mod.rs`, ADR 0055). Decoding is strict: anything but the
shortest form is refused.

**Feedback.** Define an envelope with a kind discriminator and the rule for unknown kinds, and say
whether CBOR must be in deterministic form on the wire.

### 8. Recovery formats and size limits

**Gap.** Request and response formats, completeness, pagination, retry timing and resource limits
are left to activation (l.469, l.477, l.1164).

**As built.** Four bodies: catch-up request and response, range request and response (kinds 2 to
5). A range is at most 64 positions; a catch-up page holds at most 64 publishers; a response is at
most 262,144 bytes; a node looks at no more than 256 streams for one page (W32-6). A range response
attaches the conflicting sibling of a message it returns (ADR 0059).

**Feedback.** Specify the exchanges with their limits, statuses (complete, partial, empty, busy) and
pagination.

### 9. Maximum payload size

**Gap.** "Payload-size and publication-rate limits remain to be defined" (l.831). A node with a
smaller limit than its peers cuts larger messages out of everything it forwards.

**As built.** 65,536 bytes of payload, a constant of the implementation (`MAX_PAYLOAD_LEN`). Session
frames carry at most 1 MiB. The largest encoded message is 65,728 bytes for version 1 and 73,522
bytes for version 2 (W41-2).

**Feedback.** Make the payload limit a protocol constant or a field of the parameter output (or of
the topic entry), and say what a node does with a larger message.

### 10. Deriving η from the ledger nonce

**Gap.** The CIP says the ledger's per-epoch nonce "forces five days" (l.677) and gives the cutoff
no formula (l.743). It does not say how η is derived, when a chain-derived value counts as
determined, or how several dissemination epochs share one ledger epoch.

**As built.** `η = SHA-256(LP("pubsub/beacon/ledger-nonce/v1") ‖ LP(deployment) ‖ LP(η_L) ‖
be64(e))`, with `η_L` the nonce of the ledger epoch containing the epoch's start. The fixing slot
is one stabilisation window before that ledger epoch begins; the cutoff is a margin before it
(`src/epoch/beacon.rs`, ADR 0053).

**Feedback.** Say that derivation by hash with the epoch index is allowed, which lifts the five-day
floor. State whether it matters that a whole ledger epoch of topologies is then public in advance.
Define "determined" for chain-derived sources.

### 11. When the chain source is unreachable

**Gap.** A node that cannot read the parameter output must not take part and must not carry a value
forward (l.645). The CIP does not separate an unreadable output from an unreachable source, and
leaves halts open (l.680, l.1130, l.1170).

**As built.** Three policies (`epoch.degraded_policy`). `hold`, the default, keeps the ended epoch's
links for `max_hold_epochs` (default 1) epoch lengths, counted from the end slot, then stops
(ADR 0052; W15-1). `stop` stops at the end slot. `freeze`, opt-in and outside the CIP, holds and
then runs frozen epochs (ADR 0066; items 42 and 43). A parameter output reported unreadable drops
the prepared epochs from that one on (W15-6).

**Feedback.** Say whether a node may hold the last topology for a bounded time, and for how long.
Specify the halt behaviour l.1170 asks for.

### 12. Counting admissions

**Gap.** "Counted as granted and not restored" (l.340-345) does not say whether an admission is
per grant or per peer.

**As built.** An admission is a distinct peer admitted on a topic in an epoch. A peer that requests,
terminates and requests again spends one admission once. Crossings, the node's own selections and
re-requests for a held link spend nothing (`src/state/link.rs`, ADR 0051). A lost session keeps the
admission and the selection (W21-3).

**Feedback.** State that the budget counts distinct peers per topic per epoch.

### 13. A publisher revoked and re-added within one epoch

**Gap.** Grants wait for a snapshot (l.588) and revocation takes effect at the tip (l.589). If a key
is removed and listed again in the same epoch, the snapshot still authorises it.

**As built.** Narrowing is sticky: a key removed at the tip stays refused until the next snapshot.
Tip views are folded into the epoch's narrowings topic by topic, so a later view cannot restore a
key (W15-3). A key listed again under another signature scheme is treated as a revocation and a
grant (W40-4).

**Feedback.** State that a revocation holds until the next snapshot, even if the key is listed
again.

### 14. Cached messages of a revoked publisher or an ended topic

**Gap.** Revoked keys' messages are rejected (l.473), retention is a MUST (l.483), and recovery
after topic termination is left open (l.613). Whether such messages are kept and served is not said.

**As built.** Bodies are kept for the retention window; nothing is purged on revocation or topic
end. Gaps of a revoked publisher are parked and not asked for. A range request for such a stream is
answered as if nothing were held (W31-6, W32-6). The tracks of an ended topic stay until their
messages would have expired, so a topic subscribed again knows what it accepted (W31-6, F141).

**Feedback.** Say whether a node keeps, serves or forwards messages of a revoked key or an ended
topic, and specify recovery after termination.

### 15. Late delivery with finite memory

**Gap.** A missing message that arrives later must be delivered (l.477), and delivery continues past
gaps (l.455). A node that tracks every missing position forever needs unbounded memory.

**As built.** Per stream, by default (`[recovery]`), the 1,024 positions below the first message
seen are recoverable. At most 64 missing ranges are tracked; beyond that the lowest is given up.
Given-up ranges are remembered, at most 64; a position that is forgotten is treated as settled and
its message refused. A message strictly inside a missing range of a stream at its limit is refused
(`GapLimit`) and the position stays missing (W31-5, F152). Item 37 describes what a peer can do with
this.

**Feedback.** Either bound what a node must track per stream, or state that the obligation is
unbounded. Say which gives way when the two meet.

### 16. How long equivocation evidence is kept

**Gap.** The two-message ceiling (l.461) has no time bound, and the lifetime of equivocation
metadata after eviction is open (l.487, l.1165).

**As built.** The pair of hashes for a position is kept while either body would be retained, for
at most 16 positions per stream, and until the floor passes it (W31-3, F147). After that a third
content is refused as settled and a later second content is not detected. Evidence is written to a
log capped at 16 MiB with one rotation.

**Feedback.** State the period over which the ceiling applies, and how long evidence must be kept.

### 17. "Unrecoverable" is a report, not a fact

**Gap.** An empty answer is not proof that nothing was missed (l.469), yet the CIP asks that a range
be reported "currently unrecoverable" (l.477), which reads as a fact about the message.

**As built.** The `gap_unrecoverable` notification carries a reason (`no_peer_had_it`, `no_peers`,
`publisher_not_acceptable` and others) and `given_up`, which says whether the node will ask again
(`docs/local-interface.md`).

**Feedback.** Word the report as the outcome of an attempt, with a reason, and separate "will try
again" from "stopped asking".

### 18. Where operator authorisation is checked

**Gap.** The registration rules must enforce operator authorisation (l.532, l.538, l.701). Creating
an output at the registry script runs no validator, so the check cannot be a spending validator's.

**As built.** The reader checks it when an entry's lineage is created: the operator must be a
verification key whose hash is among the transaction's required signers. A script operator makes no
entry (`src/chain/index.rs`, ADR 0054). The indexer endpoints that supply required signers are not
yet verified against a real instance (W37-1). Since ADR 0068 each registry is also a minting policy:
a registration mints the entry's token only if the operator is a key that signs, its proof holds
and the deposit is locked, and on a Cardano network the reader takes no output without its token
for an entry. The reader's own check stays beside the token.

**Feedback.** Say that entries are authenticated by a minting policy or by reader rules, and which.
Say how a script operator is checked from chain data.

### 19. Where the withdrawal delay is published

**Gap.** The claim rule uses a delay D (l.554, l.731-737) without saying where its value lives.

**As built.** `withdrawal_delay` is a field of the parameter datum, at least 1. The devnet's
retirement writes `claimable_from = max(e_wait + D, e_last + 1)` as the CIP has it (W29-3).

**Feedback.** Name the field that carries D.

### 20. Whether a withdrawing node may publish on an open topic

**Gap.** On an open topic the key must match "a node identity key recorded in the node registry at
the epoch's agreed snapshot" (l.449, l.566). Withdrawing entries are excluded from topology (l.235,
l.720), but the CIP does not say if they still authorise publication.

**As built.** Yes, until the entry's output is spent. A withdrawing node is not a topic member
(`RegistrySnapshot::node_keys`; F98).

**Feedback.** State whether a withdrawing entry's key may publish on an open topic.

### 21. Confirmation depth

**Gap.** A deployment "SHOULD require" a confirmation depth (l.589, l.746) but none is given. Nodes
with different depths read different snapshots.

**As built.** `profile.confirmation_depth` is a required setting with no default. On a Cardano
network (the indexer source) it must be at least 10 (`src/config/validate.rs`).

**Feedback.** Put the depth on chain, or make it part of a profile identifier nodes can compare
(item 28).

### 22. Cutoff margin and the nonce's stabilisation

**Gap.** The cutoff must fall strictly before η is determined (l.743). The CIP names no margin.

**As built.** Under the ledger nonce the node refuses the deployment, and stops, when
`cutoff_margin` is below three quarters of the stabilisation window, rounded up
(`cutoff_margin_floor`, ADR 0053).

**Feedback.** State the required margin, or the rule it follows from.

### 23. Endpoint format and count

**Gap.** `host_name` has no character rules, `port` admits 0, the list has no maximum, and nothing
names the transport an endpoint speaks (l.1566, l.1618).

**As built.** An endpoint is a name of 1 to 255 bytes of ASCII letters, digits, `-` and `.`, or an
IPv4 or IPv6 address, with a port of 1 to 65535. A malformed endpoint is left out; of the
well-formed ones the first eight are kept (`src/chain/datum.rs`). TCP is assumed.

**Feedback.** Give the character rules, the port range and a maximum. Say what protocol an endpoint
speaks; a second transport has no way to be named (W22-2).

### 24. Text forms of keys

**Gap.** Only the node identity has a display form, Bech32 `pubsub` (l.542).

**As built.** `pubsub` for any Ed25519 public key in the protocol and `pubsub_sk` for secret seeds
(`src/cip/bech32.rs`, ADR 0050). Since DESIGN 20 was written: an SLH-DSA publisher key is written as
its CIP-0206 object in hex (ADR 0065, "As built by WP42").

**Feedback.** Give display forms for publisher keys and topic identifiers, and say whether secret
keys have one.

### 25. Publisher rate and storage bounds

**Gap.** Retention is a MUST (l.483) while payload size and publication rate are undefined (l.831).
One authorised key can oblige every subscriber to store unbounded data.

**As built.** Each stream (topic, publisher) has an acceptance allowance of 1 MiB that regains
65,792 bytes per tick. Messages the node knows to be old must leave half of it (W31-9). The node's
own publications are exempt (W26-1). Byte bounds apply per stream, per topic and in total, by
default (`[recovery]`) 16 MiB per stream and 512 MiB in all, with retention capped at 64 epochs. A
signature longer than 64 bytes counts towards them (W41-3). Item 38 describes the limit of this.

**Feedback.** Define a per-publisher rate or byte allowance per epoch, so that retention can be met.

### 26. Catch-up peers, and publishing after a restart

**Gap.** "Several" peers (l.465, l.471) has no number or selection rule. The CIP does not say
whether a node may publish before catch-up, or after a restart that lost its sequence state (l.418,
l.469).

**As built.** A round asks 3 peers, up to 6 when answers are missing (both defaults of
`[recovery]`), the node's own selections first. A node with no persisted cursor numbers nothing
until a round has "sufficed": enough peers, its own selections among them, showed what they hold of
its streams (W33-11). Otherwise only `fresh_start` opens it, and only once a round has ended. A
refresh round runs every 600 ticks by default.

**Feedback.** Give a number of peers and recommend preferring self-selected links. State the
publisher's obligation to keep durable sequence state.

### 27. What a lost connection means for a link

**Gap.** The CIP does not say whether a link survives the loss of the transport connection under it.

**As built.** A session loss ends every link with that peer without a message. Admissions, refusals
and selections of the epoch are kept, so a re-request is free within the epoch (W21-3, ADR 0056).

**Feedback.** State that a lost connection ends its links implicitly, and that the epoch's
admissions are unchanged by it.

### 28. The published profile has no machine-readable form

**Gap.** A deployment "MUST publish" k, C and its assumptions (l.332), but a node cannot tell
whether it runs the profile its peers run.

**As built.** A required `[profile]` table of ten values, with a digest under
`pubsub-node/profile/v1` that every node shows (`docs/configuration.md`).

**Feedback.** Define a profile identifier nodes can compare, or put the agreement-critical values on
chain.

### 29. Peers on different snapshots

**Gap.** A request failing because the two nodes hold different snapshots is dropped silently, like
a gate failure (l.405). Neither side can tell why.

**As built.** Not solved in version 1. The snapshot digest is shown in the status view.

**Feedback.** Consider a snapshot digest prefix in the Request. It changes the preimage and wire
form, so it needs a new version.

### 30. Message timestamps

**Gap.** The timestamp is signed and has no consensus meaning (l.424). Whether receivers check it is
not said.

**As built.** Not checked. It is carried and signed only.

**Feedback.** State that receivers do not check it. Item 38 shows a case where its absence of
meaning matters.

### 31. Table 2 below its first band, and the small-topic rule

**Gap.** Table 2 starts at 2 (l.288) and does not say whether N_T includes the evaluating node. The
small-topic rule is advice (l.367).

**As built.** N_T counts the evaluating node (l.235). A population of 0 or 1 gives B = 1. With the
gate off the cap is at least N_T − 1, and a node with at most ten peers picks all of them
(`src/cip/table2.rs`).

**Feedback.** Say in the caption that N_T includes the evaluating node, add a row below 2, and turn
the small-topic advice into a rule with a threshold.

### 32. A Request for an epoch the recipient has not installed

**Gap.** Check 2 drops a Request whose epoch differs from the acceptor's (l.399), and next-epoch
links cannot be set up before the boundary (l.414). Two nodes a slot apart drop each other's first
request silently.

**As built.** The Request is dropped without reply and without a report. The dialler's next
scheduled dial pass retries (ADR 0052).

**Feedback.** Allow a Request for the next epoch within a stated window, or specify the retry.

### 33. An epoch starting at a ledger epoch boundary

**Gap.** Under the ledger nonce, η for an epoch that starts at a ledger epoch boundary is readable
only once that ledger epoch has begun (l.677, l.743).

**As built.** The node installs such an epoch late, a brief overrun of the previous one. Deployments
should place dissemination boundaries away from ledger boundaries (DESIGN 10.3).

**Feedback.** Say that η may become readable after the epoch starts, or require an anchor that
avoids it.

### 34. Topic identifier derivation needs a checker

**Gap.** The validator "MUST check" the derived identifier (l.579), but creation runs no spending
validator (item 18).

**As built.** The reader derives the identifier from the creating transaction's first ordinary input
and ignores a topic whose identifier does not match (`src/chain/index.rs`, ADR 0054).

**Feedback.** Name the mechanism that checks the derivation: a minting policy or reader rules.

### 35. A test beacon

**Gap.** The CIP has no notion of a beacon for tests (l.663-680).

**As built.** A deterministic beacon, `SHA-256(LP("pubsub/beacon/deterministic/v1") ‖
LP(deployment) ‖ LP(seed) ‖ be64(e))`, refused on any network but a devnet (`TestBeaconOffDevnet`,
ADR 0053).

**Feedback.** Allow a test beacon, and require implementations to refuse it outside test networks.

## Items found later

### 36. The registration proof is a bearer token

**Gap.** The proof signs the node key and the operator credential and nothing else (l.534). It is
public once registered and never expires, so the operator can present it again in another
deployment, or in the same one after the key's holder withdrew, without the holder.

**As built.** The bytes are the CIP's and are not changed. Because the earliest registration of a
key is its entry, such a registration cannot be displaced by the key's holder while its output
stands (F28, F111; ADR 0050 and ADR 0054, Consequences). `docs/contract-requirements.md` tells an
operator to replace a key whose earlier operator is no longer trusted.

**Feedback.** Bind the deployment's script hash into a later version of the proof, and say whether a
proof outlives a withdrawal. Alternatively, give a key a way to revoke an operator.

### 37. A peer can make a node forget missing positions (beside item 15)

**Gap.** The obligation to deliver late messages (l.477) and any bound on what a node tracks per
stream meet here, and a peer that is not the publisher can drive the bound.

**As built.** Fills inside a range no longer give anything up (W31-5, F152). One route stays: a peer
that brings a stream's messages above the head in ascending order, skipping one position each time,
reveals one range each. Beyond 64 (the default) the lowest is given up; beyond 64 given-up ranges
the lowest is forgotten, and the genuine message for it is refused when it arrives. Closing this
means stopping the stream's head or keeping an unbounded record.

**Feedback.** Say which gives way, late delivery or the bound, or give the bound.

### 38. Old messages draw on the rate of new ones (beside item 25)

**Gap.** One byte rate per publisher is not enough. Genuine old messages, replayed by any peer to a
node that met the stream late, are accepted late and draw on the same allowance as new ones.

**As built.** Messages the node knows to be old (given-up or declared-missing positions, second
contents) must leave half the allowance (F142; W31-9). This works only below the node's head. Old
messages brought in ascending order to a node that has accepted no new message of the stream are
above its head and hold new ones up until one is accepted (F155). A fill during a gap's grace period
is treated as new, so honest bursts out of order are not refused (F156).

**Feedback.** Say whether a rate limit is per publisher or also per link, or give a node a way to
tell a message's age. Nothing in a message dates it but a timestamp with no consensus meaning.

### 39. CIP-0206 reserves algId 0

**Gap.** A publisher entry needs an identifier for Ed25519. CIP-0206 assigns none, and at the commit
read it reserves `0x0000` as never valid.

**As built.** The publisher list uses 0 for Ed25519 and 4 for SLH-DSA-SHA2-128s, CIP-0206's value.
The list is not a CIP-0206 object, and no Ed25519 key is ever written as a CIP-0206 envelope
(W40-1; F-D1; ADR 0065).

**Feedback.** If keys of both kinds are to be written in one encoding, Ed25519 needs an identifier
from the CIPs; until then, a CIP-0201 change should define its own identifier space for publisher
entries and say how it relates to CIP-0206.

### 40. Reserving a sequence number before signing

**Gap.** Appendix F's design (F.4) reserved sequence and parent before a slow signature. A
reservation cannot hold a position against a message of the same stream that arrives from elsewhere
meanwhile: from a peer, from `publish_signed`, or from catch-up.

**As built.** The number is read again when the signature returns. If it changed, the message is
checked again, renumbered and signed again; if the stream can no longer be continued it is refused
(W42-1). This is sound because SLH-DSA is stateless.

**Feedback.** A CIP that adds a stateful scheme (XMSS, LMS) must specify a real reservation, since
re-signing would consume one-time keys.

### 41. What a CIP change for publisher signature schemes would say

**Gap.** CIP-0201 has Ed25519 publishers only (l.434, l.1610).

**As built.** An extension with no CIP MUST behind it (ADR 0065). A restricted topic lists entries
`C0 [alg_id, key]`; an unknown `alg_id` or a key of the wrong length is skipped, and the first entry
for given key bytes wins. Ed25519 publishers send version 1 unchanged. SLH-DSA publishers send
version 2: `LP("pubsub/message/v2") ‖ LP(topic) ‖ be16(alg_id) ‖ LP(key) ‖ parent ‖ be64(seq) ‖
be64(ts) ‖ LP(payload)`, encoded as an eight-item array with `alg_id` second. A version 2 message on
an open topic is dropped.

**Feedback.** A change would define: the Ed25519 identifier (item 39); the publisher entry with
`alg_id`; the version 2 preimage and CDDL; that the scheme is fixed per key by the list; the larger
size bounds; and open-topic behaviour (F-D2).

### 42. What a CIP change for frozen-snapshot mode would say

**Gap.** "MUST NOT carry forward a value read in an earlier epoch" (l.645) rules out running from
the last snapshot during a long outage, which l.1170 leaves open.

**As built.** Opt-in `freeze` (ADR 0066). After the hold, the node installs frozen epochs with the
last chain snapshot and `η(i) = SHA-256(LP("pubsub/frozen-eta/v1") ‖ LP(deployment) ‖ LP(η(i−1)) ‖
be64(i))`. The deployment and the previous η are length-prefixed because η is 1 to 64 bytes (W43-2).
Chain inputs replace a frozen epoch as they return. A pinned checkpoint takes no chain input at all
(W43-3).

**Feedback.** A change would state an exception to l.645, the ratchet with every input
length-prefixed, the tag as a protocol tag, and how nodes agree on the base.

### 43. An attacker who chooses when the chain stops

**Gap.** Frozen epochs make topology predictable for the length of the outage. Nobody can register
during it, but a party that can choose the moment the chain stops chooses the base snapshot and
randomness.

**As built.** Not analysed (F-D5). The operator documents say so. Revocation while frozen is not
possible: a frozen node takes no tip view (W43-6; F-D6).

**Feedback.** A CIP change for frozen mode needs this analysis, and a statement of which guarantees
are suspended during a freeze.

### 44. "Not delegated, earns nothing" and a staked deposit

**Gap.** l.552 says the deposit "is neither pledge nor stake: it is not delegated, earns nothing,
and confers no weight in the protocol". Read as a rule for the deposit's address, it forbids a
staking credential on the entry's output, so the locked ada leaves Cardano's stake for as long as the
entry stands. Read as a statement about the protocol, it says pubsub pays the deposit nothing and
gives it no weight.

**As built.** The second reading (ADR 0046, addendum of 2026-12-20). An entry's output may be at an
enterprise address or at a base address with any staking credential, and an update may move it
between the two; neither the validators nor the reader look at the staking part. The cost of an
identity is the capital it locks. An earlier proposal to pin the staking part (C-N8 in the design's
requirement table) is dropped.

**Feedback.** Say "earns nothing from the protocol and confers no weight in it", and say that the
deposit may be delegated on Cardano, or say why it may not.

### 45. How a script credential authorises

**Gap.** The CIP lets an operator, an owner and the parameter authority be a key or a script
credential (l.519, l.538, l.651) and asks that "the corresponding script's authorisation conditions
are satisfied" (l.538), without saying what makes a script's consent visible to a validator.

**As built.** A script credential authorises a transaction only through a withdrawal from its reward
account, usually of zero (ADR 0067). A spent input at the script does not count: the script then
judges only its own input's spend, and any output it lets someone spend would hand over every
authority that names it. Native multisig scripts registered as stake credentials work this way with
no Plutus.

**Feedback.** State the pattern, so that wallets and governance tools can build for it.

### 46. No limit on a topic's total traffic

**Gap.** The CIP leaves rate limits open (item 25). A limit for each publisher does not bound a topic:
many registered publishers together can fill the sessions of honest nodes, and other topics on those
sessions are held up.

**As built.** A limit for each publisher and for each session, and a budget for each topic at the
acceptance point (ADR 0074, Proposed, built): what is over it is refused and not forwarded, each listed
publisher of a restricted topic keeps a share, and what a node asks its peers for has an allowance of
its own.

**Feedback.** Require a budget for each topic at acceptance, and state that full coverage is claimed
only for topics within it. Require, too, that the first message that proves a double publication is
accepted whatever the budget says: a node that refuses it keeps the first content and never learns of
the second.

### 47. The failure target is stated per epoch, without downtime

**Gap.** 10^-4 an epoch is about 14% a year at four epochs a day, and Table 2 assumes no honest node is
offline. At 2,877 members, just above the step to 128 buckets, the coverage law gives about 61% a year
with 30% of the nodes silent.

**As built.** Table 2.

**Feedback.** State the target by year and with downtime included, and give the profile (picks,
buckets and admission budgets) a number, so that a deployment can name the one it uses. Consider the
table of ADR 0075. Its admission budget grows with the topic: with one budget for all sizes the
honest requests that full nodes refuse take large topics over the target.

### 48. One class of member, priced by a deposit

**Gap.** The deposit is the whole of the Sybil resistance, and an attacker pays the same as an honest
node. No deposit makes the assumed share of hostile nodes expensive relative to the honest ones.

**As built.** One class of member, by deposit.

**Feedback.** Consider a core of members backed by stake and an edge open to all (ADR 0076).

### 49. Who admits nodes, and until when

**Gap.** The CIP does not describe a phase in which registration needs approval, though a testnet with
free test ada needs one.

**As built.** The contracts take an admission rule with an optional opening date.

**Feedback.** Describe the phase, and require a fixed end on a public network that is meant to open
(ADR 0078).

## Decisions still open

Appendix F, F.6 (`design/post-quantum-frozen.md`):

- **F-D1**, the Ed25519 identifier: 0 in the publisher list, against CIP-0206's reservation; open
  (item 39; W40-1).
- **F-D2**, SLH-DSA publishers on open topics: not in this version; version 2 on an open topic is
  dropped (`VersionNotAllowed`; ADR 0065).
- **F-D3**, `pq-signatures` as a default feature: no, the dependency is unaudited (ADR 0065).
- **F-D4**, who names a checkpoint after a compromise: the operator's configuration; nothing in the
  protocol (ADR 0066).
- **F-D5**, derived randomness against a chosen stopping moment: not analysed (item 43).
- **F-D6**, in-band revocation while frozen: not built (item 43; W43-6).

DESIGN section 21, the owner's items that bear on the CIP:

- **1**, snapshot digest in the link Request: not in version 1; digest in the status view (item 29).
- **2**, script credentials as operators: refused by the reader; open (item 18).
- **3**, Koios endpoints, including required signers: unverified; T133a open (item 18; W37-1).
- **4**, contracts: the datum layouts and validator rules are proposals in
  `docs/contract-requirements.md` (items 5, 18, 34); implemented in `contracts/` with creation
  guards for both registries (ADR 0068), script authority by withdrawal (ADR 0067, item 45) and
  staked deposits allowed (item 44). Not deployed.
- **6**, degraded-mode defaults: `hold` with `max_hold_epochs = 1`, `freeze` opt-in (item 11;
  ADR 0052, ADR 0066).
- **7**, payload limit: 65,536 bytes as an implementation constant; belongs in the CIP (item 9).
- **8**, confirmation depth: floor 10 on Cardano networks, no default in the code (item 21).
- **11**, late delivery: the bounded record of given-up positions stays as a stated departure;
  open (items 15, 37).
- **14**, `fresh_start` as the only way to publish from sequence 0 with no sufficing round: as built
  (item 26; W33-11).
- **15**, acceptance rate constants: 1 MiB burst, 65,792 bytes per tick, half reserved from old
  messages; open (items 25, 38; W31-9).
