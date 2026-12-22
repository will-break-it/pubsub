# ADR 0058: Message store, stream tracking and the equivocation ceiling

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP08; the acceptance point, the tracker and persistence are built under this record by WP09, WP31 and WP35, and WP26 added the node's own numbering of its streams)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 3.2, 14.1 to 14.4, 14.10, 17 and 19; `design/recovery.md` decisions R1 to R8 and R15 to R17, sections 2.2 to 2.5

> **Proposed amendment (2026-12-22).** ADR 0074 (Proposed) would add an allowance for each topic beside the one for each stream. The first message in an epoch that shows a publisher to have signed two contents for one position would be held to neither.

## Context

The prototype profile suppresses duplicates with a set of message hashes
that is never emptied (ADR 0021), delivers every message whose hash it has
not seen, and reads neither the sequence number nor the parent hash a
message carries. Two deferred notes say what is missing: the set is
unbounded (N-021 in `specs/IMPLEMENTATION_NOTES.md`), and two messages of
one publisher with one sequence number are not recognised as a conflict
(N-023).

The CIP ("Messages", "Dissemination, recovery and retention") asks for more,
and asks for it of one cache:

- A node "keeps the message hashes it has seen and drops a message whose
  hash it already holds". Suppression is by content hash and not by the
  triple of topic, publisher and sequence number, because two different
  messages with one triple are equivocation and "both must propagate so that
  any node holding both can recognise it". Two is also the ceiling: a node
  "MUST NOT forward more than two messages with distinct signed content for
  one triple … and MUST drop further ones".
- A node "tracks received sequence numbers and missing ranges per (topic,
  publisher)", tells the application when a gap is detected and when it
  changes, and delivers a missing message that arrives later "identified as
  late".
- Nodes "cache messages they accept for forwarding", for a retention *R*
  counted in complete epochs after the epoch of first local acceptance. The
  copy "becomes eligible for eviction when epoch *e*first + *R* + 1 begins";
  a duplicate "MUST NOT change the recorded first-acceptance epoch or extend
  that expiry"; the publisher's timestamp "MUST NOT determine cache expiry".
  "The same cache supports duplicate suppression, equivocation detection and
  recovery."

The CIP leaves three things open that an implementation has to decide. It
states no bound on what must be retained ("Payload-size and
publication-rate limits remain to be defined"). It leaves "the lifetime and
persistence of duplicate, equivocation and gap-tracking metadata after
message bodies are evicted" to be specified. And it does not say whether the
cached messages of a revoked publisher or of a topic that ended are kept.

None of this can be switched on for the prototype profile. Its tests send
many distinct messages under one publisher and sequence number zero, which
under the CIP's rules is equivocation, and the experiments would count the
requests a node sends for a gap as sends.

## Decision

**In the CIP profile a node keeps the messages it accepts in a message
store, for the topic's retention, within byte bounds per stream, per topic
and in total. Per stream it tracks a floor, a head and the missing ranges
between them, reports a gap after a grace period, and accepts at most two
contents per sequence number. Positions it gave up are remembered, within a
bound, so that a late message is still delivered. Bodies are not purged
when a publisher is revoked or a topic ends. The prototype profile keeps its
set of hashes and none of this.**

A *stream* is one publisher's messages on one topic (`StreamKey`). A *slot*
is one sequence number of one stream.

### Recovery is a component of the CIP profile

The state gains one optional component, absent from a state built by
`NodeState::new` and present in every CIP-profile state (ADR 0062 says how
the two are constructed). Where it is absent the record point runs the
statements it runs today. Where it is present every verified message,
whatever brought it (local publication, a link, a catch-up answer, a range
answer), goes through one acceptance function. The decision order there is
fixed: the hash is held (duplicate); the slot (second content, or beyond the
pair); the tracker (settled, a fill, an advance); then store, notify,
forward. The store is asked before the tracker, so that a second content for
a sequence number below the floor is still recognised while its sibling is
cached.

WP08 builds the store and the values; WP09 the acceptance function in its
first form (store and notifications); WP31 the tracker, the chain checks and
the gap reports.

### The store

`recovery::store::MessageStore`, crate-internal, pure, with no access to the
node's state:

- **Bodies by hash.** A body is the accepted message with the epoch of its
  first acceptance and the epoch at which it expires. The map from hash to
  body is used for lookups and never iterated; every decision is made over
  ordered collections, so the store behaves identically on every node and
  in every run.
- **Slots.** A slot records at most two hashes, in the order they were
  accepted, and for each whether the body is still held.
  `verdict(stream, sequence, hash)` answers `First` (the slot records
  nothing), `Duplicate` (it records this hash, held or not),
  `Conflict { other }` (it records one other hash: this is the second
  content) or `Excess` (it records two others).
- **The ceiling outlives one body.** A slot lives exactly as long as it
  holds a body, and while it lives it keeps both hashes. After one of two
  conflicting bodies has left, a third content is still `Excess` and the
  content whose body left is still `Duplicate`. Once neither body is held
  the slot is forgotten and the tracker alone knows that the sequence number
  was accepted. The second content is recorded in the slot even when its
  body cannot be kept (it is larger than the stream bound or than its
  topic's share): it was accepted, and a later content must find the pair
  complete. The ceiling is therefore enforced for as long as a body of the
  slot is retained; the CIP states no period, which is feedback to it.
- **Reading.** The bodies and hashes of a slot in acceptance order, the
  highest held sequence number of a stream at or below a given one, and the
  publishers of a topic that have a held body, in key order after a given
  publisher: what serving a range and paging through a topic's heads need.

### Retention

A body first accepted in epoch `e` on a topic with retention `R` expires at
`e + R + 1` and is removed by the first `evict_expired(c)` with
`c ≥ e + R + 1`, which the epoch install calls: eviction is eager, at the
boundary the CIP names, so a peer can predict what a conforming node still
holds. The comparison is on the epoch index only; if indexes are skipped the
same comparison applies. Inserting a message the slot already records
changes nothing, so a duplicate moves neither epoch. No timestamp is read.
`R` is the topic's, or `default_retention_epochs` where the registry entry
states none, held between one epoch and `max_retention_epochs`
(`RecoveryConfig::retention_for`). An expiry beyond the last representable
epoch is the last epoch.

### Byte bounds

A body counts as its payload length plus 256 bytes
(`STORED_OVERHEAD_BYTES`).

- **Per stream**, `stream_max_bytes` (16 MiB by default; at least two
  messages of the largest payload, so that both of two conflicting
  publications fit). A stream over it loses bodies from its lowest sequence
  number upwards.
- **Per topic**, a share: `store_max_bytes` (512 MiB by default) divided
  equally among the topics that have one. A topic over its share loses,
  from the stream that holds the most bytes (the lowest publisher key among
  equals), the body that expires first (the lowest sequence number among
  equals, then the content accepted first).
- **In total**, `store_max_bytes`, which follows: the shares add up to at
  most that.

Where one insertion takes a stream over its bound and the topic over its
share, the stream bound is applied first, and the share then takes whatever
the topic is still over by. The stream's lowest sequence numbers leave
before any choice by expiry is made, so a stream keeps its top in this case
too.

An insertion into a topic that has a share evicts bodies of that topic only.
One publisher cannot fill the store, and one topic cannot push out
another's messages; within a topic it is the largest stream that pays.

A topic gets a share when it is named as subscribed at an epoch install
(`set_subscribed_topics`), or with its first body if it was not named. It
gives the share up at the first `set_subscribed_topics` that does not name
it while it holds no body, and at no other time. Keeping the share while a
body is held is what lets the bodies of a topic that ended stay for their
retention while the total stays bounded. Giving it up only when the topics
are named means that a topic whose last body left, by expiry or by a byte
bound, still divides the store until then: the shares change at two points
only (a first body, the naming of the topics), between two namings they
only shrink, and the price is a share that can stand unused for up to one
epoch. The epoch install evicts what expired and then names the topics, so
a topic that ended gives up its share at the install at which its last body
expires. When the set of topics that have a share changes, every topic is
brought within its new share at once.

The body just inserted is treated like any other. Below a full stream it is
the one that leaves, so a stream keeps its highest sequence numbers, which
are what catch-up asks for. A body that alone exceeds a bound is not stored
and nothing is evicted for it. In both cases `insert` returns its hash among
those that left; the message was accepted all the same. If it is the second
content of a slot, the slot remembers that; if it is the first, there is no
slot to remember it (a slot lives only while it holds a body) and
remembering it is the tracker's part.

Early eviction departs from the CIP's retention rule, which is stated
without a bound. It is recorded as feedback to the CIP (DESIGN 20, item
25).

### What is not purged

Bodies leave by expiry or by a byte bound and in no other way. There is no
removal by stream or by topic: when a publisher is revoked its stream is no
longer forwarded or served while that lasts, and the bodies stay; the bodies
of a topic that ended stay until they expire. The CIP's retention rule has
no exception for either case, and a revocation that is undone must not have
cost the cache (DESIGN 20, item 14).

### Stream tracking, gaps and the second content

Decided here; built by WP31 on the store above.

- Per stream the node keeps a floor, a head and the missing ranges between
  them. Every sequence number from the floor to the head is either missing
  or accepted. The floor rises by three rules: a window below the head
  (`backfill_window`), a horizon in epochs (`R + gap_horizon_extra_epochs`
  complete epochs missing), and a count (`max_gaps_per_stream`). This, with
  the store's hash index for the bodies still held, is the bounded
  replacement of the prototype's set of hashes: metadata grows with the
  number of streams and missing ranges, not with history.
- A gap revealed by a live message is suspected, and declared to the
  application after `gap_grace_ticks` if it is still open; one revealed by a
  catch-up or range answer is declared at once. A fill is `late` only if
  the gap was declared.
- A message below the floor is dropped unseen only if its position was
  already accepted, or was given up so long ago that the bounded record of
  given-up ranges has forgotten it. A message for a position that was given
  up and is still remembered is delivered, marked late. A report that the
  node stopped asking carries `given_up: true`; neither kind of report says
  that the message does not exist.
- The second content for a slot is accepted like any message (cached with
  its own retention, delivered with `conflicts_with`, forwarded) and
  reported as `Equivocation`. A third is dropped before it is stored,
  delivered or forwarded.
- Each (topic, publisher) has an acceptance allowance in bytes that refills
  per tick; a received message that finds it empty is dropped before it is
  recorded and is recovered later as a gap. The record of conflicting pairs
  is pruned with the bodies and capped per stream.

As built by WP31 (`specs/018-cip-reference-node/deviations.md`, W31-1 to
W31-9), with three differences from the bullets above:

- The record of conflicting pairs also holds a first content alone where
  the store did not record it, so that its next copy is known for what it
  is and a different content for a second. A second content whose first
  the store's slot does not record is kept in that record and not in the
  store.
- A stream stops being tracked, to make room under
  `max_streams_per_topic`, only if it held no body and missed nothing at
  the last epoch install and nothing was accepted on it since. A track
  removed at any other moment would take with it the node's knowledge of
  messages whose copies are still in flight.
- A second content is recognised while the node knows the first: by the
  store's slot, or by that record. For a position whose first content the
  store recorded and a byte bound took later, and beyond sixteen positions
  of a stream, the node knows only that the position is accepted and
  refuses every further content for it.

After the review of WP31 (`analysis.md`, addendum 25; `deviations.md`,
W31-2, W31-5, W31-6 and W31-9), with four more:

- The count of missing ranges gives a position up only where a message
  above the head reveals one range too many. A message for a missing
  position gives nothing up: one that would split a range of a stream at
  its limit is refused (`DropCause::GapLimit`) and the position stays
  missing. Otherwise a peer that brings every other message of a range
  makes the node give up, and then refuse, the messages in between.
- A message the node knows to be of its stream's past is accepted only
  while half the stream's allowance is left after it: one for a position
  given up, one for a gap the application was told of, and a second
  content. A message above the head, and one for a gap still in its
  grace period, may use all of it. Otherwise a peer that replays a
  stream's old messages has its new ones refused. After the check of
  this fix (`analysis.md`, addendum 26): a gap in its grace period was
  first held to the half as well, which refused messages of an honest
  burst that arrived out of order. Two cases stay open, for the owner to
  decide (W31-9): the replay of a gap during its grace period, and a
  replay above the head of a node that has not met the stream's new
  messages, which the node cannot tell from the stream.
- A topic that ends for the node ends its streams: their missing
  positions are given up and reported. The tracks stay while the store
  holds a body of the stream and until the last message accepted on it
  would have expired, so a topic that comes back within its retention is
  not met anew.
- The stream of the node's own key is not held to
  `max_streams_per_topic` and never makes room for another.

As built by WP26, the local publish path, and after its review
(`deviations.md`, W26-1, W26-4 and W26-5; `analysis.md`, addendum 29):

- A stream has one allowance, the acceptance allowance, and a
  publication made at the node is exempt from it, as the bullets above
  and DESIGN 14.1 have it. The package first gave a track a second
  allowance, for the node's own publications, and refused a publication
  beyond it; the review had it removed. A limit on publications at the
  source is recorded in W26-1 as a proposal for the owner.
- The streams that are the node's own are those of every key it signs
  with: its identity key and the publisher keys it was given a signer
  for. None is held to `max_streams_per_topic` and none makes room.
- The recovery state keeps a cursor for each stream the node published
  on in this process (the sequence number and the hash of its last
  publication there), which the next publication follows. The track of
  such a stream is kept through its topic's end, for as long as the
  node runs: a topic that comes back is published on where the node
  left it, and a track begun anew there would take what the node
  published before for missing.
- `PublishBlocked` is defined with the cursor, in `src/recovery/mod.rs`:
  `CatchUpPending`, `OwnEquivocation` and `SequenceExhausted`.
  `OwnEquivocation` is also the answer while the node has accepted a
  message under its own key above its last publication: a publication
  numbered after the cursor could be a second content for a position
  the node knows to be taken, which a publisher must not sign. The
  catch-up gate proper is WP33's.

### What the application is told

`AppNotification` (`#[non_exhaustive]`): `Delivered`, `GapDetected`,
`GapUpdated`, `GapUnrecoverable`, `ChainConflict`, `Equivocation`,
`CatchUpCompleted`, handed to a `NotificationSink` whose `notify` must not
block. The missing set of a stream can be rebuilt from the notifications
alone. `RecoveryConfig::delivery_record` says whether deliveries are also
appended to the state's list of received deliveries (`Both`, the default,
keeps `Node::received_messages` working; a long-running process chooses
`NotificationsOnly`).

### Settings

`RecoveryConfig` holds every setting of recovery with its default, among
them `fresh_start`, the operator's statement that the node's keys have never
published in the deployment (ADR 0059 says what it permits). `validate`
enforces the minimums and two relations between settings, and reports the
first setting out of bounds in the order of the fields. The type has no
serde derives: the configuration layer reads its own structure and builds
this one (ADR 0060).

### Where the design documents differ, and what was built

`DESIGN.md` wins over appendix D where they differ. Beyond that:

- **Files the plan's list does not name are changed**: `src/message.rs` and
  `src/crypto/mod.rs`, where `PublisherId` and `MessageHash` gain `Ord` and
  `PartialOrd` (appendix D, section 4, names both). A stream key is ordered
  and the store keeps ordered sets of hashes. Comparison code only; no
  encoder reads either order.
- **`ChainCheck` is declared in `recovery/types.rs`**, not in
  `recovery/chain.rs` (DESIGN 3.1), which WP31 creates:
  `AppNotification::GapUpdated` carries it and DESIGN 14.10 puts the
  notifications in this package. Its path, `recovery::ChainCheck`, is the
  one DESIGN 3.2 gives.
- **`SeqRange` has private fields** and the accessors `first()` and
  `last()`; appendix D 2.2 has public fields beside a `new` that refuses a
  first sequence above the last. With public fields the refusal could be
  bypassed, and a range that arrives from a peer must not be able to hold
  an invalid value.
- **`StreamKey::of(&SignedMessage)`** is added: the stream of a message.
- **`SlotVerdict` is not `Copy`.** It carries a hash, and `MessageHash` is
  not `Copy`; making it so would turn every existing `clone()` of a hash
  into a lint failure across the crate.
- **`STORED_OVERHEAD_BYTES` is a `u64`**, not a `usize`: every size the
  store counts is a `u64`.
- **`insert` has no `stream` argument.** It takes the stream and the
  sequence number from the message. With a separate argument the indexes
  could be made to disagree with the body they index.
- **`insert` has no precondition.** Appendix D 2.4 requires a verdict of
  `First` or `Conflict`. Called for a hash the slot records, for a third
  content, or for a hash that is held under another slot, it stores nothing
  and returns nothing.
- **A body that cannot be held is not stored**, and the body just inserted
  may be the one evicted (above). The appendix does not say what happens to
  a body larger than a bound; with the per-topic share such a body is
  possible whenever a node subscribes to many topics with a small store.
- **The per-topic share** is DESIGN 14.1's, with two additions it does not
  state. A topic that is no longer subscribed keeps a share while it holds a
  body, and until the topics are next named after that: DESIGN 14.4 keeps
  those bodies until they expire, and without a share for them the total
  could exceed `store_max_bytes`. And the first
  body of a topic that was not named gives that topic a share at once,
  shrinking the others: the store then holds its bounds whatever order its
  caller does things in. The appendix's rule for the total (the stream with
  the most bytes in the whole store loses first) is superseded by the
  shares and is not built.
- **Two eviction orders.** The stream bound evicts by lowest sequence number
  (appendix D, R3, which DESIGN does not supersede); the topic share evicts
  the earliest-expiring body of the largest stream (DESIGN 14.1). Neither
  document says which comes first when one insertion exceeds both; the
  stream bound does.
- **The second content of a slot is recorded without a body** when the body
  cannot be held. The appendix's slot entry has a hash only for a body that
  was stored. Without the record a publisher that equivocates with a second
  content larger than the topic's share would have every further content
  accepted as the second again.
- **`purge_stream` and `purge_topic` are not built** (DESIGN 14.1).
- **The store is nested by topic, then publisher**, not one map by stream
  key, and has three indexes the appendix does not list: per stream the
  held bodies by expiry, per topic the streams by size, and the number of
  held bodies per first-acceptance epoch. Each eviction and each
  `min_first_epoch` is then logarithmic; scanning a topic's streams on every
  insertion into a full topic would have made the cost of one message grow
  with the number of publishers. `streams_of_topic` returns publishers, not
  stream keys.
- **Accessors added**: `first_epoch`, `expires_at`, `topic_bytes`,
  `stream_bytes`, `topic_share`, `set_subscribed_topics`.
- **`RecoveryConfig::retention_for`** is added here (the appendix has the
  clamp as a helper of the state's side, in a file WP09 creates): it is a
  function of the settings alone.
- **The smallest `serve_global_capacity_bytes` is twice** the appendix's
  (525,312 bytes). DESIGN 14.8 divides the allowance of all peers together
  into a half for the peers the node selected itself and a half for the
  peers it admitted; a half that cannot cover one request with the largest
  response would answer `Busy` for ever. The three derived minimums are
  public constants.
- **That two messages of the largest encoded size fit one response** is
  asserted when the crate is compiled, not in a test.
- **The lint allowance on the store** is
  `#[cfg_attr(not(test), expect(dead_code, …))]` on the module: nothing
  constructs the store until WP09. In the test build nothing is allowed, so
  a function of the store without a test fails the lint gate; and when the
  last unused function gains a caller the expectation fails and has to be
  removed.
- **Not in this package**: the state container (`Recovery`, WP09), the
  acceptance allowance per publisher with its constants and the record of
  conflicting pairs (WP31), `PublishBlocked` (defined by WP26 with the
  cursor's first form; the catch-up gate is WP33's). The crate root
  re-exports the types that exist.

## Consequences

- The experiments' output is unaffected: the module has no caller, and the
  two derives add comparison code only. The pin (ADR 0064) passes with its
  recorded digests.
- The tests were written first and run against bodies that return a
  constant. Values and settings: 16 of 26 failed; the ten that passed read
  a derive, a constant, or an accepting answer that a constant `Ok` also
  gives. The store: all 37 failed.
- After the code was written, single changes were made to it, one at a
  time, in a copy outside the checkout. Values, settings and constants: 47
  changes; 46 fail a test and one fails the build (the response bound
  lowered below two largest messages). The store: 84 changes; 83 fail a
  test. One changes no result: when the shares change, a topic exactly at
  its share is passed to a trim that removes nothing. Four tests were added
  or tightened on the way: three because a change passed without them (the
  relations between settings checked before the minimums; a body of exactly
  its topic's share refused; the largest stream losing its lowest sequence
  number where that is not its earliest expiry; the order of two contents
  of one slot that expire together), one because a guard had no test (a
  hash that is held offered again for another slot). A filter in
  `slot_bodies` that no change could tell from its absence was removed.
  (The message of the commit that adds the store counts the last of the
  four tests among the changes that passed; the count here is the right
  one.)
- 69 tests are added: four for the two orders, eight for the value types,
  seventeen for the settings, two for the constants, 38 for the store. The
  store's main property drives any sequence of insertions, installs and
  changes of the subscribed topics against a model, and after every step
  recomputes every index and counter from the bodies. As first written the
  model took the list of evicted bodies from the store and so did not
  decide which body leaves; the next point says what replaced it.
- **After the review of the package** (`specs/018-cip-reference-node/analysis.md`,
  F43 to F50) seven tests are added, all for the store, which has 45:
  - The ceiling was not enforced where the second content could not be
    held: the slot kept one hash, and every further content was a second
    content again. The slot now records such a content without a body
    (above). Two tests failed before the change.
  - The model of the main property decides the evictions itself, by plain
    scans over the bodies it holds, and the list the store returns must
    equal the model's, in order. An operation offers again a message that
    was offered before, so that a content a slot records, held or gone, is
    reached. Fifteen single changes were made to the store in a copy
    outside the checkout: fourteen fail the property alone in each of
    three runs (among them the wrong victim of a topic, of the largest
    stream and of a stream, and a recorded content whose body left
    answered as beyond the pair, all four of which passed the first
    model), and one changed no result, a guard against a second content
    already there in the helper that records one without a body. The
    helper is called for a second content only; the guard was removed.
  - Examples for two orders no test held (the stream bound before the
    share; the sequence number before the order of acceptance among bodies
    that expire together), for a flood of many small streams beside a
    larger quiet one (the flood from a single publisher could not fail
    under the superseded rule of the largest stream in the whole store),
    and for a topic that keeps its share after its last body left early.
  - The rule for which topics have a share was stated here and in the
    module as "named or holds a body"; the code keeps a share until the
    topics are next named. The text above now states the rule as built.
  - The test of the notification sink asserted on its own collecting type.
    It is kept for what it pins at compile time and named for that.
- **Until the tracker exists, a body that left early is unknown to the
  node.** The store forgets a slot with its last body, so the same message
  arriving again is `First` again; so is a first content whose body could
  never be held. WP09's first form of the acceptance function, which has
  the store and no tracker, will therefore deliver and forward such a
  message a second time. This needs a full stream, a full topic share or a
  body larger than a bound, and ends with WP31; WP09 should say so where it
  tests the duplicate path.
- **After the review of WP09** (`specs/018-cip-reference-node/analysis.md`,
  addendum 13): "a second time" understated the bullet above. Such a
  message is unknown on every arrival, and a node that forwarded it would
  forward every copy that came back: where the links form a cycle it would
  never stop, and one stream at its bound under the default settings is
  enough for any linked peer to start it. The acceptance function of WP09
  therefore says whether the store records a message once it is accepted,
  and only a recorded message is forwarded; one the store does not record
  is delivered where it arrived. Until WP31 it is delivered on every
  arrival, contents for a sequence number the store does not record are
  each taken for the first, and the ceiling ends with the last body of a
  slot, as stated above for the store: after a byte bound evicted both
  bodies a further pair is accepted and forwarded.
  `specs/018-cip-reference-node/deviations.md`, W09-9, has the cases and
  the tests that assert each limit.
- **After the check of those fixes** (the same ledger, addendum 14):
  forwarding only what the store records ends the loop, and until WP31 it
  makes forwarding depend on the store's byte bounds in two ways that the
  bullet above does not state. Both follow from the rules of this record
  as they stand, and neither rule is changed.
  - A message the store let go of is forwarded again when the store can
    record it again. The share takes the body that expires first in the
    largest stream, so a replayed body, which is given the expiry of the
    epoch it arrives in, stays in place of an older body of its stream
    once the epoch has changed, and stays within an epoch once another
    stream of the topic is the largest. Every node that let go of the
    message then delivers and forwards it: one replayed copy, from any
    linked peer, crosses the mesh once more.
  - A new message is not forwarded where the store cannot record it. "The
    body just inserted is treated like any other", and "within a topic it
    is the largest stream that pays": a message that is alone in its
    stream is the body a full topic loses when no other stream of the
    topic is larger, the lowest publisher key among equals. It is below
    both bounds and at the head of its stream, and it stops at every node
    whose store is in that state, the publisher's own included. On an
    open topic, enough registered identities with streams no smaller than
    a publisher's messages stop that publisher's dissemination there.
  The ceiling ends with the last body of a slot whichever bound took it:
  where the topic's share does, the bytes that empty the slot are other
  publishers', and a further pair costs its publisher two signatures.
  The tracker closes all of it only if the node then forwards what the
  tracker has accepted whether or not the store records it, and refuses
  the copy that returns. W09-9 of `deviations.md` states these as its
  limits 4 and 5, and limit 3, with their tests.
- **With the tracker (WP31)** the three bullets above describe a form
  that is gone. A message is forwarded whenever it is accepted, and it is
  accepted once: the track knows the position whatever the store kept. The
  five limits of W09-9 are closed, and the tests that asserted them assert
  the opposite. What remains bounded is stated under "Stream tracking,
  gaps and the second content" above and in W31-3 and W31-4 of
  `deviations.md`.
- **The store's caller names the subscribed topics** at every epoch
  install, after `evict_expired`. A caller that never does gets shares that
  only ever shrink as topics appear, which is safe and wasteful.
- **What a node can serve depends on its settings.** Two nodes with
  different byte bounds hold different parts of a stream that exceeds the
  smaller bound.
- A stream entry and a slot entry exist only while they hold a body, so the
  store's metadata is bounded by its bodies: per body one map entry, three
  index entries and at most two slot records (its own, and that of the
  slot's other content if that body left or was never kept).

## Alternatives considered

- **The store in both profiles**, replacing the set of hashes. The ceiling
  and the sequence tracking change which messages the prototype accepts,
  and its tests and the experiments depend on the present behaviour.
- **A cache outside `apply`**, in a task of its own. Whether a message is a
  duplicate, a second content or settled is a protocol decision, and those
  are made in `apply` (ADR 0011).
- **A set of hashes with a size or age limit** (the working suggestion of
  N-021). After a hash ages out a replayed message is new again, is
  delivered and forwarded again, and anyone who archived valid messages can
  replay them for ever.
- **First content wins on the triple.** ADR 0021 rejected it and the CIP
  forbids it: both contents must propagate.
- **Dropping the second content from delivery.** The CIP has every new
  verified message delivered, and the application is the party that has to
  decide what a conflict means.
- **Lazy eviction**, some time after eligibility. Harder to test at the
  boundary the CIP's acceptance criteria name, and a peer could not predict
  what a conforming node holds.
- **No byte bound.** An authorised publisher, or on an open topic any
  registered node, could exhaust memory.
- **One bound for the whole store, oldest first.** One flooding publisher
  would push out every other publisher's messages, on every topic.
- **Shares only for subscribed topics**, as DESIGN 14.1 reads literally.
  Then either the bodies of a topic that ended are evicted at once, against
  DESIGN 14.4, or they stay outside every share and the total is unbounded.
- **Refusing a message whose topic has no share.** The acceptance point
  would need a refusal the design does not have, for a state only a
  caller's ordering produces.
- **Exempting the body just inserted from eviction.** A message recovered
  below a full stream would push out a newer one and leave a hole in what
  the node can serve; and a body larger than a bound has to be refusable in
  any case.
- **Purging a revoked publisher's bodies** (appendix D, R16). The CIP's
  retention rule has no such exception, the revocation may be undone within
  the window, and not forwarding or serving the stream while it lasts gives
  recipients the same protection.
- **A flat map by stream key with scans** for the largest stream and the
  earliest expiry. Simpler, and linear in a topic's publishers for every
  insertion into a full topic.

## As built by the PR 5 review fixes

The node numbers above every message under its key it has seen verified,
accepted or not, and two contents seen at its head block its next
publication. The positions up to which it published every message
itself are never missing in its own streams, whatever brings a message
of them, so a crash before a tracker snapshot leaves no gap.
`deviations.md`, R5-5.
