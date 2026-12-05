# Area D — recovery: gap detection, catch-up, range recovery, retention (ADRs 0058–0059)

Scope: everything the CIP places under "Dissemination, recovery and retention"
(`docs/cip/README.md` l.457-489) beyond plain forwarding, plus the application
notifications that section requires. Line numbers written "CIP l.N" refer to
`/home/user/pubsub/docs/cip/README.md`. "Epoch" means the dissemination epoch
throughout; "tick" is the core's time unit, defined in decision R14.

Two ADRs carry the structural decisions:

| ADR | Title | Decisions |
| --- | --- | --- |
| 0058 | Message store, retention, sequence tracking and equivocation evidence | R1–R8, R15–R17 |
| 0059 | The catch-up and range-recovery exchange | R9–R14 |

Contents: 0 what exists · 1 decisions · 2 exact Rust and byte layouts · 3 exact
algorithms · 4 changes to existing files and the prototype-profile argument ·
5 test plan · 6 commit plan · 7 assumed from other areas · 8 CIP gaps · 9 risks
and what version 1 leaves out.

---

## 0. What exists today (read, not assumed)

| Fact | Where |
| --- | --- |
| Duplicate suppression is `seen: HashSet<MessageHash>`, unbounded, never evicted | `src/state.rs:124-131` |
| The single record point: insert into `seen`, fan out, push onto `received` | `record_and_fanout`, `src/state.rs:946-972` |
| The hash is SHA-256 over `PlainMessage::signed_bytes()`, signature excluded | `MessageHash::of`, `src/crypto/mod.rs:148-152` |
| Publish path: checks, signature, then the record point with `Origin::Local` and no exclusion | `handle_publish`, `src/state.rs:984-1020` |
| Receive path: link gate, `validate_dissemination`, signature (failure severs the admitting link), then the record point with the deliverer excluded | `handle_dissemination`, `src/state.rs:1038-1120`; `validate_dissemination`, `src/state.rs:878-908` |
| Deliveries accumulate in `received: Vec<ReceivedDelivery>`, unbounded; it is the test observation surface | `src/state.rs:54`, `src/state.rs:967-970`, `src/received.rs:11-33`, `Node::received_messages` `src/node.rs:327-332` |
| `PlainMessage` already carries `parent_hash: Option<MessageHash>` and `sequence: u64`; nothing reads either | `src/message.rs:178-191` |
| Fan-out is a strategy over the `downstream` map with a split-horizon exclusion | `src/strategies/fanout/mod.rs:47-61`, `src/strategies/fanout/forward_to_relays.rs:24-56`, `fanout` `src/state.rs:915-931` |
| `Effect` has two variants and is matched exhaustively by the shell, the experiments driver and three test helpers | `src/state.rs:419-445`, `src/node.rs:480-509`, `src/experiments/driver.rs:430-478`, `src/state/tests/mod.rs:269-289`, `src/state/tests/connection.rs:228-231` |
| The epoch fold stores a nonce and clears the admissions budget; there is no epoch index, no link teardown, no cache expiry | `handle_epoch`, `src/state.rs:584-589` |
| The experiments publish with `parent_hash: None` and `sequence: publish_index` and read `has_seen` | `src/experiments/driver.rs:397-404`, `src/state.rs:394-396`, `src/experiments/population.rs:211-213` |
| The shared test fixture signs every payload with `sequence: 0` and distinct content | `signed_payload_message`, `src/connection_state.rs:328-345` |
| The correspondence document lists as having no counterpart: "Gap detection, post-rotation catch-up discovery, recovery and retention: there is no exchange of cached publication positions, no range request, no per-publisher sequence mark and no cache expiry based on first acceptance", and marks the cache "unbounded, with no retention window" | `pubsub-node/docs/cip-correspondence.md:37`, `:31` |
| Deferred notes this area closes: N-021 (bounded `seen`), N-023 (equivocation), N-003 items 2–4 (chain validation, gap reports), N-005 triggers 1 and 2 (the content hash is the chain and dedup key) | `pubsub-node/specs/IMPLEMENTATION_NOTES.md:310-318`, `:330-338`, `:39-58`, `:105-126` |

The last two rows of code facts matter for constraint 2. The fixture row means
that in the prototype profile many existing tests send several distinct
messages under one (topic, publisher, sequence 0): under the CIP's rules that
is equivocation and the third would be dropped. The experiments row means that
a node which misses publish 0 and receives publish 1 would, under the CIP's
rules, declare a gap and send recovery requests, which the driver would count
as sends. Both show that recovery cannot be switched on for the prototype
profile; R1 makes it an opt-in component.

---

## 1. Decisions

Each decision states the choice, the alternatives rejected with the reason, and
the CIP rule it implements.

### R1. Recovery is an optional component of the pure core; absent, the core is today's core (ADR 0058)

**Decision.** `NodeState` gains one field, `recovery: Option<Box<Recovery>>`,
`None` from `NodeState::new`. When it is `None` the record point
(`src/state.rs:946-972`) runs exactly the statements it runs today, inbound
recovery messages are dropped without effect, and no new effect is ever
emitted. When it is `Some`, the record point delegates to
`state::recovery::accept`, which replaces `seen` with the message store of R3.
The CIP profile always has it (`with_profile(Cip)` installs a default one if
none was set; see section 7).

**Rejected.** (a) Replacing `seen` with the store in both profiles: the store
applies the two-per-triple cap and sequence tracking, which changes which
messages the prototype accepts (the fixture and experiments rows of section 0).
(b) A separate task or actor holding the cache outside `apply`: the acceptance
decision (duplicate, equivocation, settled, late) is a protocol decision and
constraint 3 keeps it in `apply`. (c) Keying the feature on `Profile` alone:
recovery is encoding-agnostic, and keeping it a separate option lets its
state-machine tests run over the mock crypto and prototype encodings before
and independently of areas A and C.

**CIP rule.** "The same cache supports duplicate suppression, equivocation
detection and recovery." (CIP l.479.)

### R2. One acceptance point with a fixed decision order

**Decision.** Every verified message, whatever brought it (local publish, live
dissemination, catch-up response, range response), goes through one function.
After the normal checks, in this order:

1. **Duplicate.** The hash is in the store: drop.
2. **Triple.** The store holds a slot entry for (topic, publisher, sequence):
   one hash recorded there means this is the second distinct content: accept
   it and flag the conflict; two recorded means drop.
3. **Sequence state.** No slot entry: consult the per-publisher tracker (R4).
   Below the floor, or a sequence already accepted whose body has since been
   evicted: drop as settled. In a missing range: accept as a fill. Above the
   head, or a new (topic, publisher): accept and advance.
4. **Commit.** Store the body with its first-acceptance epoch, update the
   tracker, check the parent-hash edges (R7), notify the application (R8),
   forward on the topic's links excluding the arrival link.

**Rejected.** A separate path for recovered messages (they would then need
their own duplicate, cap and forwarding rules, and the CIP gives none: "New
verified messages follow the normal delivery and forwarding rules", CIP l.467).
Checking the tracker before the store (a second distinct message for a
sequence below the floor would then be dropped although its sibling is still
cached and the pair is provable).

**CIP rules.** "A node keeps the message hashes it has seen and drops a message
whose hash it already holds. Suppression is by content hash rather than by the
identifying triple, deliberately … a node MUST NOT forward more than two
messages with distinct signed content for one triple, the pair being proof
enough, and MUST drop further ones" (CIP l.461). "an unverified message must
never be recorded, forwarded, or allowed to occupy the duplicate-suppression
cache" (CIP l.453): the acceptance point is reached only after the four checks.

### R3. Retention is counted in complete epochs from first local acceptance; eviction is eager at the epoch install; a byte budget bounds the store

**Decision.** On acceptance the store records `first_epoch = e` (the node's
current epoch index) and `expires_at = e + R + 1`, where `R` is the topic's
retention read from the current epoch's snapshot, clamped to
`1 ..= max_retention_epochs` (default 64). At the install of epoch `c` every
body with `expires_at <= c` is removed. A duplicate never touches either
field. The publisher timestamp is never read. If the epoch index jumps (node
offline, or a held epoch released, area B's `Overrun`) the same comparison
applies; while an epoch is held the index does not advance and nothing expires.

The store is also bounded in bytes: `stream_max_bytes` per (topic, publisher)
(default 16 MiB) and `store_max_bytes` in total (default 512 MiB). When an
insertion would exceed a bound, bodies are evicted early: from the offending
stream, lowest sequence first, for the per-stream bound; from the stream
holding the most bytes (ties: lowest `StreamKey`), lowest sequence first, for
the total. Early eviction removes the body only; the tracker still knows the
sequence was accepted, so a late duplicate is not re-delivered.

**Rejected.** Lazy eviction "some time after eligibility" (harder to test at
the boundary the CIP's acceptance criteria name, "cache expiry at an epoch
boundary", CIP l.1164; and a peer could not predict what a conforming node
still holds). Expiry by wall-clock or publisher timestamp (forbidden, CIP
l.483). No byte bound (an authorised publisher, or on an open topic any
registered node, could exhaust memory; the CIP defines no payload or rate
limit: "Payload-size and publication-rate limits remain to be defined", CIP
l.831). Evicting globally oldest-first under pressure (lets one flooding
publisher push out every other publisher's messages).

**CIP rules.** "The retention setting, *R*, is an integer count of complete
dissemination epochs following the epoch of a message's first local
acceptance … MUST be at least one" (CIP l.481). "It MUST retain the cached copy
for the remainder of that epoch and throughout epochs *e*first + 1 through
*e*first + *R*. The copy becomes eligible for eviction when epoch *e*first +
*R* + 1 begins. Receiving a duplicate MUST NOT change the recorded
first-acceptance epoch or extend that expiry. The publisher's timestamp MUST
NOT determine cache expiry. A node first accepting the message during recovery
starts its own retention window" (CIP l.483). The byte budget is a stated
departure; see gap G-D7.

### R4. Sequence tracking per (topic, publisher) with a floor; this is the bounded seen store (ADR 0058; closes N-021)

**Decision.** For each (topic, publisher) the node keeps a `StreamTrack`:
`floor`, `head` and the set of missing ranges inside `[floor, head]`. Every
sequence in `[floor, head]` is either missing or accepted; sequences below
`floor` are *settled*: the node will never again accept a message there. The
floor rises by three rules:

- **Window.** `floor >= head - W`, `W = backfill_window` (default 1024
  sequence numbers). Bounds the tracker and the work a late joiner does.
- **Horizon.** At the install of epoch `c`, `floor >= h + 1` where `h` is the
  head the node knew when epoch `c - H` began, `H = R + gap_horizon_extra_epochs`
  (default extra 1). A position that has been missing for `H` complete epochs
  is given up.
- **Count.** At most `max_gaps_per_stream` (default 64) missing ranges; the
  lowest are given up first.

Duplicate suppression is then the store's hash index for bodies still
retained, plus the tracker for everything older. Metadata is `O(streams +
missing ranges)`, each stream entry is a few machine words, and a stream entry
is kept while its publisher remains acceptable on a subscribed topic.

**Rejected.** An LRU or TTL set of hashes (N-021's working suggestion): after
the hash ages out, a replayed old message is indistinguishable from a new one,
is delivered again and forwarded again; any peer that archived valid messages
could replay them for ever. A per-sequence bitmap without a floor (unbounded
for a late joiner seeing sequence 10⁶). Keeping hash tombstones for every
evicted body (linear in history).

**CIP rules.** "A node tracks received sequence numbers and missing ranges per
(topic, publisher)." (CIP l.463.) "The lifetime and persistence of duplicate,
equivocation and gap-tracking metadata after message bodies are evicted remain
to be specified" (CIP l.487): this decision is the reference implementation's
answer; see gaps G-D9 and G-D10.

### R5. Equivocation: two bodies per triple are stored, forwarded and reported; further ones are dropped (closes N-023)

**Decision.** The store's slot entry for a triple records up to two hashes in
acceptance order. The second distinct, validly signed message for a triple is
accepted like any message (cached with its own retention window, delivered,
forwarded), and additionally: the application receives `Equivocation { stream,
sequence, first, second }`; the pair is retrievable through
`Node::equivocation` while both bodies are retained; and, when persistence is
on, the first pair seen per (topic, publisher) per epoch is appended to an
evidence log that the node never evicts. A third distinct message is dropped
before it is stored, delivered or forwarded. The slot entry keeps both hashes
until neither body is held, so the cap survives the eviction of one of the two.
A responder supplies both when they are a publisher's highest cached sequence
(R9) and attaches the sibling in range responses (R10).

**Rejected.** First-seen-wins on the triple (rejected already by ADR 0021 and
forbidden by CIP l.461). Dropping the second from application delivery (the
CIP requires delivery of "each new verified message", l.455, and the
application is the party that must decide what a conflicting publication
means). Blacklisting the publisher (the CIP defines no penalty: "This proposal
does not define those penalties", l.422).

**CIP rules.** "Two validly signed messages with the same topic, publisher and
sequence number but different signed content are evidence of conflicting
publications, called **equivocation**. They are not duplicates." (CIP l.420.)
"both must propagate so that any node holding both can recognise it. Two is
also the ceiling" (CIP l.461). "If it holds two conflicting messages at that
sequence number, it MUST supply both, subject to the existing two-message
limit." (CIP l.467.)

### R6. A gap is suspected on arrival and declared after a grace period; a fill is "late" only if the gap was declared

**Decision.** When a message is accepted above the head (or first for its
stream with a sequence above zero), the positions between are recorded as a
missing range. If the message came by live dissemination or local publish, the
range is *suspected* and becomes *declared* at the first tick at or after
`now + gap_grace_ticks` (default 2) if anything in it is still missing; a
grace of 0 declares at once. If the message came in a catch-up or range
response, the range is declared at once (nothing is in transit). Declaring a
range sends `GapDetected` to the application and makes the range eligible for
range recovery. A message that fills a declared position is delivered with
`late = true`; one that fills a suspected position is an ordinary
out-of-sequence delivery (`late = false`) and produces no gap notification.

**Rejected.** Declaring on arrival always: in a flooding mesh a message
regularly overtakes its predecessor by milliseconds, so the application would
see a `GapDetected`/`GapUpdated` pair, and the node would send a range request,
for most publications. Never notifying until recovery fails: violates the MUST
below.

**CIP rules.** "A later message reveals any missing positions before it. The
node MUST notify the application when a gap is detected and when recovered
messages change or close that gap." (CIP l.463.) "A node MUST deliver each new
verified message to its subscribed application on arrival, with its sequence
number, even if earlier messages are missing." (CIP l.455.) "A missing message
that arrives later and passes the normal checks MUST be delivered with its
sequence number and identified as late; the gap report MUST be updated." (CIP
l.477.) The grace period is gap G-D2.

### R7. The parent-hash chain is checked edge by edge whenever both ends of an edge are held

**Decision.** An *edge* is a pair of consecutive sequence numbers (q-1, q) of
one stream. Whenever a body is stored at q, the node checks the edge below it
and the edge above it, each only if the other end is held:

- below: `message(q).parent` must equal the hash of a body held at q-1 (either
  of the two, if q-1 holds an equivocation);
- above: each body held at q+1 must name as parent the hash of a body held at q;
- root: a message with sequence 0 must carry the zero parent.

A failed check sends `ChainConflict` to the application, once per offending
child message. It never rejects the message: the signature is valid, so the
message is delivered, cached and forwarded. A missing neighbour leaves the
edge unchecked (`ChainStatus::Incomplete`) until the neighbour arrives. The
same function serves live messages, catch-up heads and recovered ranges; a
range's "boundaries" are simply the edges at its ends. The `GapUpdated`
notification for a fill carries `chain: Verified | Incomplete | Conflict`, so a
range with a conflict is never reported as cleanly repaired.

**Rejected.** Comparing with "the most recently delivered message" (forbidden:
"Parent hashes are checked against the preceding sequence number, not the most
recently delivered message", CIP l.475). Dropping a message whose parent does
not match (contradicts "they do not make a valid publisher signature invalid").
Checking only inside range responses (a live message with a wrong parent would
go unreported).

**CIP rules.** "A returned range MUST have consecutive sequence numbers and
matching parent hashes internally, and MUST match any predecessor or successor
the node already holds at its boundaries. Missing boundary messages leave that
chain check incomplete; they do not make a valid publisher signature invalid. A
hash-chain conflict MUST be reported to the application and MUST NOT be
reported as a successfully repaired range." (CIP l.475.) "parent : bytes .size
32 ; hash of the previous message; zero if first" (CIP l.430).

### R8. What the application is told

**Decision.** The core emits `Effect::Notify(AppNotification)`; the shell hands
it to a `NotificationSink` (area E's local interface). The notifications and
their exact meaning:

| Notification | When | Meaning for the application |
| --- | --- | --- |
| `Delivered { message, hash, origin, source, late, conflicts_with }` | every accepted message, on acceptance | the message; `late` iff its position had been reported missing; `conflicts_with` is the other hash if it is the second content for its triple |
| `GapDetected { stream, range }` | a missing range is declared (R6) | these positions are missing |
| `GapUpdated { stream, before, after, chain }` | a fill changed a declared range | replace the missing range `before` by the ranges `after` (empty = closed); `chain` is the state of the edges touching the filled positions |
| `GapUnrecoverable { stream, range, reason, is_final }` | a recovery pass failed (`is_final = false`), or the node gave the positions up (`is_final = true`) | not final: still missing, the node keeps trying; final: remove the positions from the missing set, they will never be delivered |
| `ChainConflict { stream, sequence, message, parent_claimed, predecessors }` | an edge check failed (R7) | the message at `sequence` names a parent that is not the hash of what the node holds at `sequence - 1` |
| `Equivocation { stream, sequence, first, second }` | second distinct content for a triple (R5) | the publisher signed two different messages for this sequence |
| `CatchUpCompleted { topic, epoch, asked, answered }` | a catch-up round ended (R9) | heads were compared with `answered` of `asked` peers; not proof of completeness |

The application can rebuild the full missing set of a stream from the
notifications alone: `GapDetected` adds positions, `GapUpdated` replaces
`before` by `after`, a final `GapUnrecoverable` removes positions (which need
not have been reported before: positions older than the backfill window are
reported final directly). `Node::gap_report` returns the same set on demand.

**Rejected.** A single "gap report" notification carrying the whole list on
every change (large for streams with many ranges, and the application cannot
tell what changed). Polling getters only (the CIP says "MUST notify").
Buffering for in-order delivery ("The application is responsible for buffering
if it needs in-order delivery", CIP l.455).

**CIP rules.** CIP l.463, l.475, l.477 as quoted under R6 and R7, and "If the
recovery attempt cannot obtain a missing range, the node MUST report that range
as currently unrecoverable and continue delivering newer messages. This report
describes the attempt's outcome, not proof that the content no longer exists."
(CIP l.477.)

### R9. Catch-up discovery: on the first links of each epoch, from three peers, own selections first; refreshed periodically (ADR 0059)

**Decision.** For each subscribed live topic the node runs a *catch-up round*:
it sends `CatchUpRequest { topic }` to peers holding an `Active` link on that
topic and processes the returned head messages through the acceptance point.

- **When.** A round starts at every epoch install (which covers node start:
  the first install is a rotation from nothing) and then every
  `catchup_refresh_ticks` (default 600; 0 disables refresh) within the epoch.
- **Whom and how many.** In an install round the node asks each peer *it
  selected itself* as that link becomes `Active`, until `catchup_peers`
  (default 3) have been asked. If, `catchup_fallback_ticks` (default 5) after
  the round began, fewer have been asked, it fills up from the other `Active`
  links on the topic in round-robin order. A peer that times out, answers
  `Busy` or is struck (R11) is replaced, up to `catchup_peers_max` (default 6)
  peers per round. A refresh round asks one peer, the next in round-robin
  order.
- **What is returned.** For each publisher on the topic for which the
  responder holds a cached body, the body with the highest sequence number, and
  both bodies if that slot holds an equivocation. Publishers are returned in
  ascending raw-key order, at most 64 publishers and 262,144 bytes per
  response; a truncated response carries `next`, which the requester passes as
  `after` in the follow-up request to the same peer (stateless pagination).
- **Completion.** When every asked peer has answered its last page or failed,
  the application receives `CatchUpCompleted`.

**Rejected.** Asking every link (17 links mean 17 full head lists per topic per
epoch for no added assurance once three independent peers agree). Asking the
first links to become active regardless of who initiated them (an adversary
can race to be admitted first and return stale heads; a node's own selections
are the links the gate and private randomness protect). Returning bare
(publisher, sequence, hash) summaries (forbidden as evidence: "A bare sequence
number or message hash is not sufficient evidence of a publication", CIP
l.467). Catch-up only at rotation (with the decided testnet beacon an epoch is
at least five days, so a missed final publication would stay undetected for
days).

**CIP rules.** "As links for a new epoch become available, a node MUST attempt
catch-up discovery on each live topic it subscribes to. It SHOULD ask several
peers for the latest signed messages in their caches for each publisher on the
topic. The query covers the topic, including publishers the requester has not
previously heard from." (CIP l.465.) "A responding peer MUST supply the cached
message with the highest sequence number for each publisher covered by the
response. … The recipient MUST apply the normal topic, authorisation,
revocation and signature checks before using a returned message to update its
sequence or gap state." (CIP l.467.) "An empty or incomplete response MUST NOT
be treated as proof that no publications were missed." (CIP l.469.)

### R10. Range recovery: 64-sequence chunks, newest first, one peer at a time, three peers per pass

**Decision.** For each declared missing range the node requests the *top
chunk*, the highest `MAX_RANGE_LEN = 64` positions of the range, with
`RangeRequest { topic, publisher, first, last }`, from one peer at a time:

- **Peer order.** The peer that delivered the message which revealed the gap,
  if it is still linked; then the topic's `Active` peers in round-robin order
  (a per-topic cursor over `PeerId` order). Peers already asked for this range
  in the current pass, struck peers, and peers with `max_inflight_per_peer`
  (2) requests outstanding are skipped.
- **Outcome per request.** New messages accepted: the range shrinks or splits,
  the asked set is cleared, and the scheduler continues with the new top chunk
  (the same peer may be asked again). `Empty`, `Busy`, a timeout
  (`request_timeout_ticks`, default 10), or a response that adds nothing: the
  peer joins the range's asked set and the next peer is tried.
- **Giving up for now.** When `range_peers_per_pass` (default 3) peers are in
  the asked set, or no eligible peer remains, the *whole* range (the top chunk
  and everything below it) is reported `GapUnrecoverable { is_final: false }`
  and parked: for `retry_ticks` (default 60) if unasked peers remain, else for
  `reask_ticks` (default 1800), after which the asked set is cleared. Every
  epoch install clears the parking and the asked set, so the new epoch's links
  are tried at once.
- **Giving up for good.** When the floor passes the positions (R4):
  `GapUnrecoverable { is_final: true }`.
- **Pacing.** At most `max_inflight_total` (default 8) requests outstanding.

The responder returns the *highest* consecutive, parent-linked run it holds
inside `[first, last]` (R12). Newest-first with highest-run responses means
every returned run is anchored by the successor the requester already holds
(the message that revealed the gap), and a requester facing a gap older than
anyone's retention stops after one empty chunk instead of walking the history.

**Rejected.** Asking several peers in parallel for the same chunk (doubles or
triples the bytes transferred in the common case that the first peer has the
range; this is the amplification the limits exist to prevent). Requesting the
whole range in one message (unbounded response). Oldest-first (a late joiner
would issue requests for positions nobody retains before reaching the ones
they do). Random peer choice (needs a random generator inside `apply`; the
round-robin cursor is deterministic, spreads load evenly and gives no
advantage to a peer that grinds a low key).

**CIP rules.** "A node requests a missing range for that (topic, publisher)
from its peers and SHOULD request from several. Every returned message MUST
pass the normal topic, authorisation, revocation and signature checks." (CIP
l.471.) "Retry limits and recovery timeouts remain part of the recovery
exchange specification." (CIP l.477.) Asking peers in turn until one supplies
the range is this design's reading of "several"; see gap G-D4.

### R11. Response validation: solicited, structurally exact, then the normal checks per message, then the chain

**Decision.** A response is processed only if its `request_id` matches an
outstanding request sent to the same peer. Then, in order: (1) the structural
rules of section 3.6 (counts, bounds, topic and publisher equal to the
request's, consecutive sequences, internal parent links, ordering); any
violation discards the whole response and *strikes* the peer (it is not asked
again this epoch). (2) Each message whose hash is already stored is skipped.
(3) Each remaining message passes the four normal checks; a signature failure
severs the link to that peer exactly as on the live path
(`Effect::Misbehaved`, `src/state.rs:1093-1112`) and stops processing; an
authorisation or revocation failure stops processing of that publisher's
messages without penalty (nodes at different chain positions may disagree,
CIP l.597). (4) Each accepted message enters the acceptance point (R2), which
applies the cap and the edge checks of R7 against whatever the node already
holds at the range's boundaries.

**Rejected.** Accepting the valid prefix of a structurally invalid range (an
honest responder never produces one, because R12 cuts the run at a chain
break, so nothing is lost by refusing; and it removes any incentive to probe).
Penalising authorisation failures (a publisher's node may have retired since
the message was cached; the responder is not at fault).

**CIP rules.** CIP l.467, l.471, l.475 as quoted above; "Revocation checks also
apply to recovered messages." (CIP l.473.)

### R12. What is served, what is refused, and the limits that stop amplification

**Decision.** A node answers a request only when **all** hold: recovery is on;
the sender holds an `Active` link with the node on the request's topic (either
direction); the request's epoch index equals the node's; the request is well
formed (`first <= last`, `last - first < 64`). Otherwise it is dropped without
reply (a malformed one also strikes the sender). A served request is charged
against two token buckets, one per peer and one global:

| Limit | Default | Enforced by |
| --- | --- | --- |
| Sequences per range request | 64 | responder (drop) and requester |
| Messages per range response | 64 in the run + at most one sibling each | responder; requester rejects more |
| Publishers per catch-up response | 64 (at most 128 messages) | responder; requester rejects more |
| Bytes of embedded messages per response | 262,144 | responder; requester rejects more |
| Cost of any request, served or not | 512 bytes | responder buckets |
| Per-peer bucket | capacity 4 MiB, refill 65,536 bytes per tick | responder |
| Global bucket | capacity 16 MiB, refill 1 MiB per tick | responder |
| Outstanding requests | 8 total, 2 per peer | requester |
| Pages per peer per catch-up round | 256 | requester |
| Unsolicited or oversized responses | dropped before any signature check | requester |

A request that finds its bucket short is answered `Busy` (at most one `Busy`
per peer per tick; further ones are dropped silently). The response is built
within `min(peer bucket, global bucket, 262,144)` bytes. Never served: bodies
past their retention, bodies of a publisher that is not currently acceptable
on the topic (not authorised in the snapshot, or revoked at the tip; such
bodies are purged, R16), anything to a peer without a current link.

Only linked peers can ask, so at most *k* + *C* peers per topic can draw on a
node; each can draw at most `capacity + refill × elapsed` bytes, the node as a
whole at most the global bucket; a response is never larger than 262,144 bytes
for a request of about 80 bytes, and that ratio is paid for from the buckets.

**Rejected.** Serving any registered node (an unlinked identity could draw on
every node of a topic at once; the gate and the cap would no longer bound who
can load whom). Silent drop instead of `Busy` (the requester would wait out a
timeout before trying the next peer). Signing requests (R13).

**CIP rules.** "A node requests a missing range … from its peers" (CIP l.471);
"Request and response formats, response completeness and pagination, retry
timing and resource limits remain part of the activation requirements" (CIP
l.469); "They MUST NOT forward messages over links derived for an epoch that
has ended." (CIP l.412) is why the epoch index is checked and why outstanding
requests are forgotten at an install.

### R13. The four recovery messages are unsigned and rely on the session; requests carry the epoch index

**Decision.** `CatchUpRequest`, `CatchUpResponse`, `RangeRequest`,
`RangeResponse` carry no signature of their own. A request is attributed to
the transport session's verified peer identity (area C); the content of a
response is authenticated by the publisher signatures of the messages inside
it. Requests carry the requester's epoch index and a requester-chosen `u64`
request id; responses echo the id and carry neither topic nor publisher (the
requester reads them from its own outstanding-request table and checks every
embedded message against them).

**Rejected.** A node signature on each request or response under a new domain
tag (adds a signature and a verification per exchange and authenticates
nothing the session and the publisher signatures do not; non-repudiation of a
request has no consumer). Echoing topic and publisher in responses (redundant,
and one more consistency rule to get wrong).

**CIP rule.** "A returned valid message shows that its publisher used that
sequence number" (CIP l.469): the evidence is the publisher's signature, not
the responder's word.

### R14. Time enters the core as ticks

**Decision.** All recovery timers are counted in *ticks*: the values area B's
`Event::SlotTick { slot }` delivers (one per slot; one second on the devnet
and on Cardano testnets). `recovery::on_tick(state, now)` is called from that
arm. The recovery state stores the last tick seen and computes deadlines from
it; no handler reads a clock.

**Rejected.** A second clock event owned by this area (two time bases in one
core). Milliseconds from the shell on every event (every `MessageReceived`
would carry a timestamp and the state tests would have to supply them).

**Rule.** Constitution, Engineering Standards: "time-sensitive logic uses an
injected clock"; binding constraint 3.

### R15. Persistence is optional and has three levels (ADR 0058)

**Decision.** `PersistenceMode::{Off, TrackerOnly, TrackerAndBodies}`. The core
emits `Effect::Persist(PersistOp)`; the shell executes it through a
`RecoveryPersistence` implementation (files under the node's data directory).
What is restored is handed to the core at construction and applied at the
first epoch install.

| Level | Survives a restart | Consequence after a restart |
| --- | --- | --- |
| `Off` | nothing | every stream is new: retained history that peers still hold is re-delivered to the application (flagged late where it fills the backfill window); the node serves nothing until it re-accepts |
| `TrackerOnly` | floors, heads, missing ranges, publisher cursors, equivocation log | no re-delivery of sequences accepted before the last snapshot; the node cannot serve earlier bodies |
| `TrackerAndBodies` | the above and the cached bodies with their first-acceptance epochs | retention windows continue; the node serves as before |

The tracker snapshot is written at every epoch install, on graceful shutdown,
and every `snapshot_interval_ticks` (default 30) while dirty. Across a crash,
delivery to the application is therefore at-least-once for messages accepted
since the last snapshot. The publisher cursor (R17) is the one write that is
synchronous and fatal on failure.

**Rejected.** A database dependency (the data is an append-only body log per
epoch plus one small snapshot; the constitution asks for few dependencies).
Persisting through a side channel outside effects (the core would not know
what is durable). Re-verifying signatures of restored bodies (the data
directory is inside the node's trust boundary, like the key file; authorisation
and revocation are re-checked at restore because the registry may have
changed).

**CIP rule.** "Specify how duplicate, equivocation and gap-tracking metadata
persists or expires after message bodies are evicted, including behaviour after
restart." (CIP l.1165, an open acceptance criterion; this is the reference
implementation's answer.)

### R16. Revocation, loss of authorisation and topic end purge the cache and park the gaps

**Decision.** Whenever the set of acceptable publishers can have changed (an
epoch install; area B's confirmed-tip update), the node sweeps its streams. For
a stream whose publisher is no longer acceptable on its topic: its bodies are
removed from the store (they would be rejected by every recipient), its
declared missing ranges are parked with `GapUnrecoverable { reason:
PublisherNotAcceptable, is_final: false }`, and no request is issued for it
while that holds. For a topic that is no longer subscribed and live at an
install: bodies and tracker entries are removed and declared ranges are
reported final with reason `TopicEnded`. Messages already delivered are not
retracted.

**Rejected.** Continuing to serve a revoked key's cached messages (spreads
content signed by a key the owner has withdrawn, to recipients that must
reject it). Recovery after topic end from former peers (unspecified, CIP l.613;
left out).

**CIP rules.** "Once a publisher key's revocation takes effect, nodes reject
newly received messages signed by that key on the topic, including messages
published before revocation. A gap may therefore remain unrecoverable while the
key is revoked, even when peers still have the missing messages cached. The
protocol does not retract messages already delivered to an application." (CIP
l.473.) "From *e*end the topic MUST be excluded from topology derivation, and
nodes MUST drop their subscriptions and tear down their links for it" (CIP
l.604).

### R17. The publisher's own sequence and parent are a durable cursor

**Decision.** For every stream the node publishes locally it keeps
`PublisherCursor { next_sequence, last_hash }`, updated at the acceptance point
and written ahead: `Effect::Persist(PublisherCursor)` precedes the forwarding
effects of the same publication, the shell makes it durable before executing
them, and a failed write stops the node. `Recovery::next_publication` gives
area E's publish handler the sequence and parent to sign. With no cursor (first
run, or a lost data directory) it answers `CatchUpPending` until the first
catch-up round on that topic has completed in this process, then resumes after
the highest own message that round revealed, or at sequence 0.

**Rejected.** Letting the application supply sequence numbers (today's
`Node::publish(SignedMessage)`, `src/node.rs:293-295`, stays for pre-signed
injection, but a node-signed publish must not depend on the application
remembering a counter). Resuming from the tracker alone without waiting for
catch-up (a restart with a lost directory would start again at 0 and the
publisher would equivocate against itself).

**CIP rule.** "Sequence numbers begin at zero and increase by one for each new
message that publisher publishes on the topic. A publisher MUST NOT publish
different signed content under the same sequence number on the same topic."
(CIP l.418.)

---

## 2. Exact Rust

### 2.1 Module and file layout

```
src/recovery/                 no access to NodeState; pure data and policy
  mod.rs          NEW  Recovery (the state container), re-exports, protocol constants
  config.rs       NEW  RecoveryConfig, DeliveryRecord, PersistenceMode, RecoveryConfigError
  types.rs        NEW  StreamKey, SeqRange, Tick, AppNotification and its parts, GapEntry, RecoveryStatus
  store.rs        NEW  MessageStore, SlotEntry, SlotVerdict
  tracker.rs      NEW  StreamTrack, MissingRange, SlotClass, TrackEvent
  chain.rs        NEW  edge checks
  wire.rs         NEW  RecoveryMessage and the four bodies; CBOR body encode/decode (CIP profile)
  serve.rs        NEW  ServeBudget, serve_range, serve_heads
  requester.rs    NEW  Pending, CatchUpRound, peer choice, structural validation of responses
  persist.rs      NEW  PersistOp, TrackerSnapshot, RestoredRecovery, RecoveryPersistence,
                       FilePersistence, MemoryPersistence, NoPersistence, file formats
  test_support.rs NEW  (cfg(test)) ChainScript, MiniNet
src/state/recovery.rs  NEW  the glue that needs NodeState's private fields: accept,
                            handle_message, on_tick, on_link_active, on_epoch_installed,
                            on_authorisation_changed, check_recovered, schedule
src/state/tests/recovery/  NEW  state-machine tests (accept.rs, gaps.rs, chain.rs, catchup.rs,
                                range.rs, serve.rs, epoch.rs, persist.rs)
tests/recovery_*.rs    NEW  multi-node tests over InMemoryNetwork
docs/decisions/0058-message-store-retention-and-sequence-tracking.md   NEW
docs/decisions/0059-catch-up-and-range-recovery-exchange.md            NEW
```

### 2.2 Shared types (`src/recovery/types.rs`)

```rust
/// The core's time unit: one value of area B's slot tick.
pub type Tick = u64;

/// One publisher's message stream on one topic.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StreamKey { pub topic: TopicId, pub publisher: PublisherId }

/// An inclusive, non-empty range of sequence numbers (`first <= last`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SeqRange { pub first: u64, pub last: u64 }
impl SeqRange {
    #[must_use] pub fn new(first: u64, last: u64) -> Option<Self>;   // None if first > last
    #[must_use] pub fn len(&self) -> u64;                            // last - first + 1, saturating
    #[must_use] pub fn contains(&self, sequence: u64) -> bool;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliverySource { Publish, Dissemination, CatchUp, Recovery }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainStatus { Verified, Incomplete, Conflict }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnrecoverableReason {
    NoPeerHadIt,            // a pass of range_peers_per_pass peers returned nothing
    NoPeers,                // no eligible linked peer
    PublisherNotAcceptable, // not authorised in the snapshot, or revoked at the tip
    BeyondBackfillWindow,   // final: older than head - backfill_window
    HorizonPassed,          // final: missing for H complete epochs
    TooManyGaps,            // final: max_gaps_per_stream exceeded
    TopicEnded,             // final: topic no longer subscribed and live
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delivery {
    pub message: SignedMessage,
    pub hash: MessageHash,
    pub origin: Origin,                      // existing type, src/received.rs:11-19
    pub source: DeliverySource,
    pub late: bool,
    pub conflicts_with: Option<MessageHash>,
    pub first_epoch: EpochIndex,
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppNotification {
    Delivered(Box<Delivery>),
    GapDetected { stream: StreamKey, range: SeqRange },
    GapUpdated { stream: StreamKey, before: SeqRange, after: Vec<SeqRange>, chain: ChainStatus },
    GapUnrecoverable { stream: StreamKey, range: SeqRange, reason: UnrecoverableReason, is_final: bool },
    ChainConflict {
        stream: StreamKey,
        sequence: u64,                       // the child's sequence
        message: MessageHash,                // the child's hash
        parent_claimed: Option<MessageHash>, // None = the zero parent
        predecessors: Vec<MessageHash>,      // hashes held at sequence - 1; empty for the root rule
    },
    Equivocation { stream: StreamKey, sequence: u64, first: MessageHash, second: MessageHash },
    CatchUpCompleted { topic: TopicId, epoch: EpochIndex, asked: u8, answered: u8 },
}

/// One entry of a stream's gap report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GapEntry { pub range: SeqRange, pub declared: bool, pub unrecoverable: Option<UnrecoverableReason> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EquivocationEvidence { pub first: SignedMessage, pub second: SignedMessage }

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveryStatus {
    pub streams: usize, pub cached_messages: usize, pub cached_bytes: u64,
    pub declared_gaps: usize, pub outstanding_requests: usize, pub struck_peers: usize,
}

/// The shell-side consumer of notifications (area E implements it over the local interface).
pub trait NotificationSink: Send + Sync + 'static {
    fn notify(&self, notification: AppNotification);
}
```

Protocol constants (`src/recovery/mod.rs`). Both ends must respect them; they
are not configuration:

```rust
pub const MAX_RANGE_LEN: u64 = 64;             // sequences per RangeRequest
pub const MAX_RUN_MESSAGES: usize = 64;        // messages in RangeResponse.run
pub const MAX_HEAD_PUBLISHERS: usize = 64;     // publishers per CatchUpResponse
pub const MAX_RESPONSE_BYTES: usize = 262_144; // sum of the sizes of the embedded messages
pub const REQUEST_COST_BYTES: u64 = 512;
pub const STORED_OVERHEAD_BYTES: usize = 256;  // accounting size of a body = payload length + this
```

"Size of an embedded message" is the length of its CBOR encoding in the CIP
profile (`cip::message::encode_cbor`, at most `MAX_ENCODED_LEN = 65,728`) and
`payload length + 256` in the prototype profile. Two maximum-size conflicting
heads (131,456 bytes) fit one response.

### 2.3 Configuration (`src/recovery/config.rs`)

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryRecord { Both, NotificationsOnly }   // Both also appends to NodeState.received

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceMode { Off, TrackerOnly, TrackerAndBodies }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryConfig {
    pub gap_grace_ticks: u64,             // 2
    pub request_timeout_ticks: u64,       // 10
    pub range_peers_per_pass: u8,         // 3
    pub retry_ticks: u64,                 // 60
    pub reask_ticks: u64,                 // 1800
    pub catchup_peers: u8,                // 3
    pub catchup_peers_max: u8,            // 6
    pub catchup_fallback_ticks: u64,      // 5
    pub catchup_refresh_ticks: u64,       // 600; 0 = no refresh rounds
    pub catchup_max_pages: u16,           // 256
    pub max_inflight_total: u8,           // 8
    pub max_inflight_per_peer: u8,        // 2
    pub backfill_window: u64,             // 1024
    pub gap_horizon_extra_epochs: u64,    // 1
    pub max_gaps_per_stream: usize,       // 64
    pub max_streams_per_topic: usize,     // 65_536
    pub default_retention_epochs: u64,    // 2; used only when the topic entry carries no retention
    pub max_retention_epochs: u64,        // 64
    pub store_max_bytes: u64,             // 536_870_912
    pub stream_max_bytes: u64,            // 16_777_216
    pub serve_peer_capacity_bytes: u64,   // 4_194_304
    pub serve_peer_refill_bytes: u64,     // 65_536 per tick
    pub serve_global_capacity_bytes: u64, // 16_777_216
    pub serve_global_refill_bytes: u64,   // 1_048_576 per tick
    pub delivery_record: DeliveryRecord,  // Both
    pub persistence: PersistenceMode,     // Off
    pub snapshot_interval_ticks: u64,     // 30
}
impl Default for RecoveryConfig { /* the values above */ }

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum RecoveryConfigError {
    #[error("{name} must be at least {min}")] TooSmall { name: &'static str, min: u64 },
    #[error("stream_max_bytes must not exceed store_max_bytes")] StreamExceedsStore,
    #[error("catchup_peers_max must be at least catchup_peers")] CatchUpPeerBounds,
}
impl RecoveryConfig {
    /// Minimums: request_timeout_ticks, range_peers_per_pass, catchup_peers, max_inflight_total,
    /// max_inflight_per_peer, backfill_window, max_gaps_per_stream, max_streams_per_topic,
    /// default_retention_epochs, max_retention_epochs >= 1; retry_ticks, reask_ticks >= 1;
    /// stream_max_bytes >= 2 * (65_536 + 256); serve_peer_capacity_bytes and
    /// serve_global_capacity_bytes >= MAX_RESPONSE_BYTES + REQUEST_COST_BYTES.
    pub fn validate(&self) -> Result<(), RecoveryConfigError>;
}
```

The runtime binary (area E) sets `delivery_record = NotificationsOnly` so
`received` does not grow in a long-running process; library and test use keeps
`Both`, so `Node::received_messages` keeps working.

### 2.4 The message store (`src/recovery/store.rs`)

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotVerdict {
    Duplicate,                       // this hash is recorded in the slot
    First,                           // no slot entry
    Conflict { other: MessageHash }, // one other hash recorded: this is the second
    Excess,                          // two other hashes recorded
}

#[derive(Clone, Debug)]
pub(crate) struct SlotEntry {
    hashes: [Option<MessageHash>; 2],     // acceptance order; never cleared while the entry lives
    held: [bool; 2],                      // whether the body is still in `bodies`
    conflict_reported: [bool; 2],         // ChainConflict already sent for this child
}

struct Stored {
    message: SignedMessage,
    first_epoch: EpochIndex,
    expires_at: EpochIndex,               // first_epoch + R + 1
    size: usize,                          // payload length + STORED_OVERHEAD_BYTES
}

pub(crate) struct MessageStore {
    bodies: HashMap<MessageHash, Stored>,                      // lookups only; never iterated for a decision
    slots: BTreeMap<StreamKey, BTreeMap<u64, SlotEntry>>,
    expiry: BTreeMap<EpochIndex, Vec<MessageHash>>,            // keyed by expires_at
    bytes_total: u64,
    bytes_by_stream: BTreeMap<StreamKey, u64>,
    store_max_bytes: u64,
    stream_max_bytes: u64,
}

impl MessageStore {
    pub(crate) fn new(store_max_bytes: u64, stream_max_bytes: u64) -> Self;
    pub(crate) fn contains(&self, hash: &MessageHash) -> bool;
    pub(crate) fn get(&self, hash: &MessageHash) -> Option<&SignedMessage>;
    pub(crate) fn verdict(&self, stream: &StreamKey, sequence: u64, hash: &MessageHash) -> SlotVerdict;
    /// Precondition: verdict is First or Conflict. Evicts early if a byte bound requires it and
    /// returns the hashes evicted. `retention` is already clamped.
    pub(crate) fn insert(&mut self, stream: &StreamKey, hash: MessageHash, message: SignedMessage,
                         first_epoch: EpochIndex, retention: u64) -> Vec<MessageHash>;
    /// Remove every body with expires_at <= current. Returns the number removed.
    pub(crate) fn evict_expired(&mut self, current: EpochIndex) -> usize;
    pub(crate) fn purge_stream(&mut self, stream: &StreamKey) -> usize;
    pub(crate) fn purge_topic(&mut self, topic: &TopicId) -> usize;
    /// Hashes recorded at the slot (held or not), acceptance order.
    pub(crate) fn slot_hashes(&self, stream: &StreamKey, sequence: u64) -> Vec<MessageHash>;
    /// Bodies held at the slot, acceptance order.
    pub(crate) fn slot_bodies(&self, stream: &StreamKey, sequence: u64) -> Vec<(&MessageHash, &SignedMessage)>;
    /// Highest sequence <= upto with at least one held body.
    pub(crate) fn highest_held(&self, stream: &StreamKey, upto: u64) -> Option<u64>;
    /// Streams of `topic` with at least one held body, ascending publisher key, strictly after `after`.
    pub(crate) fn streams_of_topic<'a>(&'a self, topic: &TopicId, after: Option<&PublisherId>)
        -> impl Iterator<Item = &'a StreamKey>;
    pub(crate) fn mark_conflict_reported(&mut self, stream: &StreamKey, sequence: u64, hash: &MessageHash) -> bool; // false if already
    pub(crate) fn min_first_epoch(&self) -> Option<EpochIndex>;
    pub(crate) fn len(&self) -> usize;
    pub(crate) fn bytes(&self) -> u64;
}
```

Invariants (tested): a hash is in `bodies` iff it is `held` in exactly one slot
entry; a slot entry exists iff at least one of its bodies is held; `bytes_total`
equals the sum of `size`; `bytes_by_stream[s] <= stream_max_bytes` and
`bytes_total <= store_max_bytes` after every `insert`; `expires_at` and
`first_epoch` of a stored body never change.

When a body leaves (expiry, early eviction, purge) its `held` flag is cleared;
if the entry's other body is still held the entry and both hashes stay (the cap
survives); otherwise the entry is removed and the tracker alone remembers the
sequence.

`SlotVerdict` is area A's `TripleVerdict` (their section 7); `MessageStore::verdict`
is their `admit_triple` without the mutation.

### 2.5 The tracker (`src/recovery/tracker.rs`)

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotClass {
    New,                          // no track for the stream
    Settled,                      // sequence < floor
    Ahead,                        // sequence > head
    Missing { declared: bool },   // inside a missing range
    Accepted,                     // in [floor, head], not missing
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Declared { Suspected { declare_at: Tick }, Declared }

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Attempt {
    Idle,
    InFlight { request_id: u64 },
    Parked { reason: UnrecoverableReason, until: Tick },
}

#[derive(Clone, Debug)]
pub(crate) struct MissingRange {
    pub last: u64,                    // inclusive; the map key is `first`
    pub declared: Declared,
    pub attempt: Attempt,
    pub asked: BTreeSet<PeerId>,      // peers that yielded nothing in the current pass
    pub hint: Option<PeerId>,         // the peer whose delivery revealed the range
    pub reported: bool,               // GapUnrecoverable(non-final) sent since the last progress
}

#[derive(Clone, Debug)]
pub(crate) struct StreamTrack {
    pub floor: u64,
    pub head: u64,
    pub missing: BTreeMap<u64, MissingRange>,          // disjoint, non-adjacent, within [floor, head)
    pub epoch_heads: VecDeque<(EpochIndex, u64)>,      // head known when each epoch began; ascending
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TrackEvent {
    Detected(SeqRange),
    Updated { before: SeqRange, after: Vec<SeqRange> },
    Finalised { range: SeqRange, reason: UnrecoverableReason },
}

impl StreamTrack {
    pub(crate) fn classify(track: Option<&StreamTrack>, sequence: u64) -> SlotClass;
    /// First message of a stream, or a message above the head.
    pub(crate) fn advance(track: &mut Option<StreamTrack>, sequence: u64, now: Tick, immediate: bool,
                          hint: Option<PeerId>, cfg: &RecoveryConfig) -> Vec<TrackEvent>;
    /// A message inside a missing range. Precondition: classify == Missing.
    pub(crate) fn fill(&mut self, sequence: u64) -> Vec<TrackEvent>;
    /// Suspected ranges whose declare_at <= now become Declared.
    pub(crate) fn declare_due(&mut self, now: Tick) -> Vec<TrackEvent>;
    /// Horizon rule at the install of `current`; then records (current, head).
    pub(crate) fn on_epoch(&mut self, current: EpochIndex, horizon_epochs: u64) -> Vec<TrackEvent>;
    pub(crate) fn raise_floor(&mut self, floor: u64, reason: UnrecoverableReason) -> Vec<TrackEvent>;
    pub(crate) fn report(&self) -> Vec<GapEntry>;
}
```

Exact rules:

- `advance`, stream absent (`sequence = q`): candidate range `[0, q-1]` if
  `q > 0`; `floor = 0`; `head = q`.
  Stream present, `q > head`: candidate `[head+1, q-1]` if `q > head + 1`;
  `head = q`.
  Then `new_floor = max(floor, head.saturating_sub(backfill_window))`. If
  `new_floor > floor`: `raise_floor(new_floor, BeyondBackfillWindow)`, and the
  part of the candidate below `new_floor` is emitted as
  `Finalised { .., BeyondBackfillWindow }` without ever being inserted. The
  part of the candidate at or above `new_floor`, if not empty, is inserted
  with `declared = Declared` and a `Detected` event when `immediate` is true or
  `gap_grace_ticks == 0`, else `Suspected { declare_at: now + gap_grace_ticks }`
  and no event. `hint` is stored on the new range. Finally, while
  `missing.len() > max_gaps_per_stream`: `raise_floor(lowest.last + 1, TooManyGaps)`.
- `fill(q)`: remove the range `[a, b]` containing `q`; insert `[a, q-1]` and
  `[q+1, b]` where not empty, each inheriting `declared`, `asked`, `hint`, with
  `attempt = Idle` and `reported = false`, except that a part keeps
  `InFlight { request_id }` if that request's chunk lies inside it. If the
  range was `Declared`: one `Updated { before: [a,b], after }` event.
- `raise_floor(f, reason)`: for every missing range with `first < f`: emit
  `Finalised { range: [first, min(last, f-1)], reason }`; drop it or trim it to
  start at `f`. Set `floor = f`. (Emitted for suspected ranges too: a final
  report is allowed for positions never reported.)
- `on_epoch(c, H)`: let `(_, h)` be the latest entry of `epoch_heads` with
  epoch `<= c - H` (none if `c < H` or no such entry). If found and
  `h + 1 > floor`: `raise_floor(h + 1, HorizonPassed)`. Drop entries older than
  that one. Push `(c, head)`.
- Invariant after every operation: `floor <= first <= last < head` for every
  range; ranges disjoint and separated by at least one accepted sequence;
  `head - floor <= backfill_window`.

Worked example, `R = 2`, extra 1, so `H = 3`. A gap is revealed during epoch
10 when the head reaches 50. Install of 11 records `(11, 50)`. Installs of 12
and 13 find no entry with epoch `<= 9` and `<= 10`. Install of 14 finds
`(11, 50)`: the floor becomes 51 and whatever is still missing at or below 50
is reported final. Peers that accepted those messages in epoch 10 held them
through epoch 12; the node kept asking through epoch 13.

### 2.6 Chain checks (`src/recovery/chain.rs`)

```rust
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Conflict {
    pub sequence: u64, pub message: MessageHash,
    pub parent_claimed: Option<MessageHash>, pub predecessors: Vec<MessageHash>,
}
pub(crate) struct EdgeReport { pub conflicts: Vec<Conflict>, pub below_checked: bool, pub above_checked: bool }

/// Called after `hash` (sequence `q`, parent `parent`) was inserted into `store`.
/// `hash_of` is the profile's message hash.
pub(crate) fn check_edges(store: &mut MessageStore, stream: &StreamKey, q: u64, hash: &MessageHash,
                          parent: Option<&MessageHash>) -> EdgeReport;
```

1. If `q == 0`: conflict iff `parent.is_some()`; `below_checked = true`.
2. If `q > 0`: `preds = store.slot_hashes(stream, q-1)`. Empty: `below_checked =
   false`. Else `below_checked = true` and conflict iff `parent` is `None` or
   not in `preds`.
3. For each body `(h', m')` held at `q+1`: `above_checked = true`; conflict
   (for the child `h'`) iff `m'.parent` is not in `store.slot_hashes(stream, q)`.
4. Each conflict is kept only if `store.mark_conflict_reported(child slot,
   child hash)` returns true (reported once).

`ChainStatus` of a fill: `Conflict` if any conflict was found for it;
else `Verified` if `below_checked && above_checked`; else `Incomplete`. For a
batch (one response) the status of a `GapUpdated` is the worst over the
messages that filled positions of its `before` range (`Conflict` > `Incomplete`
> `Verified`).

`PlainMessage::parent_hash` (`src/message.rs:184`) is `Option<MessageHash>`
with `None` standing for the zero parent, which is what the two profiles'
preimages already encode (`src/message.rs:224`).

### 2.7 Wire messages (`src/recovery/wire.rs`, `src/message.rs`)

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseStatus { Complete = 0, Partial = 1, Empty = 2, Busy = 3 }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatchUpRequest { pub request_id: u64, pub epoch: EpochIndex, pub topic: TopicId,
                            pub after: Option<PublisherId> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatchUpResponse { pub request_id: u64, pub status: ResponseStatus,
                             pub heads: Vec<SignedMessage>, pub next: Option<PublisherId> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangeRequest { pub request_id: u64, pub epoch: EpochIndex, pub topic: TopicId,
                          pub publisher: PublisherId, pub first: u64, pub last: u64 }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangeResponse { pub request_id: u64, pub status: ResponseStatus,
                           pub run: Vec<SignedMessage>, pub conflicts: Vec<SignedMessage> }

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryMessage {
    CatchUpRequest(CatchUpRequest), CatchUpResponse(CatchUpResponse),
    RangeRequest(RangeRequest),     RangeResponse(RangeResponse),
}

// src/message.rs — one new variant
pub enum Message { /* existing variants */ Recovery(RecoveryMessage) }
```

No new `Event` variant: ticks come through area B's `SlotTick`, the epoch
through B's install hook, restored state through the constructor.

New `Effect` variants (`src/state.rs:419`):

```rust
pub(crate) enum Effect {
    Send { to: PeerId, message: Message },                                   // unchanged
    Misbehaved { peer: PeerId, topic: TopicId, kind: LinkKind, cause: &'static str }, // unchanged
    /// Tell the application something (R8).
    Notify(AppNotification),
    /// Make something durable (R15). Emitted only when persistence is on.
    Persist(PersistOp),
}
```

**Byte layout of the four bodies (CIP profile).** Deterministic CBOR as area A
fixes for the message itself: definite-length arrays, shortest-form unsigned
integers, definite-length byte strings, `null` = `f6`, nothing after the last
item. Each embedded message is a byte string containing the message's own
encoding (`cip::message::encode_cbor`, the seven-element array of CIP
l.427-435), so the decoder checks its length against `MAX_ENCODED_LEN` and
hands it to `cip::message::decode_cbor` unchanged.

```cddl
catch_up_request =
  [ request_id : uint               ; requester-chosen; echoed
  , epoch      : epoch_no           ; the requester's current epoch
  , topic      : topic_id
  , after      : null / publisher_key   ; exclusive lower bound on publisher keys
  ]

catch_up_response =
  [ request_id : uint
  , status     : 0 / 1 / 2 / 3      ; 0 complete, 1 partial, 2 empty, 3 busy
  , heads      : [* bytes .cbor message]
  , next       : null / publisher_key   ; present iff status = 1
  ]

range_request =
  [ request_id : uint
  , epoch      : epoch_no
  , topic      : topic_id
  , publisher  : publisher_key
  , first      : uint               ; inclusive
  , last       : uint               ; inclusive; last - first < 64
  ]

range_response =
  [ request_id : uint
  , status     : 0 / 1 / 2 / 3
  , run        : [* bytes .cbor message]   ; ascending, consecutive, parent-linked
  , conflicts  : [* bytes .cbor message]   ; siblings of run members, ascending by sequence
  ]
```

Area C frames these and assigns the message-kind numbers; the proposal is kinds
16 to 19 in the order above. Decode rules, in order, for every body: outer
array definite with the exact element count; integers `u64`; `status` in 0..=3;
byte strings of exactly 32 where a key or topic is expected; inner arrays
definite with at most 128 (`heads`), 64 (`run`), 64 (`conflicts`) elements,
checked before allocating; each embedded byte string at most
`MAX_ENCODED_LEN`; sum of embedded lengths at most `MAX_RESPONSE_BYTES`; input
fully consumed; re-encoding the decoded value reproduces the input (rejects
non-shortest integers), as area A does for the message.

```rust
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum RecoveryDecodeError {
    #[error("not a well-formed recovery message")] Malformed,
    #[error("a count or size limit is exceeded")] LimitExceeded,
    #[error("the encoding is not in deterministic form")] NotDeterministic,
    #[error("embedded message: {0}")] Message(#[from] crate::cip::message::MessageDecodeError),
}
pub fn encode_body(message: &RecoveryMessage) -> Option<Vec<u8>>;   // None for a non-CIP topic or key
pub fn decode_catch_up_request(bytes: &[u8]) -> Result<CatchUpRequest, RecoveryDecodeError>;
pub fn decode_catch_up_response(bytes: &[u8]) -> Result<CatchUpResponse, RecoveryDecodeError>;
pub fn decode_range_request(bytes: &[u8]) -> Result<RangeRequest, RecoveryDecodeError>;
pub fn decode_range_response(bytes: &[u8]) -> Result<RangeResponse, RecoveryDecodeError>;
```

In the prototype profile the in-memory network passes the Rust values and no
byte form exists (as for every other prototype message).

**Pinned vectors** (computed for this document; topic = `00 01 … 1f`, publisher
= `d75a9801…511a`, the CIP message vector's values):

```text
catch_up_request  { request_id 7, epoch 12, topic, after null }                  38 bytes
  84070c5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1ff6

catch_up_request  { request_id 8, epoch 12, topic, after publisher }             71 bytes
  84080c5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a

range_request     { request_id 9, epoch 12, topic, publisher, first 1, last 2 }  73 bytes
  86090c5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0102

range_request     { request_id 2^32, epoch 300, topic, publisher, 1000, 1063 }   87 bytes
  861b000000010000000019012c5820000102030405060708090a0b0c0d0e0f101112131415
  161718191a1b1c1d1e1f5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af
  021a68f707511a1903e8190427

range_response    { request_id 9, status empty, run [], conflicts [] }
  8409028080
catch_up_response { request_id 7, status busy, heads [], next null }
  84070380f6
```

A four-message chain and one fork, for the chain tests. Message hashes are
SHA-256 of the CIP preimage (CIP l.440) with the topic and publisher above,
timestamp `1700000000000 + sequence`, payloads the ASCII strings shown:

```text
m0   seq 0  parent zero  payload "m0"   hash 7b775a03568377bcf60d20f68bac9168a9db0b568e74f7c921bd601394bfae1a
m1   seq 1  parent m0    payload "m1"   hash a14cd0e690bbfe1cf8729b4b0dfaa862544723747116be5a5bebe307f1172a4c
m2   seq 2  parent m1    payload "m2"   hash c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e
m3   seq 3  parent m2    payload "m3"   hash 23b1406be2c596b1ab6c64e06cb74d232536ebc6e10bffb191a470cd16695643
m1x  seq 1  parent m0    payload "m1x"  hash f2b8dd0b03dc42f9ad2560f8a0ec5f89b571069caa178824d31ef3f12e8a6983
m2x  seq 2  parent m1x   payload "m2"   hash d6fed38e9de32a47d27b619f92eaf147561a2326b199cc3d0642d19cc30e3134
```

(The generator reproduces the CIP's own vector hash `4f2a4f65…906c` with the
same code, as a self-check.) With a signature of 64 bytes `aa`, the encoding of
`m1` is 182 bytes; the response `{ request_id 9, status complete, run [m1, m2],
conflicts [m1x] }` is 558 bytes with SHA-256
`ef69fa61010a3da7b4b7714d1a5c6040251b9e319fc298e8c94dab851ff2493a`; the
response `{ request_id 7, status partial, heads [m2], next publisher }` is 222
bytes with SHA-256
`d60457fb198d461e3069df0db6554b5e647ec1ab211dc24dfe4e7206f870fe26`. The tests
pin the full bytes; real signatures replace the filler once area A's signer is
available, at which point the two digests are regenerated and re-pinned.

### 2.8 The state container (`src/recovery/mod.rs`) and requester state (`src/recovery/requester.rs`)

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkOrigin { Dialled, Admitted }      // the node selected the peer | the peer was admitted

#[derive(Clone, Debug)]
pub(crate) enum PendingKind {
    CatchUp { topic: TopicId, after: Option<PublisherId>, refresh: bool },
    Range { stream: StreamKey, chunk: SeqRange, range_first: u64 },   // range_first: key of the MissingRange when sent
}
#[derive(Clone, Debug)]
pub(crate) struct Pending { pub peer: PeerId, pub kind: PendingKind, pub deadline: Tick }

#[derive(Clone, Debug, Default)]
pub(crate) struct CatchUpRound {
    pub started_at: Tick,
    pub asked: BTreeSet<PeerId>,
    pub answered: u8,
    pub pages: BTreeMap<PeerId, u16>,
    pub refresh: bool,
    pub completed: bool,           // CatchUpCompleted sent for this round
    pub ever_completed: bool,      // some round on this topic completed in this process (R17)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublisherCursor { pub next_sequence: u64, pub last_hash: Option<MessageHash> }

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum PublishBlocked {
    #[error("the first catch-up round on this topic has not completed")] CatchUpPending,
    #[error("the node holds two conflicting messages at its own head")] OwnEquivocation,
    #[error("the sequence space is exhausted")] SequenceExhausted,
}

pub(crate) struct Recovery {
    pub(crate) config: RecoveryConfig,
    pub(crate) now: Tick,
    pub(crate) store: MessageStore,
    pub(crate) tracks: BTreeMap<StreamKey, StreamTrack>,
    pub(crate) cursors: BTreeMap<StreamKey, PublisherCursor>,
    pub(crate) equivocations: BTreeMap<(StreamKey, u64), (MessageHash, MessageHash)>,
    pub(crate) evidence_logged: BTreeSet<(StreamKey, EpochIndex)>,
    pub(crate) pending: BTreeMap<u64, Pending>,              // by request id
    pub(crate) next_request_id: u64,                         // starts at 1
    pub(crate) rounds: BTreeMap<TopicId, CatchUpRound>,
    pub(crate) last_refresh: Tick,
    pub(crate) peer_cursor: BTreeMap<TopicId, PeerId>,       // round-robin position
    pub(crate) struck: BTreeSet<PeerId>,
    pub(crate) timeouts: BTreeMap<PeerId, u8>,               // 2 timeouts = struck
    pub(crate) serve: ServeBudget,
    pub(crate) pending_restore: Option<Box<RestoredRecovery>>,
    pub(crate) dirty: bool,
    pub(crate) last_snapshot: Tick,
}

impl Recovery {
    pub(crate) fn new(config: RecoveryConfig, restored: Option<RestoredRecovery>) -> Self;
    /// The sequence and parent for the next local publication on `stream` (R17).
    pub(crate) fn next_publication(&self, stream: &StreamKey)
        -> Result<(u64, Option<MessageHash>), PublishBlocked>;
    pub(crate) fn gap_report(&self, stream: &StreamKey) -> Vec<GapEntry>;
    pub(crate) fn equivocation(&self, stream: &StreamKey, sequence: u64) -> Option<EquivocationEvidence>;
    pub(crate) fn status(&self) -> RecoveryStatus;
    pub(crate) fn snapshot(&self, deployment: Option<DeploymentId>, epoch: EpochIndex) -> TrackerSnapshot;
}
```

`next_publication`: if `cursors` has the stream: `next_sequence` (or
`SequenceExhausted` if the last published sequence was `u64::MAX`) and
`last_hash`. Otherwise, if `rounds[topic].ever_completed` is false:
`CatchUpPending`. Otherwise, if `tracks` has the stream: let `h = head`; if the
store holds two bodies at `h`: `OwnEquivocation`; if it holds one:
`(h + 1, Some(its hash))`; if none (cannot happen right after catch-up, kept
for totality): `CatchUpPending`. Otherwise `(0, None)`.

### 2.9 Serving (`src/recovery/serve.rs`)

```rust
pub(crate) struct ServeBudget {
    per_peer: BTreeMap<PeerId, PeerBucket>,
    global: u64,
    last_refill: Tick,
    cfg: ServeLimits,          // the four serve_* values of RecoveryConfig
}
struct PeerBucket { level: u64, busy_sent_at: Option<Tick> }

pub(crate) enum Charge { Allowance(u64), Busy, Silent }

impl ServeBudget {
    /// Add (now - last_refill) * refill to every bucket, capped at capacity.
    pub(crate) fn refill(&mut self, now: Tick);
    /// Charge REQUEST_COST_BYTES to both buckets (a peer's bucket starts full on first use).
    /// Short: Busy the first time in a tick for this peer, Silent afterwards.
    /// Otherwise Allowance(min(peer level, global level, MAX_RESPONSE_BYTES)).
    pub(crate) fn admit(&mut self, peer: &PeerId, now: Tick) -> Charge;
    pub(crate) fn spend(&mut self, peer: &PeerId, bytes: u64);
    pub(crate) fn clear(&mut self);     // at an epoch install
}

/// `size` is the embedded size of a message (section 2.2). `acceptable` says whether the stream's
/// publisher is currently acceptable; if not the answer is Empty.
pub(crate) fn serve_range(store: &MessageStore, request: &RangeRequest, allowance: u64,
                          size: &dyn Fn(&SignedMessage) -> u64) -> RangeResponse;
pub(crate) fn serve_heads(store: &MessageStore, request: &CatchUpRequest, allowance: u64,
                          size: &dyn Fn(&SignedMessage) -> u64,
                          acceptable: &dyn Fn(&StreamKey) -> bool) -> CatchUpResponse;
```

`serve_range`, exactly:

1. `s = store.highest_held(stream, request.last)`; if none or `s < request.first`:
   `Empty`.
2. `run = [first-accepted held body at s]`; if the slot holds a second body,
   push it to `conflicts`. `bytes` = their sizes. If `bytes > allowance`: `Busy`.
3. For `q = s - 1` down to `request.first`: among the bodies held at `q`, find
   one whose hash equals the parent of `run`'s lowest member. None (slot empty,
   or a chain break): stop. Adding it (and its sibling, if the slot holds two)
   would exceed `allowance` or `MAX_RUN_MESSAGES`: stop. Else prepend it to
   `run` and push the sibling to `conflicts`.
4. `conflicts` is sorted ascending by sequence. `status = Complete` iff `run`
   covers `request.first ..= request.last`, else `Partial`.

`serve_heads`, exactly: iterate `store.streams_of_topic(topic, after)`; skip a
stream that is not `acceptable`; for each, `s = highest_held(stream, u64::MAX)`
and its one or two held bodies (two: ascending by hash). Stop before a
publisher whose bodies would exceed `allowance`, or after `MAX_HEAD_PUBLISHERS`
publishers. If stopped early and at least one publisher was included:
`Partial` with `next` = the last included publisher. If stopped before the
first publisher for lack of allowance: `Busy`. No publisher at all: `Empty`.
Otherwise `Complete`.

### 2.10 Persistence (`src/recovery/persist.rs`)

```rust
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PersistOp {
    /// Write-ahead: must be durable before any later effect of the same batch runs.
    PublisherCursor { stream: StreamKey, cursor: PublisherCursor },
    Body { first_epoch: EpochIndex, message: SignedMessage },          // TrackerAndBodies only
    Tracker(Box<TrackerSnapshot>),
    DropBodiesBefore { first_epoch: EpochIndex },                      // delete older body segments
    Equivocation { epoch: EpochIndex, first: SignedMessage, second: SignedMessage },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerSnapshot {
    pub deployment: Option<DeploymentId>,
    pub epoch: EpochIndex,
    pub streams: Vec<StreamSnapshot>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamSnapshot {
    pub stream: StreamKey, pub floor: u64, pub head: u64,
    pub missing: Vec<SeqRange>, pub epoch_heads: Vec<(EpochIndex, u64)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RestoredRecovery {
    pub tracker: Option<TrackerSnapshot>,
    pub bodies: Vec<(EpochIndex, SignedMessage)>,       // (first_epoch, message), file order
    pub cursors: Vec<(StreamKey, PublisherCursor)>,
}

#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    #[error("I/O: {0}")] Io(#[from] std::io::Error),
    #[error("{file}: corrupt")] Corrupt { file: String },
    #[error("the stored state belongs to another deployment")] WrongDeployment,
}

pub trait RecoveryPersistence: Send + 'static {
    fn apply(&mut self, op: PersistOp) -> Result<(), PersistError>;
}
pub struct NoPersistence;                       // apply = Ok(())
pub struct MemoryPersistence { /* records ops; test double */ }
pub struct FilePersistence { /* dir, deployment, open segment handle */ }
impl FilePersistence {
    /// Open (creating directories) and load. A corrupt tracker snapshot is reported in the result
    /// as `tracker: None` after renaming the file to `tracker.snapshot.corrupt`; a corrupt cursor
    /// file is an error (the node must not guess its own sequence).
    pub fn open(dir: &std::path::Path, deployment: DeploymentId)
        -> Result<(Self, RestoredRecovery), PersistError>;
}
```

Files under `<data_dir>/recovery/` (CIP profile only; the prototype profile has
no byte form for a message and supports `MemoryPersistence` only):

| File | Layout | Written |
| --- | --- | --- |
| `tracker.snapshot` | `"PST1"` ‖ u32 BE length ‖ CBOR `tracker_snapshot` ‖ first 4 bytes of SHA-256(CBOR) | to `tracker.snapshot.tmp`, `fsync`, rename, `fsync` of the directory |
| `bodies/<first_epoch as 16 lowercase hex digits>.seg` | records: u32 BE length ‖ message CBOR ‖ first 4 bytes of SHA-256(message CBOR) | appended; flushed with each tracker snapshot |
| `publisher/<topic hex>.<publisher hex>.cursor` | 48 bytes: `"PSC1"` ‖ next_sequence u64 BE ‖ last_hash (32, zero if none) ‖ first 4 bytes of SHA-256 of the preceding 44 | temp file, `fsync`, rename, `fsync` of the directory, on every publication |
| `equivocations.log` | records: u32 BE length ‖ CBOR `[epoch, bytes .cbor message, bytes .cbor message]` ‖ 4-byte check as above | appended, `fsync` |

```cddl
tracker_snapshot = [ 1, deployment : bytes .size 28, epoch : uint, streams : [* stream_track] ]
stream_track     = [ topic : topic_id, publisher : publisher_key, floor : uint, head : uint
                   , missing : [* [ first : uint, last : uint ]]
                   , epoch_heads : [* [ epoch : uint, head : uint ]] ]
```

Loading a segment reads records until end of file or the first bad record
(length above `MAX_ENCODED_LEN`, short read, check mismatch, undecodable
message) and truncates the file there (a torn tail after a crash).
`DropBodiesBefore { first_epoch }` deletes every segment whose name is below
it. Pinned cursor vector: next_sequence 3, last_hash = `m2` above:

```text
505343310000000000000003c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e8a846f5f
```

---

## 3. Exact algorithms (`src/state/recovery.rs`)

All functions return `Vec<Effect>` and return an empty vector when
`state.recovery` is `None`. "Notify X" means push `Effect::Notify(X)`.

### 3.1 Helpers

```rust
/// The four normal checks for a message that did not arrive on the live path, in the CIP's order,
/// preceded by the subscription precondition. Returns the profile's message hash.
fn check_recovered(state: &NodeState, signed: &SignedMessage) -> Result<MessageHash, Rejected>;
enum Rejected { NotAcceptable(&'static str), Malformed, InvalidSignature }

/// Topic subscribed and registered, publisher authorised at the snapshot and not revoked at the tip.
fn publisher_acceptable(state: &NodeState, stream: &StreamKey) -> bool;

/// Peers with an Active entry for `topic` in `upstream` or `downstream`, any kind.
fn active_peers(state: &NodeState, topic: &TopicId) -> BTreeSet<PeerId>;

/// R clamped to 1..=max_retention_epochs; default_retention_epochs if the entry carries none.
fn retention(state: &NodeState, topic: &TopicId) -> u64;
```

`check_recovered` is `validate_dissemination` (`src/state.rs:878-908`, with
area A's revocation step added there) followed by the profile preimage,
`verifier.verify`, and the hash of the same preimage. The two existing
handlers are not changed to call it.

Peer choice, used by both exchanges:

```
pick_peer(topic, exclude, prefer):
  candidates = active_peers(topic) − exclude − struck
               − { p : outstanding requests to p >= max_inflight_per_peer }
  if prefer ∈ candidates: return prefer
  c = first candidate strictly greater than peer_cursor[topic] in PeerId order,
      else the smallest candidate                        (wrap around)
  peer_cursor[topic] = c;  return c                      (None if candidates is empty)
```

### 3.2 `accept` — the acceptance point

Called from `record_and_fanout` (source `Publish` when `origin` is `Local`,
else `Dissemination`) and from the response handlers (`CatchUp`, `Recovery`).
The caller has run the normal checks and computed `hash`.

```
accept(state, signed, hash, origin, source, batch: Option<&mut Batch>) -> Vec<Effect>
  stream = (topic, publisher);  q = sequence;  rec = state.recovery
  A  rec.store.contains(hash)                              -> drop "duplicate"
  B  match rec.store.verdict(stream, q, hash):
       Duplicate                                           -> drop "duplicate"
       Excess                                              -> drop "equivocation_excess"
       Conflict{other}                                     -> class = Second(other)
       First -> match StreamTrack::classify(rec.tracks.get(stream), q):
                  Settled | Accepted                       -> drop "settled_sequence"
                  Missing{declared}                        -> class = Fill{late: declared}
                  New | Ahead                              -> class = Advance
     (New only: if the topic already has max_streams_per_topic tracks, first remove the track
      with no held body, no missing range and the lowest head; if none qualifies -> drop "stream_limit")
  C  e = current epoch index;  R = retention(topic)
     rec.store.insert(stream, hash, signed.clone(), e, R)
     events = match class:
       Advance -> StreamTrack::advance(track, q, rec.now,
                    immediate = source ∈ {CatchUp, Recovery},
                    hint = origin peer if any, cfg)
       Fill    -> track.fill(q)
       Second  -> []
     edges = chain::check_edges(store, stream, q, hash, parent)
     rec.dirty = true
  D  effects, in this order:
     1 if source == Publish:
         cursors[stream] = { next_sequence: q + 1 (None-safe at u64::MAX), last_hash: Some(hash) }
           when q + 1 > the cursor's next_sequence or no cursor exists
         if persistence != Off: Persist(PublisherCursor{..})
     2 if persistence == TrackerAndBodies: Persist(Body{ first_epoch: e, message })
     3 if delivery_record == Both: state.received.push(ReceivedDelivery{ origin, message })
     4 Notify(Delivered{ message, hash, origin, source,
                         late = class is Fill{late: true},
                         conflicts_with = other if Second, first_epoch: e })
     5 if Second: equivocations[(stream, q)] = (other, hash); Notify(Equivocation{..});
         if persistence != Off and (stream, e) ∉ evidence_logged and both bodies are held:
           Persist(Equivocation{ epoch: e, first, second }); evidence_logged.insert
     6 for each conflict in edges.conflicts: Notify(ChainConflict{..})
     7 gap notifications from `events` (3.3) — or, inside a response batch, the events and the
       edge status are appended to `batch` and emitted once at the end of the response
     8 fanout(state, topic, &signed, &origin, exclude = origin peer)       (src/state.rs:915-931)
     9 if any range was declared in this call: schedule(state)
```

Drops are logged with the cause shown (operator log only).

### 3.3 Gap notifications from tracker events

- `Detected(range)` → `GapDetected { stream, range }`.
- `Updated { before, after }` → `GapUpdated { stream, before, after, chain }`
  with the fill's `ChainStatus` (2.6).
- `Finalised { range, reason }` → `GapUnrecoverable { stream, range, reason,
  is_final: true }`.

Inside one response the `Updated` events are coalesced: an event whose
`before` is an element of an earlier event's `after` replaces that element by
its own `after`. One `GapUpdated` is emitted per original `before`, after the
`Delivered` notifications of the response.

### 3.4 `on_tick(state, now)`

```
1 rec.now = now;  rec.serve.refill(now)
2 for each pending with deadline <= now (ascending request id): remove it;
    timeouts[peer] += 1; if it reaches 2: struck.insert(peer)
    Range   -> the MissingRange holding InFlight{id}: asked.insert(peer); attempt = Idle
    CatchUp -> the round treats the peer as failed (3.5)
3 for each track: for each event of declare_due(now): Notify(GapDetected)
4 for each MissingRange with Parked{until <= now}: attempt = Idle;
    if every active peer of the topic is in asked: asked.clear()
5 catch-up rounds (3.5): fallback fill, completion, refresh
6 schedule(state)                                                      (3.6)
7 if persistence != Off and dirty and now − last_snapshot >= snapshot_interval_ticks:
    Persist(Tracker(snapshot)); dirty = false; last_snapshot = now
```

### 3.5 Catch-up: requester side

```
start_round(topic, refresh):
  rounds[topic] = CatchUpRound{ started_at: now, refresh, ever_completed: kept, .. }

on_link_active(state, topic, peer, origin):            // called when a link becomes Active
  round = rounds[topic] (absent: return)
  if origin == Dialled and !round.refresh and round.asked.len() < catchup_peers
     and peer ∉ round.asked ∪ struck: ask(topic, peer, after = None)
  schedule(state)

ask(topic, peer, after):
  id = next_request_id; next_request_id += 1
  pending[id] = { peer, CatchUp{topic, after, refresh}, deadline: now + request_timeout_ticks }
  round.asked.insert(peer)
  Send{ to: peer, Message::Recovery(CatchUpRequest{ request_id: id, epoch, topic, after }) }

on_tick, per topic with a round that is not completed:
  target = if round.refresh { 1 } else { catchup_peers }
  live   = round.answered + (pending catch-up requests of this topic)
  if now >= round.started_at + catchup_fallback_ticks (refresh rounds: at once)
     and live < target and round.asked.len() < catchup_peers_max:
       p = pick_peer(topic, exclude = round.asked, prefer = None); if Some: ask(topic, p, None)
  if (round.answered >= 1 or now >= round.started_at + catchup_fallback_ticks + request_timeout_ticks)
     and no catch-up request of this topic is pending
     and (round.answered >= target or no further peer can be asked):
       round.completed = true; round.ever_completed = true
       Notify(CatchUpCompleted{ topic, epoch, asked: round.asked.len(), answered: round.answered })

refresh: if catchup_refresh_ticks > 0 and now − last_refresh >= catchup_refresh_ticks:
  last_refresh = now; for each subscribed topic whose round is completed: start_round(topic, refresh = true)
```

Response handling:

```
handle CatchUpResponse{ request_id, status, heads, next } from peer:
  p = pending.get(request_id); require p.peer == peer and p.kind is CatchUp     else drop "unsolicited_response"
  pending.remove(request_id)
  structural checks C1–C6 (below)                                               else strike(peer); return
  Busy            -> round treats peer as failed; return
  batch = new
  for each publisher group, ascending:
    for each message of the group:
      if store.contains(profile hash): continue
      match check_recovered:
        Err(InvalidSignature) -> sever(peer, topic); strike(peer); flush batch; return
        Err(_)                -> skip the rest of this group
        Ok(hash)              -> accept(.., origin = Peer(peer), source = CatchUp, batch)
  flush batch (3.3)
  if status == Partial and pages[peer] < catchup_max_pages:
       pages[peer] += 1; ask(topic, peer, after = next)
  else round.answered += 1
```

Structural checks: **C1** `status` `Busy` or `Empty` ⇒ `heads` empty and `next`
none. **C2** `heads.len() <= 2 × MAX_HEAD_PUBLISHERS`; sum of embedded sizes
`<= MAX_RESPONSE_BYTES`. **C3** every head's topic equals the request's.
**C4** grouped by publisher, the groups are strictly ascending by raw key
bytes, and the first is strictly greater than the request's `after` if any.
**C5** a group has one message, or two with equal sequence and different
hashes in ascending hash order. **C6** `next` is present iff `status ==
Partial`, and then equals the last group's publisher.

`strike(peer)`: `struck.insert(peer)`. `sever(peer, topic)`: remove the
`(topic, peer, Relay)` entries from `upstream` and `downstream` and push
`Effect::Misbehaved { peer, topic, kind: Relay, cause: "invalid_signature" }`,
the same outcome as `src/state.rs:1098-1112`.

### 3.6 Range recovery: requester side

```
schedule(state):
  for each (stream, track) in BTreeMap order, for each MissingRange in descending `first`:
    stop when outstanding requests == max_inflight_total
    skip unless declared == Declared and attempt == Idle
    if !publisher_acceptable(stream):
        park(PublisherNotAcceptable, until = now + reask_ticks); continue
    if asked.len() >= range_peers_per_pass:
        park(NoPeerHadIt, until = now + retry_ticks); continue
    chunk = [max(first, last − (MAX_RANGE_LEN − 1)), last]
    match pick_peer(topic, exclude = asked, prefer = hint):
      None -> park(if asked is empty { NoPeers } else { NoPeerHadIt },
                   until = now + (if asked is empty { retry_ticks } else { reask_ticks }))
      Some(p) -> id = next_request_id++;
                 pending[id] = { p, Range{stream, chunk, range_first: first}, deadline: now + request_timeout_ticks }
                 attempt = InFlight{id}
                 Send{ to: p, Message::Recovery(RangeRequest{ request_id: id, epoch, topic, publisher,
                                                              first: chunk.first, last: chunk.last }) }

park(reason, until):
  attempt = Parked{reason, until}
  if !reported: reported = true; Notify(GapUnrecoverable{ stream, range, reason, is_final: false })
```

```
handle RangeResponse{ request_id, status, run, conflicts } from peer:
  p = pending.get(request_id); require p.peer == peer and p.kind is Range        else drop "unsolicited_response"
  pending.remove(request_id);  (stream, chunk) from p
  structural checks V1–V6 (below)                                                else strike(peer); outcome = Nothing
  Busy | Empty   -> outcome = Nothing
  otherwise:
    batch = new;  accepted = 0
    for each message of run ascending, each followed by its sibling from conflicts if any:
      if store.contains(hash): continue
      match check_recovered:
        Err(InvalidSignature) -> sever(peer, topic); strike(peer); break
        Err(_)                -> break
        Ok(hash)              -> effects of accept(.., origin = Peer(peer), source = Recovery, batch);
                                 if it was not dropped: accepted += 1
    flush batch
    outcome = if accepted > 0 { Progress } else { Nothing }
  the MissingRange(s) now covering positions of `chunk` that carried InFlight{request_id}:
    Progress -> attempt = Idle; asked.clear(); reported = false
    Nothing  -> attempt = Idle; asked.insert(peer)
  schedule(state)
```

Structural checks: **V1** `Busy` or `Empty` ⇒ `run` and `conflicts` empty.
**V2** otherwise `1 <= run.len() <= chunk.len()` and `conflicts.len() <=
run.len()`; sum of embedded sizes `<= MAX_RESPONSE_BYTES`. **V3** every
message's topic and publisher equal the request's. **V4** `run[0].sequence >=
chunk.first`, `run[last].sequence <= chunk.last`, `run[i+1].sequence ==
run[i].sequence + 1`; `status == Complete` iff the run covers the chunk
exactly. **V5** `run[i+1].parent == hash(run[i])` for every `i` (hashes by the
profile; a message with no profile hash fails the check). **V6** `conflicts`
strictly ascending by sequence, each sequence present in `run`, each hash
different from the run member's at that sequence.

The chain checks at the boundaries (the predecessor of the run's first member
and the successor of its last, when the node holds them) are the edge checks
`accept` performs for every stored message (R7); they report, they do not
reject.

Termination: every response either removes at least one missing position or
adds a peer to a finite `asked` set; a range with `range_peers_per_pass` asked
peers or no eligible peer is parked.

### 3.7 Serving requests

```
handle RangeRequest r from peer:
  1 the node's epoch context exists and r.epoch == its index             else drop "epoch_mismatch"
  2 peer ∈ active_peers(r.topic)                                         else drop "not_linked"
  3 r.first <= r.last and r.last − r.first < MAX_RANGE_LEN               else strike(peer); drop "malformed_request"
  4 match serve.admit(peer, now):
      Silent -> drop
      Busy   -> Send RangeResponse{ r.request_id, Busy, [], [] }
      Allowance(a) ->
        resp = if publisher_acceptable((r.topic, r.publisher)) { serve_range(store, r, a, size) }
               else { Empty }
        serve.spend(peer, sum of embedded sizes);  Send resp

handle CatchUpRequest r from peer: steps 1, 2 and 4 with serve_heads(store, r, a, size, publisher_acceptable)
```

A node answers from its store whatever its own gap state is. A request on a
topic the node does not subscribe to fails step 2 (it holds no link there).

### 3.8 `on_epoch_installed(state, previous, current)`

Called by area B at the end of its install, after the link maps were cleared,
the new snapshot installed and the first dial pass issued.

```
1 if previous is None and pending_restore is Some: restore (3.10)
2 store.evict_expired(current)
3 for each topic with tracks or bodies that is not in state.subscriptions:
    for each declared range of its tracks: Notify(GapUnrecoverable{ .., TopicEnded, is_final: true })
    remove its tracks, rounds and peer cursor; store.purge_topic
4 on_authorisation_changed(state)                                        (3.9)
5 for each track: events of on_epoch(current, retention(topic) + gap_horizon_extra_epochs) -> notifications
6 pending.clear(); struck.clear(); timeouts.clear(); serve.clear(); evidence_logged retains epoch >= current
  for each MissingRange: attempt = Idle; asked.clear(); reported = false
7 for each subscribed topic: start_round(topic, refresh = false); last_refresh = now
8 if persistence != Off: Persist(Tracker(snapshot)); dirty = false; last_snapshot = now
  if persistence == TrackerAndBodies and store.min_first_epoch() is Some(m): Persist(DropBodiesBefore{ m })
```

No request is sent here: no link is `Active` yet. Requests follow from
`on_link_active` and `on_tick`. Outstanding requests of the ended epoch are
forgotten in step 6, so a response arriving over an ended epoch's link is
unsolicited and dropped (CIP l.412).

### 3.9 `on_authorisation_changed(state)`

Called from 3.8 and by area B after it replaces the confirmed-tip view.

```
for each stream with a track or a held body:
  if !publisher_acceptable(stream):
     store.purge_stream(stream)
     for each declared MissingRange not already Parked{PublisherNotAcceptable}:
        if InFlight: leave the pending entry (its response will be rejected by check_recovered)
        park(PublisherNotAcceptable, until = now + reask_ticks)
```

A stream whose publisher is not acceptable keeps its track (floor and head),
so that a later re-grant does not turn old sequences into new ones.

### 3.10 Restore

```
restore(state, restored):
  tracker: if present and its deployment equals the node's (or both are None):
     for each StreamSnapshot whose topic is subscribed: install StreamTrack{ floor, head,
        missing (all Declared, Idle), epoch_heads }
  cursors: installed as given
  bodies, in file order: require topic subscribed, publisher_acceptable, a profile hash,
     verdict ∈ {First, Conflict}, and first_epoch + retention(topic) + 1 > current; then
     store.insert(.., first_epoch, R);
     if the tracker classifies the sequence as New/Ahead: advance silently (no events, declared at once);
     if Missing: fill silently
  no Notify, no Send, no Persist is produced by restore
```

Ranges restored as declared are reported to the application again by
`gap_report`, not by notifications (the application's previous session was
told).

### 3.11 `handle_message(state, from, message)` and shutdown

`Message::Recovery(m)` with `state.recovery == None` is dropped
(`"recovery_disabled"`). Otherwise the four variants dispatch to 3.5, 3.6 and
3.7. Before the node is synced (no epoch installed in the CIP profile)
requests fail step 1 or 2 and responses are unsolicited.

`handle_shutdown` (`src/state.rs:617-651`) appends, when recovery is on and
persistence is not `Off`, `Persist(Tracker(snapshot))` after the `Terminated`
sends.

---

## 4. Changes to existing files

| File | Item | Change |
| --- | --- | --- |
| `src/lib.rs` | module list (l.44-60), re-exports | `pub mod recovery;` re-export `RecoveryConfig`, `DeliveryRecord`, `PersistenceMode`, `AppNotification`, `Delivery`, `DeliverySource`, `ChainStatus`, `UnrecoverableReason`, `StreamKey`, `SeqRange`, `GapEntry`, `EquivocationEvidence`, `RecoveryStatus`, `NotificationSink`, `RecoveryMessage` and the four bodies, `ResponseStatus`, `PersistOp`, `RecoveryPersistence`, `FilePersistence`, `NoPersistence`, `RestoredRecovery`, `PublisherCursor`, `PublishBlocked` |
| `src/crypto/mod.rs` | `MessageHash` derive (l.126) | add `Ord, PartialOrd` (ordered collections of hashes; no byte changes) |
| `src/message.rs` | `PublisherId` derive (l.31) | add `Ord, PartialOrd` (`PublicKey` already has both, `src/crypto/mod.rs:36`) |
| `src/message.rs` | `Message` (l.84-99) | new variant `Recovery(RecoveryMessage)` |
| `src/message.rs` | `Message::connection_parts` (l.117-125) | first arm becomes `Self::Dissemination(_) \| Self::Recovery(_) => None` |
| `src/state.rs` | `NodeState` (l.51-145), `NodeState::new` (l.155-185) | new field `recovery: Option<Box<Recovery>>`, initialised `None` |
| `src/state.rs` | new `impl NodeState` items | `pub(crate) fn with_recovery(self, config: RecoveryConfig, restored: Option<RestoredRecovery>) -> Result<Self, RecoveryConfigError>`; getters `gap_report`, `equivocation`, `recovery_status`, `cached_message`, `next_publication` |
| `src/state.rs` | `Effect` (l.419-445) | variants `Notify(AppNotification)` and `Persist(PersistOp)` |
| `src/state.rs` | `handle_message_received` (l.862-867) | new arm `Message::Recovery(m) => recovery::handle_message(state, from, m)` |
| `src/state.rs` | `record_and_fanout` (l.946-972) | first statement: `if state.recovery.is_some() { return recovery::accept_at_record_point(state, signed, origin, exclude); }`; every other line unchanged. `accept_at_record_point` computes the profile hash and calls `accept` with source `Publish` for `Origin::Local`, else `Dissemination` |
| `src/state.rs` | `handle_shutdown` (l.617-651) | append the tracker snapshot effect when recovery and persistence are on |
| `src/state.rs` | module declarations (l.1122-1132) | `mod recovery;` beside `mod handlers;` |
| `src/state/handlers/symmetric.rs` | crossing (l.88-91) | after the inserts: `effects.extend(recovery::on_link_active(state, &topic, &emitter, LinkOrigin::Dialled))` appended to the reply |
| `src/state/handlers/symmetric.rs` | admission (l.96-110) | when `downstream.insert` returned `None` (a first insertion): `on_link_active(.., LinkOrigin::Admitted)` |
| `src/state/handlers/symmetric.rs` | `handle_accepted` (l.127-131) | when the upstream entry was `AwaitingAccept` before the insert: `on_link_active(.., LinkOrigin::Dialled)`; the function then returns those effects instead of `Vec::new()` |
| `src/state/handlers/relay.rs`, `publisher.rs` | accept (l.68; l.64), promotion (l.83; l.79) | the same two calls, `Admitted` and `Dialled` respectively |
| area A's `src/state/handlers/link.rs` | its `request` and `Accepted` arms | the same calls (crossing and own `Accepted`: `Dialled`; fresh admission: `Admitted`) |
| `src/node.rs` | `execute_effect` (l.480-509) | arms `Effect::Notify(n) => sink.notify(n)` and `Effect::Persist(op)`; the function returns `std::ops::ControlFlow<()>`; a failed `PublisherCursor` write returns `Break`, the loop (l.192-194) then discards the rest of the batch, logs at error level and stops |
| `src/node.rs` | `Node` construction | the constructor that area B adds (`new_with_chain`) and area E's builder take `recovery: Option<(RecoveryConfig, Option<RestoredRecovery>)>`, `sink: Arc<dyn NotificationSink>` and `persistence: Box<dyn RecoveryPersistence>`; `Node::new` (l.128) passes none and is unchanged in signature |
| `src/node.rs` | new getters | `gap_report(&self, topic: &TopicId, publisher: &PublisherId) -> Vec<GapEntry>`, `equivocation(&self, topic, publisher, sequence: u64) -> Option<EquivocationEvidence>`, `recovery_status(&self) -> Option<RecoveryStatus>`, `cached_message(&self, hash: &MessageHash) -> Option<SignedMessage>` |
| `src/experiments/driver.rs` | `collect_effects` match (l.430-478) | new arm `Effect::Notify(_) \| Effect::Persist(_) => {}` |
| `src/state/tests/mod.rs` | `misbehaved`, `severed_kinds` (l.269-289) | the `Effect::Send { .. } => None` arms become `_ => None` |
| `src/state/tests/connection.rs` | match at l.228-231 | `Effect::Misbehaved { .. } => None` becomes `_ => None` |
| `Cargo.toml` | dependencies | none added by this area; `persist.rs` and `wire.rs` use `minicbor` (added by area A) and `sha2` (present) |
| `docs/cip-correspondence.md` | Table 1 and "What has no counterpart" | new rows for duplicate suppression with the cap, gap detection, catch-up, recovery, retention; the sentence at l.37 loses its recovery clause |
| `specs/IMPLEMENTATION_NOTES.md` | N-021, N-023, N-003, N-005 | marked resolved with a pointer to ADR 0058/0059 |

### 4.1 Why the prototype profile's bytes and experiment results are unaffected

1. **No state path changes.** `NodeState::new` leaves `recovery = None`. The
   experiments construct every core with `NodeState::new`
   (`src/experiments/population.rs:74`) and never call `with_recovery`. With
   `None`, `record_and_fanout` falls through its new first statement to the
   same statements as today: `seen.insert(MessageHash::of(..))`, `fanout`,
   `received.push`. `has_seen`, `received_len` and `received`
   (`src/state.rs:394-411`) read the same fields.
2. **No new sends.** `Message::Recovery` is constructed only in
   `src/state/recovery.rs`, every function of which returns an empty vector
   when `recovery` is `None`. `on_link_active` is called from the handshake
   handlers but returns no effects, so the handlers' returned vectors are
   element-for-element what they are today. The driver's send tallies, wave
   contents and wave order (`src/experiments/driver.rs:430-478`, `:555-590`)
   therefore see the same effects.
3. **No new effects.** `Notify` and `Persist` are pushed only inside `accept`,
   `on_tick`, `on_epoch_installed` and their callees, all behind the `None`
   check. The driver's new match arm is unreachable in an experiment.
4. **No encoding changes.** The two added derives generate comparison code
   only. `PlainMessage::signed_bytes`, `PlainConnection::signed_bytes`, the
   gate tags and `MessageHash::of` are untouched by this area.
5. **Verification.** The existing suite (`tests/experiments_framework.rs`,
   which already asserts value-identical records and byte-identical artifacts
   across executions) must pass unchanged at every commit; in addition each
   commit that touches `src/state.rs`, `src/message.rs` or the driver is
   checked by running the shipped smoke sweeps (`configs/experiments/m2-smoke.toml`,
   `m3-smoke.toml`, `m5-smoke.toml`, `m4-uniform-symmetric.toml`) before and
   after and comparing the three artifacts byte for byte. A property test
   (section 5.1, P14) asserts that a core without recovery never emits
   `Notify`, `Persist` or `Message::Recovery` under arbitrary event scripts.

---

## 5. Test plan

Tests precede the code they cover (constitution II); recovery is "chain
validation" in that principle's list of critical features.

### 5.1 Property tests (proptest)

| # | Property | Module |
| --- | --- | --- |
| P1 | **Deduplication is idempotent.** For any interleaving of deliveries of any multiset of valid messages, each hash is delivered at most once and forwarded at most once | `state/tests/recovery/accept.rs` |
| P2 | **Equivocation cap.** For any triple and any number of distinct contents in any order, exactly `min(n, 2)` are delivered and forwarded, and exactly one `Equivocation` is notified when `n >= 2` | same |
| P3 | **Tracker partition.** After any sequence of `advance`/`fill`/`raise_floor`/`on_epoch`, the invariant of 2.5 holds and every sequence in `[floor, head]` classifies as exactly one of `Missing`, `Accepted` | `recovery/tracker.rs` |
| P4 | **The notification stream reconstructs the gap report.** Folding `GapDetected`/`GapUpdated`/final `GapUnrecoverable` as the application would (R8) yields exactly the tracker's declared missing set, for arbitrary arrival orders, sources and tick interleavings | `state/tests/recovery/gaps.rs` |
| P5 | **Late flag.** `Delivered.late` is true iff the sequence was in the folded missing set of P4 immediately before the delivery | same |
| P6 | **Order independence.** For a fixed set of messages delivered in any order with grace 0, the final store contents, tracker and set of `ChainConflict`/`Equivocation` notifications are the same | `state/tests/recovery/chain.rs` |
| P7 | **Chain soundness.** A correctly chained stream delivered in any order and any subset produces no `ChainConflict`; re-signing one message with a wrong parent produces exactly one conflict, for that child, once both ends of the edge are held | same |
| P8 | **Retention window.** A message first accepted in epoch `e` on a topic with retention `R` is held at every install `c <= e + R` and absent at every `c >= e + R + 1`, for arbitrary install sequences including skipped indexes; delivering duplicates in between changes neither `first_epoch` nor `expires_at` | `recovery/store.rs` |
| P9 | **Byte bounds.** After any sequence of inserts, both byte bounds and the accounting invariants of 2.4 hold; an early-evicted hash is never re-delivered while its sequence is at or above the floor | `recovery/store.rs`, `accept.rs` |
| P10 | **Honest responses validate.** For a random store and a random well-formed request, `serve_range` and `serve_heads` produce a response that passes V1–V6 / C1–C6 for that request, within the allowance | `recovery/serve.rs` |
| P11 | **Mutated responses are rejected whole.** Dropping, duplicating, reordering or re-labelling any element of an honest non-empty response, or swapping a run member for a message of another stream, fails a structural check and leaves the requester's store and tracker unchanged | `state/tests/recovery/range.rs` |
| P12 | **Serve budget.** For any request script from any set of linked peers over `T` ticks, bytes sent to one peer `<= capacity + refill × T` and in total `<= global capacity + global refill × T`; no response exceeds `MAX_RESPONSE_BYTES` | `recovery/serve.rs` |
| P13 | **Requester bounds and termination.** Outstanding requests never exceed the two caps; with peers that always answer `Empty`, every declared range is parked after at most `range_peers_per_pass` requests per pass and no request is sent while parked | `state/tests/recovery/range.rs` |
| P14 | **Recovery off is inert.** For arbitrary event scripts against a core built with `NodeState::new`, no effect is `Notify` or `Persist` and no sent message is `Message::Recovery` | `state/tests/recovery/accept.rs` |
| P15 | **Convergence in the model network.** In `MiniNet` (below) with a random connected link graph, random loss on the live path and one honest holder of every message within retention, every declared gap closes within a bounded number of ticks and the final delivered sets are equal | `state/tests/recovery/range.rs` |
| P16 | **Snapshot round trip and torn tails.** `restore(snapshot(x))` reproduces the tracker; truncating a body segment at any byte offset loads a prefix of its records and never fails | `recovery/persist.rs` |
| P17 | **Wire round trip.** `decode(encode(m)) == m` for all four bodies; any single-byte mutation of an encoding either fails to decode or decodes to a different value that re-encodes to the mutated bytes | `recovery/wire.rs` |

`MiniNet` (`recovery/test_support.rs`) is a declarative, deterministic
multi-core driver for these tests: named cores, a link table, a FIFO of
in-flight messages with per-edge drop rules, and `tick()`. `ChainScript`
builds signed chains and forks one step per line
(`ChainScript::new("pub", "t").message(0).message(1).fork(1, b"x")`), as the
constitution's declarative-construction standard asks.

### 5.2 Pinned vectors

- The six wire vectors and two response digests of 2.7.
- The chain vector of 2.7 (`m0 … m3`, `m1x`, `m2x`): `m2x` after `m0, m1`
  yields one `ChainConflict { sequence: 2, parent_claimed: m1x, predecessors:
  [m1] }`; adding `m1x` yields `Equivocation { sequence: 1, first: m1, second:
  m1x }` and no second conflict for `m2x`.
- The cursor file vector of 2.10 and one body-segment record (the 182-byte
  `m1` encoding, check bytes `cccb7aa6`).
- The CIP's retention example as a test: `R = 2`, accepted in epoch 10, held
  at installs 11 and 12, gone at 13 (CIP l.485).

### 5.3 Example-based state tests (`src/state/tests/recovery/`)

Gap grace (a predecessor arriving within the grace produces no notification;
after it, `GapDetected` then `Delivered { late: true }` and `GapUpdated` with
empty `after`). First contact at sequence 5000 with window 1024 (one final
`BeyondBackfillWindow` for `[0, 3975]`, one `GapDetected` for `[3976, 4999]`).
Horizon (the worked example of 2.5). Third distinct content dropped, including
after one of the two bodies expired. Settled drop after eviction. Catch-up:
own selections asked first; fallback after 5 ticks; replacement after a
timeout; pagination over three pages; two conflicting heads accepted;
`CatchUpCompleted` counts. Range: hint peer first; `Partial` then the
remainder; three `Empty` answers then `GapUnrecoverable(NoPeerHadIt)`; retry
after `retry_ticks`; reset at an install; newest chunk first for a 200-wide
gap. Serving: not linked, wrong epoch, malformed, over budget (`Busy` once,
then silence), chain break cuts the run, sibling attached. Revocation: bodies
purged, gap parked, nothing served. Topic end at an install. Publisher cursor:
write-ahead order of effects; `CatchUpPending` before the first round; resume
after a round that revealed own messages; `OwnEquivocation`.

### 5.4 Integration tests (`tests/recovery_*.rs`, real `Node`s over `InMemoryNetwork`)

Three to five nodes with recovery on, notifications collected through a test
`NotificationSink`, ticks and epoch installs injected through the event queue
(no wall clock): `recovery_gap.rs` (a message withheld from one node is
recovered from a second peer when the first withholds); `recovery_catchup.rs`
(a missed *final* publication is found after rotation, the scenario of CIP
l.1164); `recovery_equivocation.rs` (both contents reach every node, a third
does not, catch-up returns both); `recovery_retention.rs` (expiry at the epoch
boundary: served in `e + R`, `Empty` in `e + R + 1`); `recovery_limits.rs` (an
unlinked requester gets nothing; a greedy peer is throttled); and
`recovery_persistence.rs` (stop and restart a node with `MemoryPersistence`
and with `FilePersistence` in a temporary directory: no duplicate delivery,
the publisher resumes at the next sequence with the right parent). The
process-level crash, late-joiner and restricted-topic scenarios over TCP belong
to area E's harness and reuse these assertions.

### 5.5 What cannot be tested in this environment

Nothing in this area needs a chain service or the Aiken toolchain. Not
testable here: behaviour over a real wide-area network (latency, loss and
reordering are simulated by `MiniNet` only); durability across power loss
(only torn-tail truncation is simulated); memory and time at the configured
maximum store size and at topic populations of thousands of publishers
(resource tests are left to the deployment profile, CIP l.1169);
interoperability with a second implementation of the four messages.

---

## 6. Incremental commit plan

Every commit compiles, passes `cargo test --all-features` and `cargo clippy`
with warnings denied, and leaves the experiment artifacts byte-identical
(4.1 item 5). Commits 1 to 5 depend on nothing outside this area; 6 onwards
are written against areas A and B as listed in section 7.

1. **ADR 0058, ADR 0059** and the two derive additions (`MessageHash`,
   `PublisherId`). Documentation and comparison code only.
2. **`recovery::types`, `recovery::config`** with `validate` and its tests.
3. **`recovery::store`** with P8, P9 and the unit tests of 2.4's invariants.
4. **`recovery::tracker` and `recovery::chain`** with P3, P7 (pure form) and
   the chain vector.
5. **`recovery::wire`**: the four body types and `RecoveryMessage`;
   `Message::Recovery`; `connection_parts` arm; `handle_message_received` arm
   that drops (recovery does not exist in the state yet); P17. The CBOR codec
   and its pinned vectors are in this commit if area A's `cip::message` has
   landed, otherwise in a follow-up commit 5b directly after it.
6. **Effects**: `Effect::Notify`, `Effect::Persist`, `NotificationSink`,
   `PersistOp` (type only), `NoPersistence`; shell executor arms; the driver
   and test-helper match arms; P14 in its first form. No emitter yet.
7. **The acceptance point**: `NodeState.recovery`, `with_recovery`,
   `state/recovery.rs` with `accept`, gap/equivocation/chain notifications,
   `on_tick` steps 1 and 3; the `record_and_fanout` branch; P1, P2, P4, P5, P6
   and the grace, window and cap examples.
8. **Serving**: `recovery::serve`, the two request handlers; P10, P12 and the
   serving examples.
9. **Requesting**: `recovery::requester`, `schedule`, both response handlers,
   `on_link_active` and its call sites, the rest of `on_tick`; `MiniNet`; P11,
   P13, P15 and the catch-up and range examples.
10. **Epochs**: `on_epoch_installed`, `on_authorisation_changed`, the hook
    calls from area B's install and tip handlers; the retention, horizon,
    revocation and topic-end examples; the CIP l.485 example.
11. **Persistence**: `FilePersistence`, `MemoryPersistence`, restore,
    `PublisherCursor`, `next_publication`, the shutdown snapshot, the fatal
    cursor-write path in the shell; P16 and the cursor examples.
12. **Integration tests and documents**: `tests/recovery_*.rs`; the
    correspondence table rows; `IMPLEMENTATION_NOTES` resolutions;
    `docs/architecture-overview.md` gains a "Recovery" paragraph.

If the synthesis lands this area before A or B, commits 7 to 10 use the
existing `MessageHash::of`, `validate_dissemination` plus `verifier.verify`,
and epoch index 0, each behind the helper named in 3.1, and are re-pointed in
one small commit when A and B land.

---

## 7. Assumed from other areas

**From area A (encodings-keys-profile).**

```rust
pub struct EpochIndex(u64);                          // Copy, Ord; new(u64), get() -> u64
pub struct DeploymentId([u8; 28]);
impl NodeState { /* fields */ profile: Profile, epoch: EpochContext /* .index: EpochIndex */ }
impl Profile {
    pub(crate) fn message_preimage(&self, plain: &PlainMessage) -> Option<Vec<u8>>;
    pub(crate) fn hash_preimage(preimage: &[u8]) -> MessageHash;
    pub fn message_hash(&self, plain: &PlainMessage) -> Option<MessageHash>;
}
pub mod cip::message {
    pub const MAX_PAYLOAD_LEN: usize = 65_536;
    pub const MAX_ENCODED_LEN: usize = 65_728;
    pub fn encode_cbor(fields: &MessageFields<'_>, signature: &[u8; 64]) -> Vec<u8>;
    pub fn decode_cbor(bytes: &[u8]) -> Result<DecodedMessage, MessageDecodeError>;
}
```

- The four normal checks, including the revocation step, live in
  `validate_dissemination` followed by the signature check, as A's control flow
  (their 3.7) lists them. This area calls them through `check_recovered` (3.1).
- A's message path steps 5 to 7 ("hash in `seen`", "triple verdict", "insert,
  record, fan out") are, when recovery is on, the single call into `accept`
  from `record_and_fanout`. A's `TripleVerdict { First, Conflict { other },
  Excess }` is `SlotVerdict` and A's `NodeState::admit_triple` is
  `MessageStore::verdict` followed by `insert`; A should not maintain `seen`
  in the CIP profile. **Requested of A:** `with_profile(Profile::Cip(..))`
  calls `with_recovery(RecoveryConfig::default(), None)` when no recovery
  component was set, so the cap exists whenever the CIP profile does.
- A's `handlers/link.rs` calls `recovery::on_link_active` at its three
  activation points (table of section 4).
- `MessagePayload::Opaque`'s length is the "payload length" of 2.2.

**From area B (epochs-chain).**

```rust
// called at the end of install_epoch (their step 8); `previous` is None at the first install
pub(crate) fn on_epoch_installed(state: &mut NodeState, previous: Option<EpochIndex>, current: EpochIndex)
    -> Vec<Effect>;
// requested: called at the end of handle_tip_view, after the narrowing was replaced
pub(crate) fn on_authorisation_changed(state: &mut NodeState) -> Vec<Effect>;
// requested: the SlotTick arm of apply calls this first, in both registry modes
pub(crate) fn on_tick(state: &mut NodeState, now: u64 /* slot.0 */) -> Vec<Effect>;

impl NodeState {
    pub(crate) fn snapshot_authorises(&self, topic: &TopicId, publisher: &PublicKey) -> bool;
    pub(crate) fn tip_revokes(&self, topic: &TopicId, publisher: &PublicKey) -> bool;
    /// The topic's retention from the current epoch's snapshot (SnapshotTopic::retention).
    pub(crate) fn topic_retention(&self, topic: &TopicId) -> Option<u64>;       // requested accessor
}
```

- `publisher_acceptable` is `subscriptions.contains(topic) &&
  snapshot_authorises && !tip_revokes` (or A's equivalent predicates after the
  reconciliation B's section 6.1 proposes).
- At an install the link maps are cleared before the hook runs, and the epoch
  index does not advance while an epoch is held (`Overrun`); retention windows
  then extend with the held epoch, as B states.
- A slot tick is about one second. If a devnet uses another slot length the
  tick-denominated defaults of 2.3 should be scaled by area E's configuration.
- B's statement that it adds no `Effect` variant stands; this area adds the
  two of 2.7 and the driver arm.

**From area C (transport-wire).**

- `Event::MessageReceived { from, .. }` carries the identity the session
  verified; requests are attributed to it and budgets are keyed by it.
- C frames the four bodies of 2.7 (proposed kinds 16 to 19) using
  `recovery::wire::encode_body` / `decode_*`, and rejects a frame whose body
  fails to decode before it reaches the core.
- C's frame cap is at least `MAX_RESPONSE_BYTES + 1,024 = 263,168` bytes.
- Recovery messages share the transport connection of the link; C needs no
  per-kind behaviour beyond framing. A `Busy` or a response may arrive after
  the link's `Terminated`; the core handles both.

**From area E (runtime-devnet).**

- E builds the node with `Some((RecoveryConfig, restored))`, a
  `NotificationSink` over its local interface, and
  `FilePersistence::open(<data_dir>/recovery, deployment)` when
  `recovery.persistence` is not `off`; it sets `delivery_record =
  NotificationsOnly`.
- E's node-signed publish handler obtains `(sequence, parent)` from
  `NodeState::next_publication(&StreamKey)`, builds and signs the message with
  `Profile::sign_message`, and passes it to the existing publish path
  (`handle_publish`); on `PublishBlocked` it reports the reason to the
  application. The timestamp comes from the shell.
- E exposes `gap_report`, `equivocation`, `recovery_status` on the local
  interface, and maps `[recovery]` configuration keys one-to-one onto
  `RecoveryConfig` fields.
- E's process tests (crash and catch-up, late joiner, revocation) assert on
  the notification stream defined in R8.
- A stopped event loop after a failed cursor write makes the binary exit
  non-zero.

---

## 8. CIP gaps

Each item: what the CIP says or omits, and what the reference implementation
does. All line numbers are `docs/cip/README.md`.

- **G-D1. First contact with a stream.** "Sequence numbers begin at zero"
  (l.418) and "A later message reveals any missing positions before it"
  (l.463) together mean that a node subscribing to a long-lived topic has, on
  its first message from each publisher, a gap from 0. The CIP does not say
  whether a new subscriber must report or try to recover history it never
  followed. *Resolution:* the most recent `backfill_window` (1024) positions
  are a gap and are recovered if peers retain them; older positions are
  reported final at once (R4, R6). The CIP should state the rule and bound it.
- **G-D2. Reordering in transit versus a gap.** In a flooding mesh a message
  often overtakes its predecessor. The CIP's "MUST notify the application when
  a gap is detected" (l.463) has no notion of time. *Resolution:* a grace of 2
  ticks before a gap is declared; 0 gives the literal behaviour (R6).
- **G-D3. Exchange formats.** "Request and response formats, response
  completeness and pagination, retry timing and resource limits remain part of
  the activation requirements" (l.469) and "Retry limits and recovery timeouts"
  (l.477). *Resolution:* the four messages of 2.7, statuses
  complete/partial/empty/busy, publisher-key pagination, the constants of 2.2
  and timers of 2.3.
- **G-D4. "Several" peers.** l.465 and l.471 say SHOULD ask several, without a
  number, a selection rule, or whether in parallel. Asking the first links to
  come up lets an adversary that races to be admitted answer first.
  *Resolution:* catch-up from three peers, the node's own selections first;
  range recovery from peers in turn, three per pass (R9, R10). The CIP should
  say whether sequential fail-over satisfies "several" and recommend
  preferring self-selected links.
- **G-D5. Catch-up only at rotation.** l.465 triggers discovery "As links for
  a new epoch become available". With the ledger epoch nonce as beacon an
  epoch is at least five days, so a missed final publication (l.463, l.1054)
  can stay undetected for days. *Resolution:* a refresh round every 600 ticks.
  The CIP should require or permit periodic discovery within an epoch.
- **G-D6. Size of a catch-up response.** "for each publisher covered by the
  response" (l.467) with "the query covers the topic" (l.465): on an open topic
  the publisher set is every registered node, so a full answer is linear in
  the topic's population, per peer asked, per round. No filter is defined.
  *Resolution:* only publishers with a cached body are returned, paginated at
  64. The CIP should define a requester-supplied summary of known heads (or a
  set-reconciliation step) so that a responder returns only what the requester
  lacks.
- **G-D7. Retention is a MUST with no bound on what must be retained.** l.483
  requires retaining every accepted message for `R` epochs; l.831 leaves
  payload size and publication rate undefined, and the schema puts no upper
  bound on `retention` (l.1588). A single authorised key, or any registered
  node on an open topic, can therefore oblige every subscriber to hold
  unbounded data. *Resolution:* byte budgets per stream and in total with
  early eviction, and a cap of 64 epochs on `R`; both are departures from the
  letter of l.483. In my judgement the MUST is not implementable as written;
  it needs a per-publisher rate or byte allowance per epoch.
- **G-D8. Can `R` change?** The topic redeemers (l.1601-1605) offer no way to
  change `retention`, but the text never says it is immutable, nor which
  snapshot's value governs a message accepted earlier. *Resolution:* the value
  in the snapshot of the first-acceptance epoch fixes the expiry.
- **G-D9. Replay after eviction.** l.487 leaves the lifetime of metadata open.
  This is more than bookkeeping: with content-hash suppression (l.461) and
  eviction at `e_first + R + 1` (l.483), a node that has evicted a message has
  no means to recognise it, so any party that kept a copy can re-inject it
  later; every node that has forgotten it delivers it again, forwards it again
  and starts a new retention window, indefinitely. *Resolution:* a per
  (topic, publisher) floor below which nothing is accepted, raised by a window
  and an epoch horizon (R4). The CIP should make a low-water mark (or an
  equivalent rule) normative; without one the duplicate-suppression guarantee
  ends with the retention window.
- **G-D10. The two-message ceiling after eviction.** "MUST NOT forward more
  than two messages with distinct signed content for one triple" (l.461) is
  stated without a time bound, but can only be enforced while the node
  remembers the triple. *Resolution:* enforced while either body is retained;
  afterwards any message for that sequence is dropped as settled, which also
  means an equivocation whose second content appears after the first expired
  goes undetected. The CIP should state the period over which the ceiling
  applies.
- **G-D11. Is the second conflicting message delivered to the application?**
  l.461 says both propagate; l.455 says each new verified message is
  delivered; nothing says how the application learns the two conflict.
  *Resolution:* both are delivered, the second flagged, plus an `Equivocation`
  notification (R5).
- **G-D12. Equivocation and recovery.** l.467 requires both conflicting
  messages only when they are a publisher's *highest* cached sequence. A node
  that recovers an older sequence by range receives whichever one the
  responder chooses, and since forwarding happens only on first acceptance it
  may never see the other. *Resolution:* range responses attach the sibling
  (R10, 2.9). The CIP should extend the "MUST supply both" rule to ranges.
- **G-D13. Which branch does a responder serve, and what does a requester do
  with a range that fails the internal check?** l.475 requires a returned
  range to be internally linked but does not say (a) how a responder holding
  an equivocation or a broken chain inside the requested range forms its
  answer, or (b) whether a requester may keep the individually valid messages
  of a range that fails. *Resolution:* (a) the responder returns the highest
  run that is linked, cutting at the break; (b) the requester discards a range
  that fails the internal check and treats the responder as misbehaving, and
  learns of the break through the boundary check when it obtains the other
  side (R11, 2.9).
- **G-D14. Chain checks on the live path.** l.475 defines parent checks for a
  "returned range" only. A live message whose parent does not match the held
  predecessor is not addressed. *Resolution:* the same edge check on every
  stored message; deliver, forward, and report `ChainConflict` (R7).
- **G-D15. The root of the chain.** "zero if first" (l.430): the handling of a
  sequence-0 message with a non-zero parent, or a later message with the zero
  parent, is not stated. *Resolution:* the former is a `ChainConflict`; the
  latter is one as soon as its predecessor is held (no hash is zero).
- **G-D16. Forwarding recovered messages.** l.467 says catch-up results
  "follow the normal delivery and forwarding rules" and l.479 that the cache
  holds "messages accepted during catch-up or recovery" for forwarding. A node
  that recovers 64 old messages therefore sends each on all its links, where
  almost every recipient already holds it. *Resolution:* forwarded as the text
  says. In my judgement this is wasteful and, combined with G-D9, is what
  lets old messages recirculate; the CIP should consider not forwarding a
  message accepted as a fill of a declared gap (peers that miss it have their
  own gap and their own recovery).
- **G-D17. Cached messages of a revoked or no-longer-authorised key.** l.473
  and l.590 govern acceptance, not what a holder does with its cache; and for
  an open topic a publisher whose node entry has since retired fails
  authorisation at the current snapshot (l.449), so its retained messages
  become unrecoverable for anyone who missed them, a case l.591 addresses only
  for restricted lists. *Resolution:* purge and stop serving (R16). The CIP
  should say whether a retiring node's messages are meant to stay recoverable
  through `R` epochs, which would need its key kept acceptable for that long.
- **G-D18. Who may ask.** "from its peers" (l.471) is not defined. A node with
  no usable link in an epoch cannot ask anyone, by this reading. *Resolution:*
  only peers holding a current-epoch link on the topic are served (R12). The
  CIP should say so, since the alternative (any registered node may ask any
  other) removes the load bound the gate and cap provide.
- **G-D19. Limits against amplification** are among the unspecified "resource
  limits" (l.469). *Resolution:* R12's table. A second implementation needs at
  least the per-request maxima (64 sequences, 64 publishers, 262,144 bytes)
  to be normative, or requesters and responders will disagree on what a
  well-formed response is.
- **G-D20. When is a range "currently unrecoverable"?** l.477 requires the
  report but not when the attempt counts as failed. *Resolution:* after three
  peers yielded nothing, or no peer is eligible; non-final, retried; final
  when the floor passes.
- **G-D21. Identity of a gap in notifications.** "the gap report MUST be
  updated" (l.477) presumes a report object the CIP never defines; a fill in
  the middle splits one gap into two. *Resolution:* the interval-replacement
  model of R8.
- **G-D22. Recovery after topic end** is acknowledged as unspecified (l.613,
  l.1166). *Resolution:* none in version 1; the cache and gaps of an ended
  topic are dropped at the boundary.
- **G-D23. The publisher's own continuity.** l.418 forbids reusing a sequence
  number but gives no guidance for a publisher that restarts; l.469 says
  catch-up cannot prove what the latest message is, so a publisher that lost
  its state cannot safely resume from the network alone. *Resolution:* a
  write-ahead cursor, and after its loss a resume from the first completed
  catch-up round, which is best effort (R17). The CIP should note that a
  publisher needs durable sequence state.
- **G-D24. Behaviour while an epoch is held.** If the epoch index cannot
  advance (chain halt, CIP l.1170), "complete epochs" of retention do not
  elapse. *Resolution:* nothing expires while the index stands; the byte
  budget still applies.

---

## 9. Risks, and what version 1 leaves out

**Risks.**

- *State-machine complexity.* The tracker, the scheduler and the batch
  coalescing interact; an error shows up as a stuck gap or a wrong report.
  Mitigation: the model-based properties P3, P4, P13, P15, and one acceptance
  function for all four sources.
- *Catch-up cost on large open topics* (G-D6): three peers × all publishers
  with cached messages per topic per round. Bounded per response and by the
  serve buckets, but a topic with thousands of active publishers makes each
  install expensive. The refresh interval and `catchup_peers` are the knobs.
- *Bursts at rotation.* Area B's break-before-make handover means every node
  starts a catch-up round within seconds of every install. The serve buckets
  answer `Busy` under overload and requesters move on, but the first minute of
  an epoch carries the highest recovery load; this has not been measured.
- *A hostile authorised publisher* can publish with deliberate holes and so
  make every subscriber issue range requests that will find nothing. The cost
  is bounded (64 ranges per stream, 8 outstanding requests per node, three
  requests per range per pass, parking), not zero.
- *Early eviction departs from the retention MUST* (G-D7) and makes what a
  node can serve depend on local configuration.
- *Round-robin peer choice is predictable.* A linked adversary cannot gain
  priority by its key, but it can answer `Empty` quickly; each such peer costs
  one request per range per pass.
- *At-least-once delivery across a crash* with persistence, and re-delivery of
  retained history after a restart without it (R15). Applications must be told
  to deduplicate by message hash.
- *A blocking `fsync` per publication* in the event loop (R17) bounds the
  local publication rate to the disk's sync rate.
- *Tracker entries accumulate* per (topic, publisher) while the publisher
  stays acceptable; on an open topic that is up to one entry per registered
  node (about 100 bytes each), capped by `max_streams_per_topic`, where the
  eviction of a settled track reopens the replay window of G-D9 for that
  publisher.
- *Dependence on areas A and B* for the hash, the checks and the epoch index;
  section 6 states the shim that removes the ordering constraint.

**Deliberately left out of version 1.**

- A known-heads summary or set reconciliation in catch-up requests (G-D6).
- Recovery from peers the node is not linked to, from archival nodes, or after
  a topic has ended (G-D18, G-D22; archival is a CPS non-goal, CIP l.489).
- Parallel range requests to several peers, and one request spanning several
  missing ranges.
- Suppressing the forwarding of recovered fills (G-D16); the CIP's rule is
  followed.
- Any consequence of equivocation beyond storage and reporting (CIP l.422).
- In-order delivery buffering for the application (CIP l.455).
- Re-verification of signatures on restored bodies; body persistence in the
  prototype profile.
- Adaptive timeouts, jitter, and per-publisher rate limits on the live path.
- Recovery over the optional operator-configured fallback links of the
  degraded-mode note (area B leaves those links out as well).
