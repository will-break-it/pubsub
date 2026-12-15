# ADR 0059: Catch-up, range recovery, serving budgets and persistence

**Status**: Accepted
**Date**: 2026-12-09
**Feature**: 018-cip-reference-node (work package WP33, which built the catch-up rounds and the gate of the node's own numbering; serving was built under this record by WP32 before the record was written; range recovery was built under it by WP34, and persistence is built under it by WP35)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 14.4 to 14.9 and 19; `design/recovery.md` decisions R9 to R14, sections 2.7 to 2.10 and 3.4 to 3.7; `specs/018-cip-reference-node/deviations.md`, W32-3 to W32-6 and the sections of WP33 and WP34

## Context

ADR 0058 gave a node of the CIP profile a store of the messages it accepts
and a record, per stream, of what is missing. It left open how a node
learns of a message it never saw and how it gets one it knows to be
missing. The CIP ("Dissemination, recovery and retention") asks for both:

- "As links for a new epoch become available, a node MUST attempt catch-up
  discovery on each live topic it subscribes to. It SHOULD ask several
  peers for the latest signed messages in their caches for each publisher
  on the topic." A responding peer "MUST supply the cached message with the
  highest sequence number for each publisher covered by the response", and
  both if it holds two conflicting ones. The recipient "MUST apply the
  normal topic, authorisation, revocation and signature checks" before it
  uses a returned message, and "an empty or incomplete response MUST NOT be
  treated as proof that no publications were missed".
- "A node requests a missing range for that (topic, publisher) from its
  peers and SHOULD request from several." A range it cannot obtain it
  reports "as currently unrecoverable".

The CIP states what is exchanged and not how: "Request and response
formats, response completeness and pagination, retry timing and resource
limits remain part of the activation requirements." An implementation has
to fix all of it, and two things beside it that the CIP does not mention.

**Who pays for an answer.** A request is small and an answer can be large.
A node that answers whatever it is asked is an amplifier for anyone who
holds a link with it, and links can be had by anyone who registers.

**Where a publisher's own stream stands.** A node numbers its publications
on a stream. A node that is restarted without a record of its last
publication and begins again at zero signs a second content for a position
it has used: it equivocates, by its own hand. The CIP's catch-up is the
only way such a node can learn its own last publication, and nothing in the
CIP says that a publisher must wait for it.

## Decision

**Linked peers recover heads and ranges from one another with four unsigned
messages that are attributed to the session they arrive on, under limits
that are part of the exchange. Whom a node asks cannot be predicted or
arranged by a peer. A request that is not answered in time excludes its
peer for a while; only a response that is not what a response may be
strikes it for the epoch. Serving is paid from an allowance per peer and a
global one, half of which is kept for the peers the node selected itself. A
node numbers a publication only when it knows where its stream stands: from
its own record, written ahead of sending, or from a catch-up round that
sufficed: the peers the node selected itself that the round turned to
showed the node what they hold of its own streams, and enough peers
answered it, or one did and every peer the round turned to showed as much.
Persistence runs in order inside the event loop.**

### The exchange

Two requests and an answer to each, wire kinds 2 to 5 (ADR 0055 has the
bytes): a catch-up request for the heads of a topic above a publisher key,
and a range request for at most 64 sequence numbers of one stream. A
response is `Complete`, `Partial`, `Empty` or `Busy`. The limits are those
of DESIGN 14.5: 64 publishers and so 128 messages in a page of heads, 64
messages in a run, 262,144 bytes of messages in a response, and 512 bytes
charged for a request whatever its answer.

Requests are not signed. A request is honoured only from a peer the node
holds an active link with on the topic, for a topic the node subscribes to,
and only if it names the epoch the node is in. A response is taken only if
it answers a request the node has pending at the peer that sent it.

### Serving (built by WP32)

`src/recovery/serve.rs` and `state/recovery.rs` answer requests from the
store. What WP32 decided where the design was silent or could not be built
as written is recorded here as this record's, with the reasons in
`deviations.md`, W32-3 to W32-6:

- **Two allowances, and the global one in two halves.** A byte bucket per
  peer and one for the node, each request charged 512 bytes and the bytes
  of its answer. Half of the node's capacity and refill is for peers the
  node selected itself, half for peers it admitted, and neither half is
  lent to the other: an adversary who fills the admission budget cannot
  take the service the node gives its own picks.
- **Which half a peer draws on** is read from the node's record of its own
  selections in the epoch (`NodeState::selected`), per topic, and not from
  the direction of a link: under the symmetric handshake both ends hold
  both halves of a link.
- **The checks of a request, in order**: the node keeps a store and is in
  an epoch; the request names that epoch; the node subscribes to the topic;
  the peer holds an active link on it; a range is one a request may name;
  the allowances cover a request. A request that fails one of the first
  five is dropped, uncharged. One that fails the last is answered `Busy`,
  once per peer and tick, whatever the `Busy` is for.
- **A catch-up request has the node look at 256 streams at most**, served
  or passed over. The appendix let one request walk every stream of a topic
  the node holds a body of. A page that ended before the streams did is
  `Partial` and names the last publisher the node looked at, whether it
  served that publisher or not; such a page may hold fewer heads than a
  page may, or none.
- **What a partial page discloses.** The publisher a page names may be one
  the node does not serve, because the publisher lost its standing. A
  linked peer learns from it that the node holds a body under that key on
  the topic. It learns a public key that the chain had on the topic, and no
  body. This is accepted: the next page has to begin behind what this one
  looked at, and the node knows no other bound there.
- **A stream whose publisher is not authorised now is not served**: a range
  request for it is answered `Empty`, and a page of heads leaves it out.

### Catch-up rounds (built by WP33)

`src/recovery/requester.rs` holds what a round is and decides whom to ask,
when, and for which page; `state/recovery.rs` hands it the node's links and
sends what it asks for.

**When.** A round begins on every topic the node subscribes to at every
epoch install, which covers the start of the node. The install asks nobody:
the links of the epoch are not formed. The slot clock's tick asks. A round
that sufficed (below) is followed, `catchup_refresh_ticks` (600) after its
end, by one that asks a single peer; zero means never. A round that did
not is followed by a full one `retry_ticks` (60) later. Either begins only
once the node holds a link on the topic with a peer it may ask, so a node
without a link is told once that its round ended and not every minute.

A round that ended without a peer to turn to is not waited out. It ends
fifteen ticks after the install under the defaults, which is also the slot
of the fifth dial pass, and a node whose first links come from that pass or
a later one would otherwise be told that nobody was asked in the slot it
dials them and ask them nothing for sixty ticks more. The round that
follows such a round begins at the first tick a peer is there to ask (the
CIP: "as links for a new epoch become available").

**Whom.** The peers the node holds an active link with on the topic, in the
order of their keys, are walked from the peer at

`u64(first 8 bytes of SHA-256(LP("pubsub-node/catchup-offset/v1") ‖ LP(selection secret) ‖ LP(T) ‖ u64(e) ‖ u64(round)))`

modulo their count, `e` and `round` big-endian, `round` counted from zero
within the epoch. The secret is the one the node draws its picks with, so a
peer can neither predict where the node begins nor arrange to be asked
first. The selection policy holds the secret and nothing else does, so the
policy is asked for the number (`ConnectionStrategy::catch_up_offset`); a
policy without a secret has its node begin at the lowest key.

A round asks `catchup_peers` (3) peers. Until `catchup_fallback_ticks` (5)
have passed since the round began it asks only peers the node selected
itself: their links come from the node's own private picks, where a peer
that asked to be admitted chose itself. From then on it asks any linked
peer. A peer whose request is not answered within `request_timeout_ticks`
(10), whose walk took too long (below), whose session ended, or whose
response is refused has not answered and is replaced by the next of the
walk, until `catchup_peers_max` (6) peers were asked, and until the round
has turned to twice that many, those it gave up as busy among them (below).
A node has at most `max_inflight_per_peer` (2) requests pending at one
peer, on whatever topics.

A response is taken only from a peer the node still holds a link with on
the topic. A peer that gave its link up after it was asked holds no place
among the node's peers and no admission; what it sends is dropped
(`not_linked`), it has not answered, and it is not struck.

**Which page.** While no round on a topic has sufficed in this process, a
peer's walk begins just below the node's own key: the greatest 32 bytes
below it. The head under the node's own key is then the first message of
the walk's first page, and the node learns it whatever else the peer holds
and however the walk ends. When the peer has reached the highest key the
walk is begun again at the lowest and ends where it began. Once a round
has sufficed, a walk begins at the lowest key.

**The pages asked ahead.** A node can sign with publisher keys beside its
identity key, and such a key can lie anywhere among the keys of a topic. A
walk that begins below the node's own key is preceded by one page at each
further key, asked just below it, one after the other in the order of the
keys; a key that an earlier page has passed is not asked at. The heads of
such a page are taken like those of any page, and the walk brings them a
second time when it comes to them. A peer has then shown what it holds of
every stream of the node after as many pages as the node has keys. The
pages are not further pages of the walk; each costs the node's allowance at
the peer a request and what the page carries, which can be a full page. The
first form had none, and the form after the review counted a peer as heard
only when its walk had come to every key: one peer that walked slowly held
the gate of a node with a publisher key for as long as its walk took, 2,314
ticks in the check's measurement.

**What an answer is.** A peer has answered when its walk reached its end. A
round's count of answers is what the gate below reads, so it is kept
strict:

- A peer is asked for `catchup_max_pages` (256) pages after a page that
  said that there is more; the request that begins the walk again at the
  lowest key is not one of them, so a setting of zero still lets a peer
  that holds little answer. A peer whose pages ran out before its walk
  ended **has not answered**: what it sent was taken, and it is counted as
  asked. The appendix counted it as an answer. **The default stays at
  256.** It is the bound on what one peer can make a node fetch in one
  round: every page may be full, and a full page is 262,144 bytes.
- **What bounds a topic a peer can answer** is the serving allowance, and
  the pages only for small heads. A page carries what the peer's allowance
  pays for and at most 64 publishers. Under the defaults on both sides a
  peer hands over 4 MiB at once and then what two ticks regain, about
  128 KiB, with every page. Within 256 pages that is the heads of some
  16,000 publishers if a head is under 2 KiB, some 8,000 at 4 KiB and
  some 500 at 64 KiB, about 34 MiB at the most, and the walk takes some
  eight minutes. The first form of this record gave 16,000 publishers
  whatever their size; that was wrong for large heads. **For the owner**:
  the nodes of a topic that holds more than this are never answered under
  the defaults, and a node without a record of its own stream there does
  not publish without `fresh_start`. Such a topic needs a larger serving
  allowance at its peers as well as more pages. The rule below under
  which a round suffices could be read on what peers showed of the node's
  own streams alone, without one complete walk; that would end the
  dependence of the gate on the size of the topic, and is not what the
  design says.
- **A walk has a time**, counted from the first request to its peer:
  `request_timeout_ticks`, and for each request the walk may be made of
  the wait for a busy peer (below) and one tick. A walk is made of its
  first page, `catchup_max_pages` further ones, the request that begins it
  again at the lowest key, and the pages asked ahead: 10 + 258 × 3 = 784
  ticks under the defaults for a node with one key. A peer that is not
  through by then **has not answered** (`walk_too_long`); what it sent was
  taken, and it is counted as asked. This is the pace of a peer that
  serves a walk from an allowance it has used up, as the node reckons it
  from its own settings: such a peer hands over a page, says `Busy` once,
  and has regained a page when it is asked again two ticks later. The
  forms before had no such time. Each request had its own, and the count
  of `Busy` begins anew with every page (below), so one peer that said
  `Busy` eight times before each page and sent 257 pages that said nothing
  kept a round open for 24,930 ticks: the round's end, what the
  application is told, the round that follows and, in a round that asks
  one peer, the node's record of a stream that is behind all waited for it.
  **For the owner**: the time is derived and is no setting. A peer whose
  allowance regains less than the node reckons, or is drawn on by others,
  and whose walk is near the longest a node asks for, is cut; a higher
  `catchup_max_pages` gives every walk more time.
- **`Busy` is no answer and no failure.** The peer is not replaced. The
  same page is asked of it again, under a new request id, after the time an
  allowance needs to regain more than a request costs, and one tick more:
  512 bytes divided by the node's own `serve_peer_refill_bytes`, and two
  ticks; at most `request_timeout_ticks`, and two ticks at the least
  whatever that setting is, which may be one. The node cannot know its
  peer's settings and reckons with its own; under the defaults the wait is
  two ticks. More than the cost, and not the cost as the design has it: a peer
  charges a request before it finds that its allowance does not cover the
  answer, so an allowance that regained the cost and no more would pay for
  every request and for no answer. One tick more than that: the wait is
  counted in the node's ticks and the allowance in the peer's, and every
  node reads its own clock. A peer says `Busy` once in a tick and nothing
  more in it, so a request sent one tick after a `Busy` by a node whose
  clock is ahead reaches the peer in the tick of its `Busy` and is not
  answered; its time would run out on a peer that had only been busy. With
  two ticks the peer has passed that tick for any two clocks less than a
  slot apart.
- **A `Busy` is read as said of every request the node has pending at that
  peer.** A peer says `Busy` once in a tick, so of two requests its
  allowance does not cover one is answered and the other is not. Each is
  pending no longer and each is asked again after the wait.
- **A peer that answers `Busy` more than eight times in a row, with no page
  in between, has failed in the round.** The number is a constant of the
  implementation and no setting. The count begins anew with every page:
  a peer that serves a walk longer than its allowance says `Busy` between
  its pages for as long as the walk lasts. The first form counted every
  `Busy` of a round, and such a peer was given up at its ninth although it
  handed over every head; no round on a large topic was ever answered.
- **A peer that only said `Busy` was not asked**, as DESIGN 14.6 has it
  ("does not count the peer as asked"): a peer given up as busy before it
  sent a page is not counted in `CatchUpCompleted.asked` and not against
  `catchup_peers_max`, and the round does not turn to it again. Such a
  peer has not been heard, which the rule below reads. It is one of the
  peers the round *turned to*, and a round turns to at most twice
  `catchup_peers_max` peers: twelve under the defaults, nine requests of
  512 bytes to each that stays busy. **For the owner**: the first form
  counted such a peer as asked, so six busy peers ended a round while a
  seventh was never asked. The form after the review counted it against
  nothing, and a round among busy peers turned to every peer the node
  holds a link with: its length and its requests grew with the node's
  degree. The reading taken now is the design's sentence for what the
  application is told and for the six, and a bound of the implementation's
  own, twice the setting, for the peers a round turns to in all. The
  factor is the implementer's.

**Heard.** A peer has been heard when its pages have passed every key the
node signs with: its identity key, which is where the walk begins, and any
publisher key it was given, at which a page is asked ahead of the walk.
Such a peer has shown the node what it holds of the node's own streams. A
peer that answered has been heard. In a round whose walks begin at the
lowest key no page is asked ahead, and a peer is heard when its walk has
come to each key; so is it for a key that has no bound below it.

**When a round suffices.** Two things have to hold.

- *The node's own selections stand behind the round*: every peer the round
  turned to that the node selected itself was heard, and one such peer at
  the least.
- *It has enough answers*: `catchup_peers` peers answered it, or one
  answered, every peer the round turned to was heard, and the round is to
  ask nobody else.

A round that asks one peer after a round that sufficed is held to the
second alone: it asks whichever peer the secret names, and the node's
numbering has been opened by then. Three things follow.

- *A round can suffice before it ends.* A peer that was heard and walks on
  does not hold the gate, and the node's record of its own streams follows
  the heads at that moment. The first form waited for every walk, and each
  page had its own time to be answered: one peer of three that answered
  each request late, with empty pages, kept a node from publishing for some
  forty minutes without a penalty. What a peer can still hold back is its
  first page, for the nine requests a busy peer is allowed: some hundred
  ticks, after which it is given up and replaced. For a node that signs
  with further keys it is one such page for each key.
- *An answer does not suffice beside a peer that was never heard*, unless
  `catchup_peers` peers answered and the peer is not one the node selected
  itself.
- *The answers of peers the node did not select do not stand for its own
  selections.* A peer that asked to be admitted chose itself, and an
  adversary can send as many such peers as a node admits; the peers the
  node selected are the ones nobody could arrange. Those serve the node
  from the half of their allowance that the peers they admitted share
  (the reserved half is for the peers *they* selected), and others can
  draw that half down; and their links can be kept from forming by filling
  the admissions of the peers a node picks. In the first form a selected
  peer was given up as busy, a peer the node had not selected answered
  that it holds nothing, and that one answer opened the gate: the node
  signed a sequence number a second time. The form after the review closed
  it for one such answer and left it open for `catchup_peers` of them, and
  for a node none of whose own selections held a link: there one admitted
  peer's answer, with nobody else to ask, sufficed. Now neither does. The
  round ends without having sufficed, the node refuses to publish, and the
  next round begins `retry_ticks` later. **For the owner**: this is
  narrower than DESIGN 14.6, which opens the gate when "at least one peer"
  answered, and its price is under the consequences below. "Own
  selections first" still asks exactly the peers that serve the node from
  the half others can draw down; DESIGN 14.8 reserves the other
  direction. What is left to an adversary is to keep a node from
  numbering, not to have it number over itself.

**The end.** A round ends when no request of it is pending or waiting and
either enough peers answered or nobody is left to ask. A round that nobody
answered does not end before `catchup_fallback_ticks` and
`request_timeout_ticks` have passed since it began, so that a node whose
links form a moment after the install is not told at once that nobody
answered. The application is told `CatchUpCompleted` with the topic, the
epoch, how many peers were asked and how many answered. An answer is not
proof that nothing was missed, and the notification's documentation says
so. The counts do not say whether the round sufficed: a round can end with
an answer, even with as many as it asked for, and without having sufficed,
and can suffice before it ends. **For the owner**: nothing the application
is told says which. A field of the notification would; that is a change to
a type DESIGN 14.10 fixes, and is not made here.

### What a response may be

A catch-up response that answers a pending request is held against the
request before a message of it is looked at (`check_heads`), in this order:

1. An empty or busy response carries no message, and exactly a partial one
   names where the next page begins.
2. At most 128 messages, counted before any is looked at, of at most
   262,144 bytes together.
3. Every message is of the request's topic.
4. The messages are grouped by publisher, the publishers ascend strictly in
   the order of their keys, and the first is above the request's bound.
5. A publisher has one message, or two with one sequence number and
   different hashes, the lower hash first.
6. The next page begins **at or above the last publisher of this page and
   above the request's bound**. The appendix had it equal to the last
   publisher; a responder names the last stream it looked at (above), so a
   page may end above its last head and may hold no head at all. Above the
   request's bound, strictly: a peer cannot hold a node at one bound.

A session's decoder has enforced the first two; they are checked again
because a response reaches the node's state as a value.

A response that fails is dropped whole (`malformed_response`), and its peer
is **struck**: it is asked nothing more in this epoch, on any topic. The
strikes are let go at the next install, with the links. Since WP34 the
response is reported as well, as a range response that fails its own
checks is (below).

A response that answers no request pending at its peer (an id the node did
not give, the id of a request to another peer, a second answer, an answer
that comes after its request's time) is dropped (`unsolicited_response`)
and changes nothing. It strikes nobody: a late answer is such a response,
and an honest peer sends one.

### The messages of a response

Each message of a response takes the message path from the check of its
topic on. In place of the link a delivery arrives on stands the fact that
the node asked this peer.

- A message whose publisher may not publish on the topic as the node sees
  the chain is dropped, and with it what else the response holds of that
  publisher. Nobody is held to it: two nodes may see the chain at different
  points.
- A message whose signature does not verify ends the response. Every link
  the node holds with the peer on the topic is given up, the peer is
  reported (`Effect::Misbehaved`, `invalid_signature`, as on a link) and
  struck. What the response held before that message was taken. The report
  names a link that was held: a response of a peer without one is not
  taken.
- A message the node holds is passed over without a record in the
  operator's log: it is what a round finds for most publishers.
- Every other message goes to the acceptance point as one a peer's answer
  brought (`DeliverySource::CatchUp`), and what is accepted is forwarded to
  the node's other peers, and not to the peer that sent it. The acceptance
  point finds the gap below a head it did not know, and range recovery
  asks for it.

### The gate of the node's own numbering

`Recovery::next_publication` gives the sequence number and the parent of
the node's next publication on a stream:

- **A stream the node has a record for** (a publication in this process;
  with WP35, a cursor read from a file) continues after that record. No
  round is waited for.
- **Any other stream waits** until a catch-up round on the topic has
  sufficed in this process (above). Until then the request to publish is
  refused with `CatchUpPending`. From then on the stream continues after
  the head the node learnt, with that message as the parent; two messages
  at the head are `OwnEquivocation`; a stream no peer knew begins at zero.
- **A round that ended without having sufficed** opens the gate only under
  `fresh_start`, the operator's statement that the node's keys have never
  published in the deployment. Before a round has ended the setting is not
  read: a node whose operator left it on from the first run still asks.
- What a round said of a topic is kept while the node subscribes to the
  topic without a break. A topic the node left and came back to is asked
  about again.
- **A record that is behind.** A message under the node's key above its
  last publication blocks the next (ADR 0058, as built by WP26): the node
  cannot tell from one message how far the stream reaches. When a round on
  the topic has sufficed, the node's record of each such stream moves to the head the round found, if it holds exactly one message
  there (`Recovery::follow_heads`), and the node continues from it as a
  node would that was restarted without its record. Two messages there stay
  a block. This is how a cursor read from a file, which a catch-up finds to
  be behind, is brought up.

A restart without persistence can therefore not reuse sequence numbers
because its peers were slow or absent: it refuses to publish.

### Range recovery (built by WP34)

For each missing range the application was told of, the node asks one
linked peer at a time for a chunk of at most 64 sequence numbers, the
highest of the range. It looks at its ranges at every tick and after every
answer to such a request (`Requester::survey`, `Requester::ask_ranges`;
the rules are in the documentation of `src/recovery/requester.rs`). The
order, the peer asked after progress, the range that has nobody to ask
and what a look costs are as the review of the package left them
(`analysis.md`, addendum 33; `deviations.md`, W34-17). The check of the
review's fixes bounded the preference for a peer whose parts come at
once, keeps a pass from ending with every linked peer asked while the
links of an epoch form, and put numbers to what the bound on a look
costs (`analysis.md`, addendum 50; `deviations.md`, W34-19). The review
of that check gave each range a record of the peers it was asked of,
where the bound rested on the turns of the topic, and lengthens a row
of parts after a request that came back late (`analysis.md`, addendum
51; `deviations.md`, W34-21).

- **What the node is doing about a range is the requester's.** The tracks
  say which positions are missing. Whom the node asked for a range, how
  its pass stands, which request is pending and until when it rests are
  kept beside the rounds, by stream and first sequence number, and are
  brought in line with the tracks of the streams whose missing ranges
  changed since the last look (`Tracks::take_changed`): a range the
  requester knew, or a part of one that a message split, keeps what was
  known of it; a range that is gone takes its pending request with it,
  whose answer then answers nothing.
- **Order.** The streams that have a range to ask for take turns, and a
  turn is one request. The stream whose turn came longest ago is the
  next, and a stream the node begins to ask about comes after those that
  wait. A stream that cannot be asked about when its turn comes has had
  it. Within a stream the range the node has known longest comes first:
  of two ranges met at one look the higher is the older, a part of a
  range is as old as the range was, and a range whose pass ended without
  a message of it is from then on the youngest of its stream. **This is
  not DESIGN 14.7's "in order of age"**, which holds within a stream
  alone: by age over all streams, the ranges nobody can fill of some
  streams, which a few registered keys can make at will on an open
  topic, came before every range that went missing after them.
- **How many.** `max_inflight_total` (8) requests for ranges at once,
  and `max_inflight_per_peer` (2) requests at one peer, the requests of
  the catch-up rounds counted with them. `max_inflight_total` is not held
  against the rounds, which have their own bound. One request for a
  range is not held to the limit at one peer: the one that goes to a
  peer without room where the range would otherwise be asked of
  another peer a second time (below, a peer without room).
- **Whom.** The peer whose delivery revealed the range, once: an answer
  of it that brings nothing ends that. After an answer that brought a
  message, the peer that sent it, if the answer came within a tick of
  its request or its run was every sequence number asked for; a peer
  that brought a part and brought it late is not preferred. Else
  the linked peers of the topic in turn, in the order of their keys, the
  turn passing from range to range. A stream keeps a hint for each range
  it may track and no more.
- **The turns of a range.** The turns of a topic are one place among
  its linked peers, which every request by the turns for a range of the
  topic moves on. What one range is owed does not rest on that place:
  the requests for other ranges move it, and a peer that may publish
  on the topic can have such requests made when it likes. A range
  keeps the peers it was asked of (`Hunt::turned`). A request by the
  turns goes to the next peer in turn that can be asked and is not
  among them, and when every peer that can be asked is, the record
  begins anew with that request. So the turns of a range come to each
  peer that can be asked before they come to any a second time. A peer
  that cannot be asked when the turn of a range comes (it has as many
  requests as one peer may, said `Busy`, or did not answer a moment
  ago) is passed over and was not asked: once it can be asked, the
  turns come to it before they have come to any other peer twice.
- **A peer without room.** A peer that said `Busy` or did not answer
  is passed over on its own word, until it can be asked. A peer that
  has as many requests pending as one peer may have is passed over
  only while another peer can be asked that the range was not asked
  of. Where the request would go to a peer the range was asked of
  already, because the turns would begin anew or because the peer
  asked first would be asked beyond its row for want of another, a
  peer that the range was not asked of and that lacks nothing but
  room is asked in its stead, over `max_inflight_per_peer`: once in a
  round of the turns of a range. The room of a peer is taken by the
  requests for other ranges, and a peer that may publish on the topic
  has the node make those when it likes, by gaps in streams of its
  own that it sends through the peer that holds a range; were that
  peer passed over like the others, it could be kept from the range
  for as long as another hands the range over a message at a time. A
  range that has no peer it could be asked of a second time waits for
  room as every range does: it is idle when the room is there.
- **Parts in a row.** A peer is not preferred without end for parts
  that come at once. After two answers in a row that each brought a
  part of what was asked (`PART_ANSWERS`), the next request for the
  range goes by the turns of the range, to another peer than the one
  that brought them. If that peer brings nothing the first is asked
  again, as often, and then the peer the turns come to next; if it
  brings a part at once it is the one asked first from then on. An
  answer that brings all that was asked ends a row, and while no other
  peer can be asked, nor any lacks only room, the first is asked on.
  Two, because a part is what
  an honest peer sends where its response ended for its size or where
  it holds no more, and a second can be what it holds below a gap of
  its own.
- **A request after a row that comes back late** (later than a tick
  after it was sent) and without a message has cost the range that
  time: its peer answered late that it holds nothing or is busy, or
  let the request run out. Each time, the rows of the peer asked first
  become two parts longer (`Hunt::row`): two, four, six. An honest peer
  whose answers are all parts, because its messages are large, loses
  `n` requests so among its first `(n + 1) * (n + 2)` answers, and
  not one for every two. A request that comes back at once leaves the
  row as it was, one that ends with its peer's session is not held to
  be late, and one that brings a message makes its peer the one asked
  first, with a row of two. An answer of the peer asked first that
  brings all that was asked ends its row and leaves its rows as long
  as they had become: an honest peer answers some requests with a
  part and others with all, and loses as many requests as half its
  longest run of parts, whatever the length of the range.
- **A pass** is `range_peers_per_pass` (3) peers asked one after the
  other without a message of the range. It ends there, or when every
  linked peer that may be asked was. The application is told once
  (`GapUnrecoverable`, not given up)
  until the range makes progress. The range rests for `retry_ticks` and
  the pass that follows asks the peers that were not asked; when every
  peer was asked it rests for `reask_ticks`, and all of them may be asked
  again. A range for which peers are left that cannot be asked at this
  tick (they have their requests, said `Busy`, or are excluded) waits for
  the next look and is not rested. The gap report shows how the last pass
  for a range ended (`GapEntry::unrecoverable`) until the range makes
  progress or an epoch is installed.
- **While the links of an epoch form**, a pass does not end because
  every linked peer was asked: at the first ticks of an epoch "every
  linked peer" is whoever linked first. Until `catchup_fallback_ticks`
  and `request_timeout_ticks` have passed since the install, the range
  waits, nobody is told, and the first look that finds a link with a
  peer that was not asked asks it. The exception is a range for which
  `range_peers_per_pass` peers were asked in the pass: the look that
  finds the new link ends that pass as a pass of three ends, the
  application is told that no peer had the range on the word of the
  three that linked first, and the peer that linked since is asked
  when the range has rested for `retry_ticks` (60). When the time of
  the links is over and every linked peer was asked, the pass ends,
  the application is told and the range rests for `reask_ticks`. A
  range that ended its pass so at the first tick with a link rested
  for `reask_ticks` beside the links that formed a tick later.
- **Nobody to ask.** A range is not rested while the node holds no link
  on the topic with a peer it may ask: the first look that finds such a
  link asks. The application is told once that the range has nobody to
  ask (`NoPeers`), and not before `catchup_fallback_ticks` and
  `request_timeout_ticks` have passed since the epoch was installed, the
  time a round gives the links of an epoch to form. The tick that
  installs an epoch looks at the ranges before a link of the epoch has
  formed; a range rested there waited `retry_ticks` beside the new
  links, and under epochs no longer than that was never asked for.
- **`Busy`** is read as in a round: said of every request the node has
  pending at the peer, of both kinds, and no answer. The peer is not
  counted in the pass, is asked for no range for the wait of a round's
  busy peer, and the range goes to another peer meanwhile. More than eight
  in a row for one range, with no answer of another kind and no failure
  between them, count the last peer as asked, so a range among busy
  peers has passes that end.
- **A peer that does not answer in time** is asked for no range for
  `request_timeout_ticks`, for twice as long each time it happens again,
  and for `reask_ticks` at the most; requests that run out at one tick are
  one failure, and the requests of both kinds feed it. A response of the
  peer that is what a response may be ends it, whatever it says, and so
  does an epoch install. **The catch-up rounds do not read the
  exclusion**: a round suffices only with the word of every selected peer
  it turned to, and a peer that a round passed over because it was
  silent a moment ago would no longer stand in the way of a gate it
  should hold shut. A peer whose walk was cut is not excluded for it.
- **The end of a session** fails the requests pending at the peer. The
  peer is not excluded and was not asked, as a pass counts it. The same
  holds for a response of a peer that gave its link up since it was
  asked, which is dropped (`not_linked`).
- **A response that answers no request pending at its peer** is dropped
  unread and strikes nobody (`unsolicited_response`), where DESIGN 14.7
  lists "an unknown or reused request id" among what strikes. An answer
  that comes a tick after its request's time is one, and so is the answer
  to a request whose range a link filled meanwhile: an honest peer sends
  both.
- **A structurally invalid response strikes and is reported**
  (`check_run`: the counts and the bytes before a message is looked at,
  then the stream, the range, the order, the status, the parent links and
  the conflicting messages). The report is a third meaning of
  `Effect::Misbehaved`, beside a severed link and a handshake violation
  (`Effect::is_response_violation`): the peer keeps its link. The
  executor writes it to the operator's log (`recovery_violation`) and
  does not hand it to the network, whose report is for what a session
  carried against the handshake. A structurally invalid catch-up response
  is reported the same way.
- **The messages of a run** go to the acceptance point as ones a range
  request brought, each followed by the second content at its sequence
  number if the response carries one. They are taken from the run's
  highest message down, or from its lowest up where only that one lies at
  an end of its missing range, so that a stream which tracks as many
  ranges as it may takes the run (ADR 0058: such a stream takes a message
  only at an end of a range). A message the stream's acceptance allowance
  does not cover ends the run for now: the peer is neither struck nor
  counted, and is asked again when the allowance covers a message; a
  stream whose allowance would not cover one is not asked about. A forged
  message ends the response as in a catch-up response; what was taken
  before it stays.
- **One `GapUpdated` per range and response**, after everything else the
  response had the node tell and send: the range as it was, what is left
  of it, and the state of the parent-hash checks over what the response
  filled: a conflict if a check of any message failed, verified if every
  filled position is held with a content recorded below it and a body
  above it, incomplete otherwise.
- **An epoch install** lets go of the requests, the exclusions, the
  waits for busy peers, the turns of the topics and of the ranges, the
  hints (those that wait for a range to be declared among them), the
  rows and the passes of the
  epoch before: every range is one nobody was asked for, and is asked
  for at the first tick the node holds a link. A range keeps its age and
  a stream its turn.
- **What a look costs** does not grow with what is missing. A look reads
  the tracks that changed since the last one. It turns to one stream for
  each request it makes and to thirty-two more at the most (`LOOK_SPAN`),
  and a stream it turned to goes to the end of the line, so the looks
  that follow come to every stream. It wakes the ranges whose rest is
  over at this tick and no other. Two things go through more, each
  once: an epoch install goes through every range, and a review of the
  publishers' standing, which reads every track as it did, names every
  stream that has a missing range as changed. **The price of the
  bound**: a stream that waits and cannot be asked about takes its turn
  all the same (its allowance covers no recovered message, no peer is
  free for its ranges, the node holds no link on its topic, or its
  linked peers were all asked while the links form), and a stream that
  can be asked about waits one look for every thirty-two such streams
  before it. Behind `n` of them it is reached at look `n / 32 + 1`: the
  32nd behind 1,000 and the 2,049th behind 65,536, as many as a topic
  may have streams by default; a look is a tick while no request is
  pending.

### Persistence (built by WP35)

The node's record of its own streams is written ahead of sending: the
effect that persists a publisher's cursor precedes the sends of the
publication it belongs to, and if the write fails the loop stops and
nothing is sent. The shell executes persistence inside the event loop, in
order, so an operation is complete before the next effect of its batch
runs. The other operations (the tracker's snapshot, the bodies, the
evidence of equivocations) report a failure in the status and do not stop
the node. With `PersistenceMode::Off` nothing is written and the gate above
is what keeps a restarted node from numbering over itself.

*As built by WP35* (`specs/018-cip-reference-node/deviations.md`, W35-1
to W35-11). The state is in `<data_dir>/recovery`, with a `deployment`
file that names whose it is; another deployment's refuses the start. The
snapshot keeps the abandoned ranges, what the track remembers of each
position and how long it holds the stream, beside what 2.10 lists. A
cursor read back is used at once, as above; the tracks and the bodies
wait for the first install and are held there to the node's present
subscriptions, publishers, retention and limits, and nobody is told of
them. No snapshot is written while they wait. Bodies are taken only by a
node that keeps them. A node that keeps nothing does not start where an
earlier run kept a cursor, since a later run keeping it would number
from a stale place. The review and its check are `analysis.md`, addenda
60 and 61 (F379 to F392).

## Consequences

- A node that starts, and a node that begins to subscribe to a topic,
  refuses to publish on it until a round has sufficed: under the defaults
  one or two slots after its first link is formed, if its peers answer. An
  application that publishes at start has to ask again; `CatchUpCompleted`
  tells it that a round ended and not that the node numbers now.
- **A peer that holds a link and says nothing can keep a node from
  numbering.** One the node did not select does when fewer than
  `catchup_peers` other peers answer: the round ends beside a peer that
  was never heard, and a node with more links replaces it. One the node
  selected itself does whatever the others answer, in every round that
  turns to it; a round turns to three of the node's selections, from where
  the secret names, so a node with more selections than that passes it by
  in some rounds and a node with few does not. A node whose session with
  the peer ended no longer holds the link in the next round. That is the
  price of not letting the answers of peers that chose themselves stand
  for peers that were kept from answering.
- **A node none of whose own selections holds a link does not number**,
  unless its operator states `fresh_start`: the answers of the peers it
  admitted do not open the gate alone. DESIGN 14.6 would have it number.
- A node with no peer on a topic does not publish there, unless its
  operator states `fresh_start`. This is the price of not signing a second
  content, and the design names it.
- A node whose peers all withhold its head is not protected: a peer can
  withhold a head and cannot make one up. Three answers, from peers taken
  in an order no peer can arrange and from the node's own picks first, are
  what stands against it; from `catchup_fallback_ticks` on the peers are
  any the node holds a link with, and the rule that the node's own
  selections stand behind a round is what stands where its picks were
  kept from answering. A selected peer that is the adversary's own, and
  answers, is one of the three the secret named.
- The second stretch of a walk can bring heads a second time: a peer whose
  remaining streams fit one page sends that page whole, with the heads
  above where the walk began. They are recognised as held and cost the
  node's allowance at the peer their bytes once more.
- The fixtures of the tests about other things take their node's peers to
  have answered (`Recovery::assume_caught_up`, compiled for tests only), as
  they write its links. The shell's tests let two nodes ask each other.
- The prototype profile is untouched: it keeps no recovery state, asks
  nobody and takes no response. The experiments pin (ADR 0064) passes with
  its recorded digests.
- The tests of the rounds are through `apply`, with scripted peers and with
  several states that exchange effects, and of `requester.rs` alone, among
  them a property that walks what `serve_heads` serves. Single changes to
  the code each fail a named test (`deviations.md`, section of WP33).
- **The tests of the package were written after its code.** The
  constitution's second principle and the plan's rule 2 ask for the test
  first, failing for the right reason, and the principle is binding for
  recovery; `tasks.md` records T117 as done all the same. The order cannot
  be made good. What stands in for it is the table of single changes, and
  it did not hold: the review found a test that could not fail (the known
  cursor, whose gate was open), behaviours no test held, and defects of
  the rounds themselves, one of which let a node sign a sequence number
  twice and one of which kept the nodes of a large topic from publishing
  for good. The tests of the review's fixes were written before the code
  was changed and seen to fail, and the changes the review named were
  made again against the new tests (`deviations.md`, W33-15 to W33-19). Whether the package is taken with
  this is the owner's to say.
- **The check of those fixes found the gate still open** to the answers
  of peers the node did not select, a walk without a time of its own, and
  a node with a publisher key held by one slow peer (`analysis.md`,
  addendum 32). The rules above are as they stand after it: the node's
  own selections behind a round, the time of a walk, the pages asked
  ahead, and the bound on the peers a round turns to (`deviations.md`,
  W33-20 to W33-22).
- The rounds write to the operator's log what the operator cannot see
  otherwise: a peer a round gave up and why (`catch_up_peer_given_up`), a
  peer struck and the rule its response broke (`peer_struck`), and a
  stream of the node whose place moved to a head a round found
  (`own_stream_followed`). No test reads them.
- **A range is recovered from one honest linked peer that holds it**,
  whatever the others do: each of them costs the time of a request at the
  most before the turn passes, and a pass that brought nothing costs its
  rest. Under the defaults a range behind five silent peers is asked of
  the sixth within some two minutes of slots. A node none of whose
  linked peers holds the range tells its application once and keeps
  asking, at the pace of `reask_ticks`.
- **A peer that answers with less than it holds is asked for the rest
  only while it answers within a tick or brings the whole of what was
  asked.** A partial run is an answer a peer may send. One that comes
  late passes the turn to the next peer, so a peer that drips a range
  out at the last moment of each request has one request in as many as
  the range has peers; the review measured the form before it at one
  position in nine ticks with nobody else asked. What this record said
  was left, that a peer which answers at once with one message of
  sixty-four "keeps the preference, at one position for each exchange,
  and costs the range no more time than its own answers take", was
  wrong: such a peer was the only one asked, and its own answers took
  a tick for each position of the range. The check of the review's
  fixes measured 150 positions filled at slot 151 by that peer alone,
  beside two peers that held all of it. With the bound on parts in a
  row the same range is filled at the third slot, and beside one peer
  that holds it behind four that do not, at the eleventh. What this
  record said was left after that check understated two things, which
  the review of the check found (`analysis.md`, addendum 51). It said
  that the turns are those of the topic, "so the requests for its
  other ranges move them": with a second range on the topic handed
  over in step, the request after each row of the first went to the
  same peer every time, and a peer that held the range was not asked
  in sixty slots; a peer that may publish on the topic can arrange
  that. And it said that an honest peer whose answers are all parts
  "is left for every third request", and not what that costs beside
  peers that do not answer: a request's time for every two answers,
  150 positions that come eight at a time filled at slot 91 where
  they were filled at the first. Both are changed: a range has its
  own record of the peers it was asked of, and a row is two parts
  longer after each request that came back late. Measured through
  `apply`: the range beside a second one is filled by the fifth slot,
  and the 150 positions at slot 31, after three requests that ran out
  and not nine. What is left now: a peer that hands a range over a
  message at a time has two requests in three for it until its turns
  have come to a peer that holds it, two ticks for each of the other
  peers and the time each of those takes to answer; beside `m` peers
  that answer late or not at all its rows are the longer ones too, and
  it brings `m * (m + 1)` messages at the most before the range was
  asked of them all, where it brought two for each; a peer that is kept
  at its limit of requests whenever the turn of the range comes is not
  reached, and the range goes on between the one peer and the others;
  an honest peer whose answers are all parts still loses the time of a
  request to peers that do not answer, three times in nineteen answers;
  and a peer that answers at the last moment with all of each request
  keeps the preference at sixty-four positions for each. Whether two
  is the number, whether a row should grow by two, whether a range
  should wait for a peer that only lacks room, and whether a share of
  the chunk should be asked of a second peer as well, is the owner's
  to say (`deviations.md`, W34-15). Two items of that list were not
  remainders, which the check of those fixes found (`analysis.md`,
  addendum 52). The peer "kept at its limit of requests" is kept
  there by whoever may publish on the topic: two gaps of other
  streams revealed through the holder in every slot, and under the
  defaults a range of sixty positions was not filled in sixty slots,
  with no request to the peer that held it. And the longer rows held
  for a peer "whose answers are all parts" alone: every whole answer
  made the rows two parts long again, and 1,000 positions that come
  one, one and sixty-four at a time beside five peers that do not
  answer were filled at slot 161, after sixteen requests that ran
  out. Both are changed: a peer that lacks nothing but room is asked
  over its limit where the range would otherwise be asked of another
  peer a second time, and a whole answer of the peer asked first
  leaves its rows as they were. Measured through `apply`: the range
  beside the crowded holder is filled at the eighth slot, and the
  1,000 positions at the eleventh, after one request that ran out.
  What is left after that: the first, third and last items of the
  list above; a peer that said `Busy` or did not answer is passed
  over for its wait, and what a peer that may publish can do to the
  serving allowance the node has at a holder, so that the holder says
  `Busy`, is not measured; and a peer can have more requests pending
  than `max_inflight_per_peer`, which DESIGN 14.7 does not provide
  for and which is the owner's to accept (`deviations.md`, W34-15,
  item 13).
- **One stream takes one request in as many as there are streams that
  wait**, whatever it has missing. A stream with one gap beside twenty
  streams of sixty-four ranges each that nobody can fill is asked about
  when each of the twenty has had one turn, which is a request or
  nothing; before the review it waited behind every one of the 1,280
  older ranges, and was not asked about in the 188 ticks the review
  ran. The price: the ranges of
  one stream are not asked for eight at a time while other streams
  wait, and the order over streams is no longer the order in which the
  ranges went missing.
- **A node without a link tells its application so after a while and not
  at once**: fifteen ticks after the install under the defaults. An
  application that reads `NoPeers` as the state of the node's links at
  this tick reads it late.
- **A node with three links or fewer tells its application that no
  peer had a range at the same time and not sooner**: while the links
  of an epoch form, the word of every peer linked so far does not end
  a pass. A peer that links within that time is asked at the next look.
  One that links after it, beside peers that were all asked, is asked
  when the range's rest is over, `reask_ticks`, or in the next epoch:
  nothing wakes a resting range when a link becomes active.
- **A stream that can be asked about waits behind those that cannot**,
  a look for every thirty-two of them. A publisher can hold a stream
  of its own in that line, by publishing at the rate of its allowance
  beside a gap; the registration of a key and the bound on the streams
  of a topic limit how many. Whether thirty-two is the number, and
  whether such a stream should stand in the line, is the owner's to
  say (`deviations.md`, W34-15).
- **A peer that sends what no response may be keeps its link.** It is
  asked nothing more in the epoch and the operator's log names it; the
  network is not told. Whether such a peer should lose its links, or be
  reported to the network as a handshake violation is, is the owner's to
  say (`deviations.md`, W34-15).
- **The tests of range recovery were written after its code**, as those
  of the rounds were. What stands in for the order is the table of single
  changes in `deviations.md` (W34-16), each of which fails a named test.
  It did not hold: the review found a row that did not fail in the form
  it was run, ten behaviours no test held, and four defects of the
  schedule, the gravest of them a range that met an epoch install
  without a link and rested beside the new links, and work for every
  answer that grew with everything the node missed. The tests of the
  review's fixes are in W34-18 with the single change each fails under;
  they were not all written before the code they hold, and which of
  them fail against the code as the review found it is said there.
  Whether the package is taken with this is the owner's to say.
- **The check of those fixes found two of them incomplete**: the peer
  that brings a message at once kept a range to itself, and a range
  that the peers linked first in an epoch had nothing of rested beside
  the links that formed after (`analysis.md`, addendum 50). The rules
  above are as they stand after it: the bound on parts in a row, and
  the pass that does not end while the links of an epoch form
  (`deviations.md`, W34-19 and W34-20). An attempt at them that was
  interrupted left one of the single changes of its test runs in the
  working tree; the single changes are run in a copy outside the
  checkout since.
- **The review of that check found the bound on parts incomplete in
  its turn** (`analysis.md`, addendum 51; `deviations.md`, W34-21 and
  W34-22): it rested on the turns of the topic, which other requests
  move, and it cost an honest peer that answers in parts a request's
  time for every two answers beside peers that do not answer. Three
  findings were major, and the two rules above that name the record
  of a range and the request that comes back late are what they
  changed. Two statements of this record were wrong and are corrected:
  that the turns "pass over no peer", and that while the links of an
  epoch form a new link is always asked at the next look.
- **The check of those fixes found both changes incomplete**
  (`analysis.md`, addendum 52; `deviations.md`, W34-23 and W34-24).
  The record of a range passed over a peer without room, which a
  peer that may publish can arrange; the fix before had named that
  and called it a question for the owner. And the fix for the rows
  had introduced a reset of their length by every whole answer, which
  no record stated and no test held. The rules above on a peer
  without room and on a whole answer of the peer asked first are what
  this check changed, and with the first a peer can have more
  requests pending than `max_inflight_per_peer`.
- Range recovery writes to the operator's log a request for a range that
  failed and why (`range_request_failed`) and a response that was refused
  for its structure (`recovery_violation`, beside `peer_struck`). No test
  reads them.

## Alternatives considered

- **Asking on link activation**, as the appendix has it. A link becomes
  active inside the handshake's transition; asking there puts a second
  concern into it and makes the order in which peers are asked the order
  in which they answered the handshake, which a peer controls. The tick
  asks, in the order the secret names.
- **A round-robin cursor over the peers**, as the appendix has it. The
  same first peers every round: a silent or busy set of them blocks a node
  for ever.
- **Counting a `Busy`, or a peer whose pages ran out, as an answer.** Both
  let a peer open the gate of a restarted node without showing it the head
  of its stream.
- **One deadline for a peer's whole walk, in place of the rule that a
  heard peer does not hold the gate.** A walk that is longer than the
  peer's allowance takes minutes by design, so a deadline short enough to
  help the gate would cut honest walks. Both are built: the gate does not
  wait for a walk, and the walk has the time of its pages, which bounds a
  round and not the gate.
- **A deadline for being heard**, in place of the pages asked ahead. For a
  node with a publisher key on a large topic an honest walk takes minutes
  to come to that key, and a deadline shorter than that would give up
  every peer.
- **A second kind of request for the pages asked ahead**, pending beside
  the walk. It would have a peer heard one request sooner, and would give
  `Busy` and the room at a peer a second thing to mean. The pages are
  asked one after the other, before the walk, by the walk's own request.
- **Never replacing a busy peer by one the node did not select.** It keeps
  an answer of an admitted peer from standing for the node's own picks,
  and leaves a node whose picks are busy without anyone to ask, where
  catch-up is also how a node learns the heads of others. The round asks
  on; what it does not do is suffice.
- **Holding a round to its busy selections alone**, and letting enough
  answers stand for a selected peer that timed out. An adversary brings
  about a `Busy` and not a silence, so this would close the attack as it
  was described. It leaves the node that has no selected peer to turn to,
  and it reads the cause of a failure where the rule is about whose word a
  round has.
- **A setting for the time of a walk or for the peers a round turns to.**
  Both follow from settings that exist; a topic that needs longer walks
  needs more pages too.
- **`fresh_start` opening the gate at once.** A setting left on after the
  first run would then let a restarted node sign at zero before it asked
  anyone.
- **A request for the node's own stream alone** (DESIGN 2.4 names "a
  targeted own-stream request"). The exchange has no such request; a page
  that begins just below the node's key gives the same answer with the
  messages the exchange has.
- **Raising `catchup_max_pages` to cover every stream a node tracks.** See
  above: it quadruples what one peer can make a node fetch, for topics that
  a serving allowance does not cover either.
- **Striking for an unsolicited response**, as DESIGN 14.7 lists "an
  unknown or reused request id". An answer that arrives a tick after its
  request's time is one, and comes from an honest peer under load. WP34
  decided the same for range responses, where the answer to a request
  whose range a link filled meanwhile is one more.
- **Keeping an excluded peer out of the catch-up rounds**, as "excluded
  from recovery requests" can be read. A round that passes a silent
  selected peer by is a round that peer no longer holds, and the answers
  of others would open the gate beside it: what the rule about the node's
  own selections is there to prevent. The rounds replace a peer that
  fails them and ask it again in the next.
- **Resting a range when no peer can be asked at the tick**, as the
  appendix's scheduler parks when it finds no peer. Under the bound of two
  requests at a peer, a node with one linked peer and three missing ranges
  would tell its application that nobody had the third, and leave it for
  a minute, because the peer was answering the other two.
- **Counting a `Busy` as an answer that brought nothing**, as the
  appendix has it. Three peers that are refilling their allowance would
  end a pass and have the application told that no peer had the range,
  when none was asked.
- **The ranges in the order of their streams' keys**, as the appendix's
  scheduler walks them. With eight requests at once, the ranges of the
  streams with the highest keys would wait behind every range of the
  others, however long they have been missing.
- **The ranges by age over all streams**, as DESIGN 14.7 has it and as
  the package first built it. A range nobody can fill rests for
  `retry_ticks` and is then older than everything that went missing
  since; enough of them, which registered keys on an open topic make by
  publishing every other sequence number, take every request there is
  room for. The streams take turns, and age orders the ranges of one
  stream.
- **A share of `max_inflight_total` for each topic**, in place of the
  turns. It keeps the ranges of one topic from those of another and
  does nothing among the streams of one topic, where the planted ranges
  are.
- **Reading every track at every look**, as the package first built it.
  The work for one answer grew with everything the node missed, and
  every answer is followed by the next request: the review measured 37
  ms for a response beside 64,000 ranges.
- **Waking a rested range when a link becomes active**, as the
  appendix's `on_link_active` does, in place of not resting it. It puts
  the requester into the handshake's transition, as asking on link
  activation would have put the rounds there. The check of the
  review's fixes named it again, for the range that every peer linked
  so far was asked for; that range is not rested either while the
  links of the epoch form, and the link that forms after that time is
  left.
- **Resting a range that every linked peer was asked for until the
  links of the epoch have had their time**, in place of not ending its
  pass. A peer that links at the second tick is then asked at the
  fifteenth, the application is told that no peer had the range on the
  word of whoever linked first, and every range rested so wakes at one
  tick.
- **One part, or none, before the turn passes.** A part is what an
  honest peer sends when a response ended for its size, and it is the
  best there is to ask for what is left; with the turn passing after
  every part, a range of large messages is asked of every peer in
  turn, those that hold nothing among them.
- **Turns of its own for every range, in place of those of the
  topic**, so that the requests for other ranges do not move them: a
  place among the peers for each range. The turns of the topic spread
  the requests of many ranges over the peers, which turns that each
  begin at the first peer would not. What is built since the review of
  the check keeps both: the turns of the topic say where a request by
  the turns begins, and the record of the range says which peers it
  passes over. A place alone, kept by the range, was the smaller
  change the review named; it passes a peer over for good that has no
  room when the place comes to it, where the record leaves that peer
  one the range was not asked of.
- **Twice as long a row after each request that came back late**, as
  the review of the check proposed, in place of two parts longer. An
  honest peer then loses the time of a request a logarithmic number of
  times and not `n` times in `(n + 1) * (n + 2)` answers. The price
  is on the other side: a peer that hands a range over a message at a
  time beside `m` peers that answer late brings more than `2^m`
  messages before the range was asked of them all, where it brings
  `m * (m + 1)` now, and a bound on the length of a row is one more
  number. For the lengths a range has the two differ little: three
  requests lost in nineteen answers either way, seventeen against
  seven in 342.
- **Lengthening a row after every request that brought nothing**,
  those that came back at once among them. A peer that says at once
  that it holds nothing costs the range no time, and with it the peer
  that hands a range over would have four slots for the second of the
  other peers and six for the third.
- **Giving the range back to the first peer when the request after a
  row has no answer within a tick**, the other of the two the review
  of the check named. The request is then pending beside the next one
  for its range, where a range has one request at a time, or it is
  let go, and a peer that does not answer is never excluded for it;
  and under times as short as those of the tests it is the same as the
  request's own time.
- **Keeping a range waiting for a peer that only lacks room**, so that
  no peer is passed over when the turn comes to it. The range is then
  idle when that peer's answers come, and the streams whose requests
  those answers end are before it in the line: they take the room
  again. It would need a place kept for the range at the peer.
- **A place kept at the peer for the range**, which the entry above
  ends on: the peer's next free place is not given to another range
  until the range that was passed by has asked. It keeps the limit of
  requests at one peer whole. It is a record of claims beside the
  ranges, to be let go with every way a range ends, and it gives a
  peer that hands ranges over a way to hold the places of an honest
  peer against the ranges of others, for a request's time at each
  claim. The request over the limit needs no record and holds no
  place.
- **No limit at one peer for any request after a row**, which the
  check of the fixes named as an example. The requests after the rows
  of every range would go to the first peer in turn that the range
  was not asked of, whatever that peer has pending; and a range with
  no peer asked first, whose turns began anew without the holder in
  the same way, would not be reached by it. The request goes over the
  limit only where every peer with room was asked.
- **Passing over a peer without room like one that said `Busy`**, as
  it was built until the check of the fixes. That it has no room is
  not its own word: under the defaults two gaps a slot, revealed
  through it, kept a holder from a range for as long as another peer
  handed the range over.
- **Telling `NoPeers` at once**, as the package first built it. The tick
  of an install finds no link, so every range was reported at every
  install.
- **No preference for the peer that brought a message**, where the
  review found the preference without a bound. With the turns alone
  every slow peer has its share of each chunk of a long range, and the
  peer that holds the range is asked for one chunk in as many as there
  are peers.
- **Keeping the preference for an answer of half a chunk or more.** A
  peer that holds less than half of what was asked and says so at once
  is the best there is to ask for that part; the time of its answer
  tells the two apart where the size does not.
- **Applying a run from its lowest message up**, as the appendix has it.
  A stream at its limit of ranges refuses a message strictly inside a
  range, so the run for the top chunk of such a range would be refused
  from its first message on.
- **Keeping what the node is doing about a range in the track**, as the
  appendix's `MissingRange` does. The track is what a snapshot persists
  and what the acceptance point reads; whom the node asked in this epoch
  is neither.
- **Handing a response violation to the network**, like a handshake
  violation. The network's report names a peer for what its session
  carried; a response that breaks the rules of the exchange is the
  recovery layer's to answer, with a strike.
- **Several peers asked for one chunk at once.** The appendix rejects it:
  it multiplies the bytes in the common case that the first peer has the
  range.
- **Signed requests.** A session is authenticated (ADR 0057) and a request
  is honoured only from a linked peer; a signature would add a verification
  per request to what an adversary can ask of a node.

## As built by the PR 5 review fixes

A catch-up round that has sufficed moves the node's place in its own
stream to the greater of the head it accepted and the head it saw under
its key, if it knows one content there. Restored bodies keep a second
content at a position as one. A file-configured node keeps its tracker
by default. `deviations.md`, R5-5 and R5-6.
