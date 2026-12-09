# ADR 0059: Catch-up, range recovery, serving budgets and persistence

**Status**: Accepted
**Date**: 2026-12-09
**Feature**: 018-cip-reference-node (work package WP33, which built the catch-up rounds and the gate of the node's own numbering; serving was built under this record by WP32 before the record was written; range recovery and persistence are built under it by WP34 and WP35)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 14.4 to 14.9 and 19; `design/recovery.md` decisions R9 to R14, sections 2.7 to 2.10 and 3.4 to 3.7; `specs/018-cip-reference-node/deviations.md`, W32-3 to W32-6 and the section of WP33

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
its own record, written ahead of sending, or from a catch-up round that a
peer answered. Persistence runs in order inside the event loop.**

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
that a peer answered is followed, `catchup_refresh_ticks` (600) later, by
one that asks a single peer; zero means never. A round that no peer
answered is followed by a full one `retry_ticks` (60) later. Either begins
only once the node holds a link on the topic with a peer it may ask, so a
node without a link is told once that its round ended and not every minute.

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
(10), whose session ended, or whose response is refused has not answered
and is replaced by the next of the walk, until `catchup_peers_max` (6)
peers were asked. A node has at most `max_inflight_per_peer` (2) requests
pending at one peer, on whatever topics.

**Which page.** While no round on a topic has been answered in this
process, a peer's first page begins just below the node's own key: the
greatest 32 bytes below it. The head under the node's own key is then the
first message of the first page of every peer, and the node learns it
whatever else the peer holds and however the walk ends. When the peer has
reached the highest key the walk is begun again at the lowest and ends
where it began. Once a round was answered, a walk begins at the lowest key.

**What an answer is.** A peer has answered when its walk reached its end. A
round's count of answers is what the gate below reads, so it is kept
strict:

- A peer is asked for `catchup_max_pages` (256) pages beyond its first. A
  peer whose pages ran out before its walk ended **has not answered**: what
  it sent was taken, and it is counted as asked. The appendix counted it as
  an answer. A page holds at most 64 publishers, so under the default one
  peer hands over the heads of some 16,000 publishers of a topic, or
  passes over 65,000 streams it does not serve. **The default stays at
  256.** It is the bound on what one peer can make a node fetch in one
  round: every page may be full, and a full page is 262,144 bytes. A
  setting that covered `max_streams_per_topic` (65,536) publishers would
  be 1,024 pages and four times that bound, for a topic size at which a
  peer's serving allowance, 4 MiB and 64 KiB a tick, does not pay for a
  walk in any case. The nodes of a topic with more than some 16,000
  publishers need a higher setting to be answered at all; the setting's
  documentation says so.
- **`Busy` is no answer and no failure.** The peer is not replaced. The
  same page is asked of it again, under a new request id, after the time an
  allowance needs to regain more than a request costs: 512 bytes divided by
  the node's own `serve_peer_refill_bytes`, and one tick, at most
  `request_timeout_ticks`. The node cannot know its peer's settings and
  reckons with its own; under the defaults the wait is one tick. More than
  the cost, and not the cost as the design has it: a peer charges a request
  before it finds that its allowance does not cover the answer, so an
  allowance that regained the cost and no more would pay for every request
  and for no answer.
- **A `Busy` is read as said of every request the node has pending at that
  peer.** A peer says `Busy` once in a tick, so of two requests its
  allowance does not cover one is answered and the other is not. Each is
  pending no longer and each is asked again after the wait.
- A peer that answers `Busy` more than eight times in one round has failed
  in it. The number is a constant of the implementation and no setting.

**The end.** A round ends when no request of it is pending or waiting and
either enough peers answered or nobody is left to ask. A round that nobody
answered does not end before `catchup_fallback_ticks` and
`request_timeout_ticks` have passed since it began, so that a node whose
links form a moment after the install is not told at once that nobody
answered. The application is told `CatchUpCompleted` with the topic, the
epoch, how many peers were asked and how many answered. An answer is not
proof that nothing was missed, and the notification's documentation says
so.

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
strikes are let go at the next install, with the links.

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
  struck. What the response held before that message was taken.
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
- **Any other stream waits** until a catch-up round on the topic has ended
  in this process with a peer's answer. Until then the request to publish
  is refused with `CatchUpPending`. With the answer the stream continues
  after the head the node learnt, with that message as the parent; two
  messages at the head are `OwnEquivocation`; a stream no peer knew begins
  at zero.
- **A round that ended with no peer answering** opens the gate only under
  `fresh_start`, the operator's statement that the node's keys have never
  published in the deployment. Before a round has ended the setting is not
  read: a node whose operator left it on from the first run still asks.
- What a round said of a topic is kept while the node subscribes to the
  topic without a break. A topic the node left and came back to is asked
  about again.
- **A record that is behind.** A message under the node's key above its
  last publication blocks the next (ADR 0058, as built by WP26): the node
  cannot tell from one message how far the stream reaches. When a round on
  the topic ends with a peer's answer, the node's record of each such
  stream moves to the head the round found, if it holds exactly one message
  there (`Recovery::follow_heads`), and the node continues from it as a
  node would that was restarted without its record. Two messages there stay
  a block. This is how a cursor read from a file, which a catch-up finds to
  be behind, is brought up.

A restart without persistence can therefore not reuse sequence numbers
because its peers were slow or absent: it refuses to publish.

### Range recovery (WP34 builds it)

For each declared missing range, in order of age, a chunk of at most 64
sequence numbers is asked of one linked peer at a time, at most
`max_inflight_total` (8) requests at once and two per peer. A pass asks
`range_peers_per_pass` (3) peers; a pass without progress reports the range
once and parks it for `retry_ticks`. A timeout excludes the peer from
recovery requests for a period that doubles from `request_timeout_ticks` up
to `reask_ticks`, and a valid answer clears it; the end of a session fails
the peer's requests without extending the exclusion. A structurally
invalid response strikes, and is reported as misbehaviour.

Three things in the requester are left as WP34 needs them:

- The catch-up rounds know no exclusion: a peer that timed out has failed
  in its round and is asked again in the next. Whether the exclusion of
  range recovery also keeps a peer out of a round is WP34's to say.
- `max_inflight_total` is not held against catch-up requests. A round has
  at most `catchup_peers` requests pending per topic, and the count is for
  the ranges.
- A structurally invalid catch-up response strikes and is not reported:
  the report of such a response is a new meaning of `Effect::Misbehaved`,
  beside a severed link and a handshake violation, and WP34 introduces it
  for both kinds of response.

### Persistence (WP35 builds it)

The node's record of its own streams is written ahead of sending: the
effect that persists a publisher's cursor precedes the sends of the
publication it belongs to, and if the write fails the loop stops and
nothing is sent. The shell executes persistence inside the event loop, in
order, so an operation is complete before the next effect of its batch
runs. The other operations (the tracker's snapshot, the bodies, the
evidence of equivocations) report a failure in the status and do not stop
the node. With `PersistenceMode::Off` nothing is written and the gate above
is what keeps a restarted node from numbering over itself.

## Consequences

- A node that starts, and a node that begins to subscribe to a topic,
  refuses to publish on it until a peer has answered a round: under the
  defaults one or two slots after its first link is formed. An application
  that publishes at start has to ask again after `CatchUpCompleted`.
- A node with no peer on a topic does not publish there, unless its
  operator states `fresh_start`. This is the price of not signing a second
  content, and the design names it.
- A node whose peers all withhold its head is not protected: a peer can
  withhold a head and cannot make one up. Three peers drawn from the
  node's own picks, in an order no peer can arrange, are what stands
  against it.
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
  the code, 35 of them, each fail a named test (`deviations.md`, section of
  WP33).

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
  request's time is one, and comes from an honest peer under load. Left to
  WP34 to decide for range responses with the same argument before it.
- **Signed requests.** A session is authenticated (ADR 0057) and a request
  is honoured only from a linked peer; a signature would add a verification
  per request to what an adversary can ask of a node.
