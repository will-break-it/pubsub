# ADR 0056: Connection manager, admission policy and the network seam

**Status**: Accepted
**Date**: 2026-12-10
**Feature**: 018-cip-reference-node (work package WP24; the seam was reshaped by WP21, the listener, the dial and the session by WP22, the table of sessions, the collision rule, the queues and the shutdown by WP23, all under this record)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 6.2, 13.2 to 13.5, 17 and 19; `design/transport-wire.md` decisions D1 to D4 and D10, sections 2.2, 2.6 to 2.8 and 4.3; `specs/018-cip-reference-node/deviations.md`, sections WP21, WP22 and WP23; amended the same day by the review of WP24 (`analysis.md`, addendum 40, F261 to F275; `deviations.md`, W24-4) and by the check of its fixes (addendum 41, F276; W24-5)

> **Proposed amendment (2026-12-22).** ADR 0074 (Proposed, built) derives a session's allowance from its topics, shares the data queue by topic, and holds a request of the recovery exchange back until the peer may be expected to read it.

## Context

The CIP profile needs a network between nodes on different machines. The
CIP says little of it, on purpose: "The framing and session layer remain
open." What it does say bounds the answer.

- A link is logical, and carrying every link to a peer "over a single
  transport connection" is RECOMMENDED.
- Address resolution is "an interface rather than a mechanism", with four
  requirements, the last of which is "Failing closed: an address that
  cannot be resolved MUST be treated exactly as silence". Recording the
  endpoint in the node's registry entry is the RECOMMENDED mechanism.
- "Nodes that do not register take no part in any topology and are not
  addressable by it."
- Capacity "is a normal and honest outcome that the dialler should
  distinguish from unreachability".
- "Resource exhaustion and denial of service" are out of scope of the
  CIP's analysis, and "payload-size and publication-rate limits remain to
  be defined".

So everything that keeps a node standing when somebody opens connections
to it as fast as a machine can is left to the implementation. A registry
entry costs a deposit; a TCP connection costs nothing. A node that
answers every connection, keeps every session and dials again at once
whatever did not answer can be emptied of sockets, tasks and memory by
anyone, and made to hammer an address by anyone with one registry entry.

ADR 0057 decided how two nodes prove who they are on a connection and
what makes a frame attributable. This record decides what is around that:
which connections are answered, how many sessions a node holds and which
gives way, what a peer may send, what is remembered of those that
misbehaved or did not answer, and what the rest of the node sees of it
all.

## Decision

**A node holds one authenticated session with a peer and learns of
nothing below it but frames and the word that a session ended. A
connection is answered only for a registered peer a session has a use
with; everything a stranger can make the node hold is counted, and each
count says what happens when it is reached. A peer the node holds a link
with never gives way to another and is never told that the node is busy.
What a dial did not reach is left alone for a time that doubles. All of
it is written above a seam that knows a connection as a stream of
bytes.**

### The seam

Two seams, one above the transport and one below it.

*Above*: `Network::register` gives a node a `NetworkHandle`, and through
it the node sends a message to a peer and receives `Inbound` values: a
frame with the identity its session authenticated, or
`PeerDisconnected(peer)`. The core turns the second into the end of its
links with that peer; it never sees a connection, an address or a
handshake. Three calls go the other way: `attach_session_policy` (the
node's answers about its peers, below), `report_violation` (the core
found a link message the peer had no right to send) and
`flush_and_close`. The in-memory network of the prototype profile
implements the same trait and ignores the three. The experiments do not
use the trait at all, so nothing here can move a pinned digest.

*Below*: `Fabric` (`src/network/tcp/fabric.rs`) is the one place a
connection is opened or accepted, and the one file that names a TCP
type. Above it a connection is bytes in both directions, in order, each
once, or a failure. The dial, both handshakes, the frames, the queues,
the table of sessions and every limit of this record are written against
that, and the tests run all of them over a second fabric of pipes in
memory on a paused clock.

### One session with a peer, and the word that it ended

The node holds at most one session with a peer, and every link the two
share is carried on it (App C, D1). A node dials a peer when its state
sends that peer a message and no session exists (D2): selection stays in
the core, and no socket is opened to a peer the core did not address.
Of two authenticated sessions with one peer, opened from the same side
the newer stays; opened from opposite sides, the one the smaller raw key
opened stays, whichever came first (D3). A Hello is a claim and touches
nothing the node holds.

The node is told of the end of every session its network held, also of
one that another session replaced, and never of one that was refused at
once. This departs from DESIGN 6.2 and App C 2.7.2, which say "without
replacement": under that rule two nodes can end an epoch with a link
`Active` at one and absent at the other (`deviations.md`, W23-2;
`analysis.md`, F241). It is the rule every limit below is built on: a
session that is evicted, closed as unlinked or closed as dead ends
through `SessionHandle::close`, and the table says the word.

### Who is answered

A responder completes a handshake only for an identity that

1. is registered (`PeerDirectory::is_registered`, D4): the deposit is
   the price of a place;
2. is not left alone after a violation, and does not come from a source
   that is; and
3. has a use to the node (`SessionPolicy::admissible`).

`SessionPolicy` (`src/network/directory.rs`) is two questions the shell
answers from the core's state under the state's own lock, never from a
copy: `admissible(peer)` and `linked()`. `NodeState::session_admissible`
is true in the phases `Running` and `Overrun` when the node has a
pending or active dial to the peer on some topic; or some subscribed
topic has the peer among its candidates and the pair passes the relay
gate for it in the current epoch; or the peer is an active member of a
topic the node is an active member of in an epoch that is prepared and
not yet installed. `linked_peers` is every peer of every link in either
direction and any state, and every linked peer is admissible (a property
test holds that). A prototype state answers from its links alone.
Before the node has attached its answers only registration applies.

The transport asks with none of its own locks held, and uses the answer
under its own lock: the two locks are never held together.

### Before authentication

A connection that has not completed its handshake holds one place in a
table (`admission::Pending`), one task and 129 bytes, for at most the
time a handshake is given.

| Limit | Default | When it is reached |
| --- | --- | --- |
| `max_pending_inbound` | 64 handshakes under way | the oldest loses its place to the newest |
| `max_pending_per_source` | 4 for one source | the connection is closed; nobody is evicted |
| `max_pending_per_identity` | 2 from one source that claim one identity | a third from that source takes the place of the oldest of them |
| `accept_rate_per_source` | 16 at once, 2 more a second | the connection is closed |
| `hello_timeout`, `handshake_timeout` | 1 s, 5 s from the accept | closed, nothing said |

A source is an IPv4 address or the first 64 bits of an IPv6 address.
The oldest gives way because a connection that never completes its
handshake must not keep out one that would; a source's own bound evicts
nobody because otherwise one source could turn everybody else out.
Nothing is said to a connection that is refused before authentication.

A Hello is a claim that anyone can write, or write again from what it
read on the path, so the handshakes that claim one identity are counted
for the source they came from and for no other: a Hello displaces only a
connection from where it came from itself. Counted for the identity
alone, as DESIGN 13.2 words the rule, two Hellos from anywhere closed
the handshake the named peer had under way, as often as it tried
(F261; item 13 below).

### After authentication

| Limit | Default | When it is reached |
| --- | --- | --- |
| `session_rate_per_identity` | 8 at once, 1 more in 5 s | the session is closed without a word |
| `max_sessions` | 512 held | one more makes room for itself (below) |
| `max_inbound_sessions` | 384 of them opened by a peer | the same, and the one that goes is one a peer opened |
| `session_headroom` | 64 over `max_sessions` | a wanted session beyond it is closed without a word |
| `eviction_min_age` | 5 s | a peer whose stay is younger is never evicted |
| `stay_gap` | 60 s | a peer that was away for longer begins a new stay |
| `unlinked_grace` | 60 s that a session is seen without a link | `Close(Unlinked)` |
| `max_closing_sessions` | 64 saying why they close | one beyond is closed without a word |

**Making room.** A session that would be one more than the node may
hold evicts one other session, which is told `Close(Busy)`, and the node
is told that it ended. The one that goes is a session with a peer the
node holds no link with, not younger than `eviction_min_age`, and of
those the one on which no protocol message went either way for the
longest. A session with a linked peer is never evicted, and neither is a
young one: it may be about to carry a link the core has not recorded
yet.

Young is said of the peer's stay and not of a session. A session that
takes the place of another, or that follows the end of the last within
`stay_gap`, is as old as the first of them, also when the last was
evicted; the ends are remembered in a bounded map (`admission::Stays`)
for that long. Otherwise a peer with no link that opened its session
again every few seconds would never be old enough to give way, and what
protects a session about to carry a link would keep a place taken for
ever (F262; item 14). The minute for a link, on the other hand, is each
session's own, counted from the first look that finds that session
without one.

**When none can go.** A session a peer opened, of a peer the node holds
no link with, is refused with `Close(Busy)`, after authentication and on
purpose: the dialler can tell a full node from an unreachable one. A
session of a linked peer, and one the node itself dialled, is taken over
the bound, by at most `session_headroom`; beyond that it is closed
without a word. So a linked peer is never told that the node is busy:
between linked peers a refusal would be a statement the protocol does
not make, where the CIP has an unreachable peer treated as silent.

**Sessions outside every count.** A session that was replaced, refused
or evicted is not in the table any more, and still says its `Close` and
reads for up to `close_drain`. A registered identity that reconnects as
fast as it can would hold a socket and a task for each (`analysis.md`,
F253). Two bounds answer it: an identity opens only so many sessions in
a time, which also bounds the words `PeerDisconnected` it can put in the
mailbox; and only `max_closing_sessions` sessions at once take the time
to say why they close.

The sizing of `max_sessions` is App C's: a node holds at most k + C
links for a topic and the links to one peer share a session, so 512
covers fifteen topics at the candidate profile.

### What a peer may send

An authenticated frame is never discarded for a limit (D10). When a
session has used up what its class allows, or the window of frames
delivered and not yet applied is full, its reader stops reading; TCP
pushes back, and the sender's bounded queues drop what they have no room
for. Each session has its own allowance for each class:

| Class | At once | Then |
| --- | --- | --- |
| link messages, Ping and Pong | 256 | 32 a second |
| published messages | 2,048 and 8 MiB | 256 and 1 MiB a second |
| requests of the recovery exchange | 2 | 4 a second |
| answers of the recovery exchange | 2 and twice the largest answer | 16 and 4 MiB a second |
| Pings that are answered | 4 | 1 in 5 s; the rest are read and not answered |
| messages of an unknown kind | 1,024 in 60 s, counted as published bytes | one more is a violation |

What the node itself writes of the recovery exchange is paced for the
node as a whole (`recovery_out_rate`, 8 MiB at once and 4 MiB a second),
so that a peer that asks for everything does not have the node's uplink
to itself; the pace is asked where a frame of that queue is taken, and
never holds a link message or a published message, on that session or
another.

A session that wrote nothing for `ping_after` (20 s) writes a Ping. A
peer of which no frame arrived for `dead_after` (60 s) loses its session
with `Close(Timeout)`. This is what bounds the case W23-4 left open: a
session this node opened, dead at the peer's end, that wins the
collision against the peer's new dial is kept for a minute at the most.

### After a violation

A peer that wrote something malformed under its own tag, or that the
core reported, has its session closed with `Close(Violation)` and is
left alone for `violation_cooloff` (60 s): its Hellos are not answered,
what the node would send it is dropped and starts no dial, and a dial
that reaches it meanwhile gives no session. So is the source its
connection came from, when it opened the connection. A frame whose tag
does not verify is held against nobody: anybody on the path can cause
it. Neither the cool-off nor the backoff counts it (F265).

### What was not reached

A dial that ended without a session used to be forgotten: the next
message dialled again. Now (`admission::Backoff`, `limits::backoff_delay`):

- **The wait** after the n-th failure in a row is a part, drawn at
  random between a half and the whole, of `backoff_base` (1 s) doubled
  n − 1 times, and of `backoff_max` (60 s) once that is less. The random
  parts come from a `ChaCha20Rng` seeded with `TcpConfig::jitter_seed`,
  or by the operating system when there is none: a test gives a seed and
  finds the same waits every time. The random part is there so that the
  nodes that lost one peer do not all come back to it at one moment.
- **Three things wait**, each under the peer the dial was for: the peer,
  one socket address of it, one host name of it with its port. A name
  that did not resolve, or resolved to nothing, is not looked up again
  while it waits, so names that never resolve cannot hold the places for
  lookups (F240). A name that found every place for lookups held, for
  as long as a lookup may take, was not asked for and has not failed:
  it is passed over, its peer is not held to a wait for it, and the
  next dial asks again. The places are held by the names of other
  peers' entries, and counting that against the name would let those
  who wrote them delay the dials to a peer whose name resolves (F263).
  The same holds for a name that still waited for a place when the
  dial's time ran out: a name is what the dial tries only once it has
  its place, and a dial that ends before has passed it over (F276).
  A name that has its place has `dns_timeout` whole from then, so one
  name can take twice that of a dial's time. An address where nothing
  answered, or where what answered did not prove to be the peer, is
  passed over by the dials to that peer that follow, which go on to its
  other endpoints. A peer that
  no dial reached is not dialled at all: what the node sends it is
  dropped and counted (`dropped_outbound_backoff`), exactly as for a
  peer that does not answer, and no connection is opened. A session the
  peer opens meanwhile is taken as ever.
- **Under the peer, and not under the address alone.** A registry entry
  is written by its operator and can name any address, also one where
  another peer listens. Were a failure remembered for the address alone,
  a registered peer whose entry names a victim's address would have the
  node wait before it dials the victim, for as long as it likes. Keyed
  under the peer, one entry's failures touch the dials for that entry
  and no other.
- **A session that did not last** is a failure of the peer like a dial
  that did not reach it, when the peer ended it: a session the node
  held that ended before `stable_after` (30 s) by the peer's `Close` or
  by a connection that was lost, whoever opened it, unless another
  session took its place or the node is shutting down. A peer that
  completes handshakes and closes at once is therefore dialled less and
  less often. An end the node decided (a violation, a timeout, no link,
  no room) and an end for a tag that did not verify are no failure of
  the peer: what the node decided says nothing of whether the peer can
  be reached, and a bad tag anybody on the path can cause (F265). A
  session the node dialled and had no room for is a failure of the
  peer and a dial that failed (`dials_failed`, with
  the cause `no_room` in the log): the node has no more room a moment
  later. A session that lasted has the peer's failures forgotten,
  whoever ended it.
- **One dial, one random part.** The failures of one dial and the
  peer's share one draw, so a peer with one address may be dialled again
  at the moment its address may. When a dial's time ran out with
  endpoints of the peer, or addresses of a name, it had not come to,
  what it did try waits twice as long as the peer waits now, however
  often either failed before: the dial that follows the peer's wait
  passes it over and comes to the others. Without that, three endpoints
  that never answer would use up every dial's time before the fourth,
  for ever. (Twice the address's own wait, as first built, is no longer
  than the peer's once the peer has failed more often than its
  addresses, which a short session brings about; F264.)
- **A dial that could try nothing**, because everything it could try
  waits, is no failure of the peer: the peer is left alone until the
  first of them may be tried again. An address the node may not dial is
  not remembered; a dial that found nothing else is a failure of the
  peer. What the dial was at when its time ran out counts as not
  reached. A dial given up because the node shuts down counts for
  nothing.
- **Bounded.** The book holds `max_remembered` (4,096) entries; when it
  is full the entry whose wait ends soonest makes room. An entry is
  forgotten when what it names is reached, and twice `backoff_max` after
  its wait was over.

`dial.failed`, `session.established` and `session.closed` are written at
info now: an identity opens only so many sessions in a time, and a peer
that is not reached is dialled a few times a minute at first and once a
minute in the end.

### What a second fabric would need of these limits

The owner asked whether the node is bound to TCP (W22-2). It is bound to
an ordered, reliable stream of bytes behind `Fabric`. QUIC with one
bidirectional stream for a connection would be a second fabric with
nothing above the seam changed; bare UDP would need a session version of
its own. The seam is a decision of this record. Its open ends:

1. **The registry endpoint has no protocol tag.** It is a host and a
   port, and a dialler cannot tell which fabric listens there. That is a
   question for the datum and the CIP, not for the transport.
2. **One network holds one fabric**, and its public name is
   `TcpNetwork`. A node that speaks two would hold both, accept on each,
   and choose one for each endpoint it dials. The table of sessions keys
   on the peer, so one session with a peer, the collision rule, the
   bounds on sessions, eviction, the rate of sessions for an identity,
   the cool-off of an identity, the keep-alive and the allowances of a
   session apply as they are, whatever fabric a session came by.
3. **What is keyed on a source** (`admission::Source`: the places and
   the accept rate of a source, the cool-off of a source) rests on the
   address being one the other side answered from. `Fabric::accept` says
   so in its contract. TCP gives that for every connection it completes.
   Over UDP a source address is a claim until the fabric has validated
   it, so a QUIC fabric has to validate addresses before it hands a
   connection over; then the same counts hold, and they should be one
   set for both fabrics, or a second fabric doubles what a source may
   hold.
4. **What is keyed on a socket address in the backoff**
   (`Unreached::Address`) has to include the fabric: that nothing
   answers at a TCP port says nothing of the UDP port of the same
   number. `Unreached::Peer` and `Unreached::Name` are the same for
   every fabric. And a dial that tries two fabrics for each endpoint
   spends its time twice as fast, which is what the rule for a dial
   whose time ran out is for.
5. **The deadlines** (`connect_timeout`, `hello_timeout`,
   `handshake_timeout`, `dead_after`) are counted by the transport and
   not by the fabric, and hold for any; a fabric with an idle timeout of
   its own has to set it above `dead_after` or the reason for a close is
   lost.

Nothing is built for a second fabric, and no type of TCP is named above
the seam.

### Dependencies

No dependency is added by WP24. The tokio features `net` and `io-util`
were added by WP22 (`analysis.md`, C2) and the dev feature `test-util`
was there. `rand` and `rand_chacha`, which the backoff draws from, were
dependencies already. The feature `process`, which DESIGN 19 lists under
this record, is for the process tests of the devnet and is added by the
package that starts a process.

### Where the design documents differ, and what was built

1. **The node is told of the end of every session held** (above;
   W23-2), not only of one that ended without replacement.
2. **Eviction says `Close(Busy)`.** App C 2.7.4 has the evicted session
   closed with `Unlinked`; DESIGN 13.3 has `Close(Busy)` "when refusing
   or evicting a session that carries no link". DESIGN stands (F256).
   `Close(Unlinked)` is said to a session closed for `unlinked_grace`.
3. **Eviction is one for one, and of a peer's session when the bound on
   those is the one reached.** The documents say "would exceed a cap"
   and not which session may go when the cap is that of the sessions
   peers opened. Evicting a session the node dialled would leave that
   count where it was (F257).
4. **A session the node dialled is taken over the bound like one of a
   linked peer** (App C), and neither is told `Close(Busy)` beyond the
   headroom: such a session is closed without a word. DESIGN 13.4 says
   only "If nothing is evictable the new session is refused with
   `Close(Busy)`", which 13.3 forbids for a linked peer (F260).
5. **The backoff is keyed under the peer** (above). DESIGN 13.4 says
   "keyed on the identity and on each resolved socket address", which
   read as two independent keys lets one registry entry delay the dials
   to another peer (F258). A name is a third key, as the review of WP22
   asked (W22-13).
6. **The addresses of a dial whose time ran out wait twice as long as
   the peer** (above; F259, F264). Not in the documents.
7. **`backoff_delay(failures, permille, base, max)`** in whole
   thousandths, with `backoff_base`, `backoff_max` and `stable_after`
   as limits, where App C 2.7.5 has `backoff_delay(attempt, jitter:
   f64)` with constants and `rand::thread_rng`. No floating point in
   what decides when a node dials, and DESIGN 13.4 asks for the seeded
   generator.
8. **The recovery classes** allow two requests at once and bound an
   answer by the largest answer the recovery exchange gives (DESIGN
   13.4), not the 32 and 64 frames of App C 2.7.4.
9. **Sessions that are closing** are bounded by a rate for an identity
   and a count of partings (above; F253), not by counting them among the
   sessions held: a session the node does not hold has no place in the
   rule for which session gives way.
10. **`eviction_min_age` is a limit**, 5 s by default, the poll interval
    of a Cardano chain. DESIGN 13.4 says "the chain poll interval"; the
    transport does not know the chain. The package that builds a node
    from its configuration sets it from the interval it polls with.
11. **No manager task and no command queue** (W22-3, W23-7): the table
    is a structure under a lock, changed where a session's task or a
    send finds the change, and one task looks after what needs a clock
    (`maintain`: the unlinked sessions, and what need not be remembered
    any more). It ends when a shutdown begins, so a shutdown does not
    wait for it.
12. **`TcpConfig::jitter_seed`** is as designed. Nothing reads it from a
    configuration file yet.
13. **The handshakes that claim one identity are counted for each
    source.** DESIGN 13.2 step 3 has "fewer than two pending inbound
    handshakes already claim this initiator identity (a third closes
    the oldest of them)", whatever their source. That lets two Hellos
    from anywhere close another party's handshake, against DESIGN 17,
    "Unauthenticated input never affects another connection". DESIGN 17
    stands (F261). From many sources an identity can be claimed by as
    many handshakes as the table has places; the table and each
    source's bounds are what holds them, as for any Hello.
14. **A session is young by its peer's stay** (above; F262), with
    `stay_gap` as a limit. DESIGN 13.4 says "young sessions"; read as
    the age of a session, the protection is renewed by opening the
    session again.
15. **A session that did not last counts against the peer only when
    the peer ended it** (above; F265). App C 2.7.5 has every session
    that "ends without replacement" before `stable_after` count, and
    gives as its reason "a peer that completes handshakes and
    immediately closes"; App C 2.5 has a tag failure "not attributed to
    the peer". Counting every end holds a bad tag, and the node's own
    decisions, against the peer.
16. **A name that found no place for its lookup has not failed**
    (above; F263), and the time a lookup is given begins when it has
    its place. The bound on lookups in flight came of the review of
    WP22 (F227, F235); neither document has it. What F240 recorded
    stands: while every place is held by a lookup that does not
    return, no other name is looked up, and a dial that has nothing
    but names ends without a session. It is no longer made worse by a
    wait on top. That is so wherever the wait for a place ends: at
    `dns_timeout`, or before it when the dial's time runs out, which
    the first resolution of F263 still counted as a failure of the
    name and of its peer (F276).

### What is put to the owner

These were raised by WP23 (W23-11) and are not decided by this record.
Each is recorded as built.

- **The rule for `PeerDisconnected`** (item 1): built, and everything
  here rests on it.
- **"No queued message is lost"** in a simultaneous open (W23-5, F246,
  F255) does not hold: what the node with the larger key had waiting
  for its dial is lost, and acceptance scenario 3 of User Story 5 in
  `spec.md` says otherwise in its last clause. Neither of the two ways
  to keep the promise is built. The loss stands as built until the owner
  decides; `spec.md` keeps its text until then.
- **The node's own dial runs on beside a session the peer opened**
  (F249). Not changed. As built, such a dial that fails is a failure of
  the peer and of the addresses it tried, like any other: the node waits
  before it dials that peer again once the peer's session is over. If
  the dial is one day given up when an authenticated session is held, it
  must not count.
- **A Ping at the moment a session is refused for a held one** (W23-4)
  is not built; `dead_after` bounds the case at a minute.
- **The published messages a full queue drops are the oldest** (W23-6).

Raised by the review of WP24, and not decided by this record either:

- **The cool-off of a source** (F266). A violation on a session a peer
  opened leaves alone the identity and the source of the connection.
  An admissible identity that shares an IPv4 address or an IPv6 /64
  with other peers (a carrier's address translation, a provider's
  shared prefix, several nodes on one host) can so keep them from
  opening a connection to the node, with one malformed frame a minute,
  or without pause with two identities in turn. The node still dials
  those peers. DESIGN 13.2 step 3 asks that "the identity and the remote
  address are not in cool-off" and no document says when an address
  enters one; App C names the identity only. As built, the source is
  left alone with the identity. The ways out: no cool-off of a source
  (the violation is bound to the identity by the session's tag in any
  case, and a host with several identities can then spend them one
  after the other, each at the price of a registration and of being
  admissible); a cool-off of the exact address, which changes nothing
  for IPv4 and all but removes it for IPv6, where a host has a prefix
  to choose from; or one that ends when another identity from the
  source completes a handshake, which an attacker with two identities
  ends at will. Not changed: which threat weighs more is the design's
  to say.

## Consequences

- A stranger can make a node hold 64 handshakes, each for five seconds
  at the most, four of them from one source, and can open sixteen
  connections at once from one source and two more a second. A
  registered identity with no use to the node gets no answer at all.
- A registered identity with a use can hold one session, open eight at
  once and one more every five seconds, and cause as many
  `PeerDisconnected` in the mailbox; it cannot evict a linked peer or a
  peer whose stay is young, and a session of it that carries no link
  for a minute is closed. It can open the next; its stay is as old as
  it is, so it gives way when room is needed.
- A Hello, which anyone can write, closes no connection but one from
  the source it came from.
- Several nodes behind one address are one source: together they have
  four handshakes under way at a node and sixteen connections at once
  and two more a second, and a violation by one of them keeps all of
  them from opening a connection to that node for a minute. A network
  of several nodes on one host, as a devnet on the loopback address is,
  raises `max_pending_per_source` and `accept_rate_per_source` in its
  settings and has to reckon with the cool-off (see F266).
- A node with every place taken by linked peers still takes a linked
  peer and its own dials, up to 576 sessions, and tells nobody but an
  unlinked stranger that it is busy.
- A peer that is down costs a node one dial after one second, one after
  two, and so on to one a minute; what the node would have sent it
  meanwhile is dropped, which the recovery exchange and the next dial
  pass of the core make good, as for any peer that does not answer.
  Operators see `dropped_outbound_backoff` rise and `dial.failed` at
  info with the wait.
- A node waits before it dials a peer that ended a session before it
  had lasted, also when the peer ended it for a reason of its own (a
  restart, a shutdown, a duplicate in a simultaneous open). In a
  simultaneous open the node with the larger key can find its own
  session closed as a duplicate a
  moment before the peer's arrives; what it sends in that moment is
  dropped where it used to wait for a dial. The peer's session is taken
  regardless.
- A second failure within two minutes of the first wait is the second in
  a row, however the first came about; after that the first is
  forgotten.
- Every bound is a field of `TransportLimits` with the value the
  reference implementation runs with as its default, read through
  `effective()`, which turns a value the code could not run with into
  the nearest it can. Every refusal and every drop has a count in
  `TransportStats`.
- The waits are repeatable under a seed, so the tests of the backoff
  assert moments to the millisecond on a paused clock.

## Alternatives considered

- **Admit every registered identity** (App C, D4, as first designed). A
  deposit would buy a session at every node of the deployment. Rejected
  in the design review; `SessionPolicy` is the answer.
- **Evict the session with the fewest links, or the newest.** The
  newest is the one most likely to be about to carry a link; counting
  links needs the core's state under the table's lock. Longest idle
  among the unlinked needs one set of peers, asked for once.
- **Refuse with `Close(Busy)` before authentication.** It would tell
  anyone that a node is full, and cost a frame for every connection.
- **Remember a failure for the socket address alone.** Simpler, and
  shares what is learnt about an address between the peers that name
  it; rejected for what it lets one registry entry do to another (item
  5).
- **Independent random parts for the peer and each address.** Then a
  peer with one address is, half the time, free to be dialled while its
  address still waits, and the dial tries nothing. One draw for a dial
  keeps the two together; the rule for a dial whose time ran out
  separates them where that helps.
- **Hold the frames for a peer that waits, and dial when the wait is
  over.** A queue for every peer that is down, and a timer for each;
  the node's state sends again at its next dial pass, and the CIP has
  an unreachable peer treated as silent. Dropped and counted instead.
- **Count a session that is closing among the sessions held.** A peer
  that reconnects fast could then evict others with sessions that are
  already over. Bounded apart (item 9).
- **A manager task that owns the table** (App C 2.7.1). Every change
  would cross a channel, and a send would wait on it or need a queue of
  its own; the lock is held for a change and never across a wait.
