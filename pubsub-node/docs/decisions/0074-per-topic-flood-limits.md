# ADR 0074: Per-topic flood limits, publisher shares and a priority lane

**Status**: Proposed, built (see "As built")
**Date**: 2026-12-22; rules 3 to 6, 8 and 10 changed or added the same day, after a review of the first code
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0056 ("What a peer may send") and ADR 0058 (the acceptance allowance)
**Source**: readiness review of 2026-12-22, flooding runs on a 14-node devnet; `src/network/tcp/peer.rs` (`read_frames`, `Allowance`, `Outbound`); `src/recovery/mod.rs` (`ACCEPT_BUCKET_*`)

## Context

A node limits what one publisher may have accepted on one topic: 1 MiB at
once and 65,792 bytes a second (ADR 0058). Nothing limits the sum over a
topic's publishers. All links between two peers share one session, and a
session may bring 2,048 published messages and 8 MiB at once, and then 256
messages and 1 MiB a second (ADR 0056). A reader over either allowance
stops reading, and with it stop the link messages and every other topic of
that peer.

Sixteen publishers at their own limit therefore exceed a session. Honest
nodes accept and forward the flood, so it is honest sessions that stall. In
the review's runs, 64 registered identities sending 4 MB/s on an open topic
cut the share of alerts delivered within a second, on another topic, from
98% to under 12%. Raising the session's byte limit restored delivery, which
confirms the cause. With 32 identities delivery stayed healthy, and many
tiny messages did no harm.

## Decision

1. **A budget for each topic, at the acceptance point.** A node accepts at
   most `topic_rate` of a topic's messages from peers, over all publishers:
   by default 256 KiB a second and 1 MiB at once. A message counts for its
   payload and 256 bytes, as it does in the store. A new message over the
   budget is refused with a new drop cause, `TopicRateLimited`, and is not
   forwarded. The flood then ends at the first honest node. The limit for
   one publisher stays and applies first.
2. **A share for each publisher of a restricted topic.** Half of
   `topic_rate` is divided equally among the publishers the snapshot lists.
   A listed publisher within its share is accepted whatever the others
   send. Each share holds at least one message of the largest size at once,
   and is worth no more than the limit for one publisher. The other half is
   common, first come, first served.
3. **An open topic guarantees no share.** Anyone with a registration could
   thin it out. While more than half of the burst is left anyone may use
   it, so a publisher that has the topic to itself is not held to a small
   part of it. Of the lower half one publisher gets an eighth, or one
   message of the largest size, and an eighth of `topic_rate`: it takes
   eight of them to shut the others out. Under attack an open topic is best
   effort; what is promised is that it does not harm other topics.
4. **Old messages wait behind new ones.** A message that the node knows to
   be of its stream's past, and did not ask for, is taken only while more
   than half of the common part is left, and never from a share. A peer
   that sends a publisher's old messages again takes nothing from its new
   ones.
5. **What a node asks for has room of its own.** Beside the budget a node
   may ask for a quarter of `topic_rate` and of its burst, and for one
   answer of the largest size at once in any case; and it may ask for what
   is above half of the common part. A request takes what its answer may
   count for when it is made, and gives back what it did not use when it
   ends. What was asked for is then accepted whatever else has arrived. So
   nothing is fetched to be thrown away, new messages do not stop recovery,
   and recovery does not stop new messages. Where neither covers a message,
   a publisher that used nothing of its own part lately is asked about one
   message at a time on the strength of it: publishers that flood a topic
   do not keep the lost message of another from being recovered.
6. **Evidence is not refused.** The first message in an epoch that shows a
   publisher to have signed two contents for one position is accepted
   whatever is left. The position is filled, so nobody would ask for the
   message later, and a publisher could hide a double publication behind
   its own flood.
7. **The session's allowance follows from the topics it carries.** For
   published messages it is 1.5 times what the node may take of the topics
   linked on the session (the budgets with rules 2 and 5), in bytes, and in
   messages at 256 bytes each. It is never below today's values. A peer
   that forwards within its budgets is then never held up, and stopping the
   reader stays what it was meant to be: an answer to a peer that breaks
   the limits. ADR 0056's rule that an authenticated frame is not discarded
   by the transport stands.
8. **The writer shares by topic and paces each.** The data queue of a
   session becomes one queue for each topic, served in turn by bytes and
   each paced at what a node takes of the topic. When the queue is full,
   the oldest message of one topic goes: of the topic with the most
   messages waiting if their number is what ran out, and of the one with
   the most bytes if not. A flood of tiny messages pushes out its own.
9. **A priority lane that nobody has to declare.** The first 16 KiB a
   second of every restricted topic (128 KiB at once) is written before all
   other published messages, after control frames. An alert is small and
   fits; a restricted topic that sends more gets no advantage from it. No
   flag on a topic claims priority, because every owner would set it.
10. **A node asks a peer no faster than a peer reads.** A session may bring
    two requests of the recovery exchange at once and four a second (ADR
    0056), and one more stops the reader like any other excess. In a flood
    a node has much to ask for. The writer therefore holds a request back
    until the peer may be expected to read it, and writes everything else
    of the session meanwhile.
11. **Check before verifying, charge after.** The budgets are looked at
    before a signature is verified, so a flood does not cost signature
    checks, and charged only after it verified, so nobody can use up a
    publisher's share with forged messages.

`topic_rate` and its burst are settings of the node with bounds, not
values a deployment prescribes. They should be close to each other all the
same: a peer writes at its own setting, and a node whose budget is less
than two thirds of its peers' stops reading them, once the topics of a
session together exceed today's limits.

## Consequences

- Nodes that receive an over-budget topic in different orders accept
  different parts of it. Full coverage is therefore promised only for
  topics within budget. The CIP has to say so (feedback item 46).
- The budget bounds what a node accepts, and a node reads and writes a copy
  of that for each of its links. With the 28 links ADR 0075 expects at
  2,877 members, a topic that is kept at its budget costs 28 times 256 KiB
  a second, about 59 Mbit/s, in each direction, and 73 with what recovery
  may bring. Two such topics fill a line of 100 Mbit/s. An operator who
  carries several open topics sets `topic_rate` with that in mind.
- The status view gains refused messages and bytes for each topic, so an
  operator sees which topic is flooded.
- With 64 listed publishers a share is 2,048 bytes a second. An alert of
  300 bytes counts for 556, so that is 3.7 alerts a second, beside one
  message of the largest size at once. A topic that needs more needs fewer
  publishers or a larger budget.
- One publisher gets at least 597,872 bytes accepted at once on a quiet
  topic, of any kind. A local publication stays exempt from refusal, so
  the publisher's own node accepts more; its peers refuse the rest and
  recover it, in the review's runs with 15 messages of 64 KiB within a
  minute. An application that has more to send should spread it.
- A node that missed much gets it back more slowly than before: at 64 KiB a
  second of each topic during a flood, and otherwise at up to 192 KiB on a
  restricted topic and 320 KiB on an open one. In a simulated run 280
  missed messages of 32 KiB on an open topic were back after 26 seconds,
  and after 3 without a budget. In return each was fetched once.
- The last message a flood kept out is not seen to be missing, since no
  later one follows it. Once a topic has had no refusal for
  `request_timeout_ticks`, the node asks its peers for their newest
  messages, at the earliest `retry_ticks` after it last did.
- After the first double publication in an epoch, more of the same
  publisher follow the budget like any message. One is enough to convict.

## As built

- The settings are `topic_rate_bytes` (32 KiB to 64 MiB a tick, and no more
  than the burst) and `topic_burst_bytes` (147,168 bytes, two of the
  largest messages, to 256 MiB) under `[recovery]`. The acceptance point
  counts by the tick and the transport by the second; on a deployment whose
  slot is not a second the two differ by that factor.
- A message with a signature longer than 64 bytes counts for the difference
  as well. The largest counts for 65,792 bytes with an Ed25519 signature
  and for 73,584 with the longest there is.
- What a node may take of a topic at once is the burst, 294,912 bytes for
  the largest answer, and on a restricted topic what the shares hold beyond
  their half of the burst: 5.3 MiB with 64 listed publishers. The writer
  may send as much at once, so an alert does not wait behind what the
  other publishers of its topic sent just before.
- A node learns that a session carries another topic within a second, when
  the next published message arrives on it.
- What was asked for may arrive at once, up to the largest answer for each
  request pending: with `max_inflight_total` at 8, 2.25 MiB over all topics.
  It was charged when it was asked for.
- A share holds one message of the largest size and no second once there
  are four listed publishers or more, so of two such messages within a tick
  the second is left to the common half.
- A copy of a message that was refused is counted again for each peer that
  brings it. Old messages, and copies of what the node holds, are not
  counted.
- What the writer reckons a peer reads of requests is the node's own
  setting, `recovery_request_in`.
- The flood run is `src/network/tcp/tests/flood.rs`: six nodes, four
  hostile ones, 64 identities, 4 MB/s for 20 seconds on a paused clock. The
  code before this change delivers 165 of 400 alerts within a second, the
  code after it all 400. It measures the limits and not a machine: on a
  paused clock work costs no time. In the review's run with 25 ms on every
  link each alert took those 25 ms; without rule 10 one in a hundred took a
  quarter of a second more.

## Done when

- The review's run (64 identities, 4 MB/s, open topic) is a repeatable
  test, and at least 95% of alerts on a restricted topic arrive within a
  second. Before the change the same test fails.
- A property test: whatever peers send, a topic's accepted bytes over any
  period stay within its rate and its burst with those of rules 2 and 5,
  beside one message of evidence for each publisher; and a listed publisher
  within its share is never refused.
- A publisher that signs two contents for one position is reported by every
  node, also when it floods the topic first.
- The experiments pin (ADR 0064) is unchanged: the prototype profile has
  no budgets.

## Alternatives rejected

- **A larger session limit**: moves the number of identities needed, and
  every operator pays for it in bandwidth.
- **One session for each topic**: ends the blocking between topics, but
  multiplies sockets and handshakes and leaves the flood unbounded.
- **Dropping frames in the reader**: the bytes have already used the link,
  and the receiver cannot tell an honest forwarder from the source.
- **An eighth of an open topic's budget for each publisher at all times**,
  as first built: a burst of more than 128 KiB was refused by every peer of
  a publisher that had the topic to itself.
- **Recovered messages on the common half**, as first built: two or three
  flooding publishers stop the recovery of everyone else's messages, and
  what is fetched is thrown away.
- **Limits by stake or fee**: useful later for open topics (ADR 0076);
  they are not needed to protect other topics.
