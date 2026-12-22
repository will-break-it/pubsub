# ADR 0072: Per-topic flood limits, publisher shares and a priority lane

**Status**: Proposed
**Date**: 2026-12-22
**Feature**: hardening ([plan](../hardening-plan.md)); amends ADR 0056 ("What a peer may send") and ADR 0058 (the acceptance allowance)
**Source**: readiness review of 2026-12-22, flooding runs on a 14-node devnet; `src/network/tcp/peer.rs` (`read_frames`, `Allowance`, `Outbound`); `src/recovery/mod.rs` (`ACCEPT_BUCKET_*`)

## Context

A node limits what one publisher may have accepted on one topic: 1 MiB at
once and 65,792 bytes a second (ADR 0058). Nothing limits the sum over a
topic's publishers. All links between two peers share one session, and a
session may bring 8 MiB of published messages at once and 1 MiB a second
(ADR 0056). A reader over that allowance stops reading, and with it stop
the link messages and every other topic of that peer.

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
   by default 256 KiB a second and 1 MiB at once. A message over the budget
   is refused with a new drop cause, `TopicRateLimited`, and is not
   forwarded. The flood then ends at the first honest node. The limit for
   one publisher stays and applies first.
2. **A share for each publisher of a restricted topic.** Half of
   `topic_rate` is divided equally among the publishers the snapshot lists.
   A listed publisher within its share is accepted whatever the others
   send. Each share holds at least one message of the largest size at once.
   The other half is taken first come, first served.
3. **An open topic guarantees no share.** Anyone with a registration could
   thin it out. One publisher gets at most an eighth of an open topic's
   budget. Under attack an open topic is best effort; what is promised is
   that it does not harm other topics.
4. **The session's allowance follows from the topics it carries.** The
   published-message allowance of a session is 1.5 times the sum of
   `topic_rate` over the topics linked on it, and never below today's
   values; its burst covers the sum of the topics' bursts. A peer that
   forwards within its budgets is then never held up, and stopping the
   reader stays what it was meant to be: an answer to a peer that breaks
   the limits. ADR 0056's rule that an authenticated frame is not discarded
   by the transport stands.
5. **The writer shares by topic and paces each.** The data queue of a
   session becomes one queue for each topic, served in turn by bytes and
   each paced at `topic_rate`. When the queue is full, the oldest message
   of the topic with the most bytes waiting goes, not the oldest of all.
6. **A priority lane that nobody has to declare.** The first 16 KiB a
   second of every restricted topic (128 KiB at once) is written before all
   other published messages, after control frames. An alert is small and
   fits; a restricted topic that sends more gets no advantage from it. No
   flag on a topic claims priority, because every owner would set it.
7. **Recovery does not bring the flood back.** A message refused under
   rule 1 becomes a gap later. Recovered messages draw on the shared half
   of the topic's budget and never on a publisher's share.
8. **Check before verifying, charge after.** The budgets are looked at
   before a signature is verified, so a flood does not cost signature
   checks, and charged only after it verified, so nobody can use up a
   publisher's share with forged messages.

`topic_rate` and its burst are settings of the node with bounds, not
values all nodes have to share: a node with a smaller budget forwards less
but breaks no rule.

## Consequences

- Nodes that receive an over-budget topic in different orders accept
  different parts of it. Full coverage is therefore promised only for
  topics within budget. The CIP has to say so (feedback item 44).
- The status view gains refused messages and bytes for each topic, so an
  operator sees which topic is flooded.
- With 64 listed publishers a share is 2 KiB a second: about six alerts of
  300 bytes. A topic that needs more needs fewer publishers or a larger
  budget.
- A local publication stays exempt from refusal, but the writer paces it
  like any other.

## Done when

- The review's run (64 identities, 4 MB/s, open topic) is a repeatable
  test, and at least 95% of alerts on a restricted topic arrive within a
  second. Before the change the same test fails.
- A property test: whatever peers send, a topic's accepted bytes over any
  period stay within its rate, its burst and the bursts of its publishers'
  shares, and a listed publisher within its
  share is never refused.
- The experiments pin (ADR 0064) is unchanged: the prototype profile has
  no budgets.

## Alternatives rejected

- **A larger session limit**: moves the number of identities needed, and
  every operator pays for it in bandwidth.
- **One session for each topic**: ends the blocking between topics, but
  multiplies sockets and handshakes and leaves the flood unbounded.
- **Dropping frames in the reader**: the bytes have already used the link,
  and the receiver cannot tell an honest forwarder from the source.
- **Limits by stake or fee**: useful later for open topics (ADR 0074);
  they are not needed to protect other topics.
