# ADR 0051: Link handshake preimage v3 and the admission set

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP07)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 4.6, 6.1, 6.6, 7.1 to 7.3, 7.5 and 19; `design/encodings-keys-profile.md` decisions D9 to D11, sections 3.6, 3.7 and 4; the CIP, "The serving cap" and "Link establishment"

## Context

The CIP establishes a link with four signed messages (Request, Accepted,
Terminated, Rejected) and gives a signature input for them that it forbids
as a deployment handshake: the draft "authenticates the emitter, topic and
epoch, but does not bind the message to its intended recipient or
deployment", so that "forwarding a captured message can preserve its
signature while changing where it is processed" ("Wire-format status").
Recipient and deployment binding are activation requirements. ADR 0050
built and pinned the bytes of a version 3 input that binds both
(`cip::link::preimage_v3`, 167 bytes) and left to this record why it
exists, what a receiver checks and how admissions are counted.

The prototype profile has three handshake vocabularies (relay, publisher,
symmetric; ADR 0034). Its messages carry the emitter inside the signed
bytes and nothing else: no epoch, no recipient. Its symmetric admission
budget is a counter (ADR 0042): each accepted request that is neither a
crossing nor a re-request for a link still held adds one.

That counter can be drained by one identity. A peer that requests, is
accepted, terminates and requests again is counted again, because after the
Terminated the link is no longer held. With a budget of *C* a single peer
that passes the gate spends the whole budget in *C* cycles, and the node
then refuses every honest peer for the rest of the epoch. The CIP's budget
is small (the candidate is *C* = 23) and is "counted as granted and not
restored", so the attack costs one identity a few dozen messages per victim
and epoch. The CIP's rule is about admissions, "new peer-initiated links a
node accepts during an epoch": a peer already granted one is not a new
admission when it asks again.

## Decision

The CIP profile has one handshake message, signed over the version 3 input,
checked in the CIP's order with the sender bound to the emitter; and its
admission budget is a set of peers, not a counter.

### The message

`Message::Link(LinkMessage { plain: PlainLink { emitter, action, epoch },
signature })`. `action` is the existing `ConnectionAction` (the four actions,
each with its topic); `epoch` is the index of the dissemination epoch the
emitter is in.

`PlainLink::signed_bytes(deployment, recipient)` is the version 3 input of
ADR 0050: the tag `pubsub/link/v3`, the deployment, the emitter's key, the
recipient's key, the action byte, the topic identifier and the epoch index.
The **recipient and the deployment are not carried**. The emitter signs with
the key of the peer it sends to and its own deployment; the receiver
verifies with its own identity and its own deployment. A message made for
another node, or in another deployment, therefore does not verify, and there
is no field a sender could set to make it verify.

A message has a version 3 input only if the emitter and the recipient are
32-byte keys and the topic is a 32-byte identifier. Otherwise
`signed_bytes` is `None`: the message has no CIP form.

### One link role

The CIP profile has the symmetric relay link and no other. A granted request
records the link in both directions on both ends, as the prototype's
symmetric handshake does (ADR 0034), with link kind `Relay`. Publisher links
do not exist in the profile: `NodeState::into_cip` refuses a strategy set
that has them (ADR 0062).

### Building

`NodeState::control_message(to, kind, action)` builds every handshake
message a node sends: the dial requests of the heartbeat, the Accepted and
Rejected replies, and the Terminated notices of a shutdown. In the prototype
profile it is the connection message of the `kind` handshake, with the bytes
it had. In the CIP profile it is a `Message::Link` at the index of
`epoch_context()`, signed for `to` in the node's deployment; `kind` is not
read. It is `None` in the CIP profile when the node is in no epoch or the
message has no CIP form, and then nothing is sent and no pending entry is
left behind.

### Receiving

Every link message passes four checks, in this order, before its action is
looked at. `from` is the identity the network authenticated for the peer
that delivered the message.

| Check | Rule | On failure |
|---|---|---|
| 1a | the emitter carried is `from` | dropped; `from` is reported |
| 1b | the emitter is not the node itself | dropped |
| 1c | the signature verifies under the emitter's key over the bytes built with the node's own identity and deployment | dropped; `from` is reported |
| 2 | the epoch index carried is that of the node's epoch | dropped |

A message that fails a check changes nothing in the state and is not
answered.

- **1a** is not in the CIP's list, which takes the emitter from the signed
  bytes. The recipient binding stops a captured message from being processed
  by another node. It does not stop a third party from delivering it again
  to the node it was made for, within the epoch it was made in: a captured
  Terminated would close a link between two honest nodes, a captured
  Request would reopen one. Requiring the emitter to be the authenticated
  sender closes that, and it is the CIP's own requirement that "taking the
  emitter from signed bytes alone is insufficient".
- **1c** covers the deployment, the recipient, the action, the topic and the
  epoch index: a message carrying another epoch than the one it was signed
  at fails here, not at check 2.
- **2** uses the node's epoch only. The gate is then evaluated at that
  epoch, "never at an epoch the requester claims".
- **Reported** means `Effect::Misbehaved` for `from`, with the topic of the
  action and link kind `Relay`. A failure of 1a or 1c can only be produced
  by the peer that delivered the message. A failure of 2 is what an honest
  peer produces while the two nodes are in different epochs, and a failure
  of 1b needs no report: neither is misbehaviour.
- The signature is checked before the epoch, as the CIP orders them. A
  message that fails both is a signature failure and is reported.

The actions then go to:

- **Request**: the admission rule below.
- **Accepted**: the symmetric handshake's existing transition. It completes
  the node's own pending dial in both directions; one that answers no
  pending dial creates nothing.
- **Terminated**: the existing removal, both directions, pending dials
  included.
- **Rejected**: if it answers the node's own pending dial, the pending entry
  is removed and `(topic, emitter)` is remembered in `refused_dials`. The
  heartbeat does not dial a remembered pair again: "a dialler that is
  rejected does not retry that peer within the epoch". A Rejected that
  answers no pending dial changes nothing, so a peer cannot take itself off
  a node's dial list before it was asked.

### The admission set

`admitted: BTreeMap<TopicId, BTreeSet<PeerId>>` holds, per topic, the peers
granted an admission in the current epoch. The budget spent on a topic is
the size of its set. `admitted_counts`, which the acceptance strategy reads
through the view, mirrors that size in the CIP profile and stays the
prototype's counter in the prototype profile, so that the strategy reads one
field in both.

A Request that passed checks 1a to 2 is first dropped, without a reply, if
the node has not folded its registry snapshots yet. It then goes to the
acceptance strategy, which checks membership (3), a link already held (4),
the gate (5) and the budget (6) in that order, and the outcome is combined
with three facts read before the strategy is asked:

- *crossing*: the node holds a pending dial of its own for the pair;
- *held*: the node holds the link already;
- *already admitted*: the peer is in the topic's set.

| Strategy says | Any of the three facts | Outcome |
|---|---|---|
| not a member, or the gate fails | — | dropped, no reply |
| accept, or over the budget | yes | link active in both directions, Accepted, nothing spent |
| accept | no | the peer enters the set, link active in both directions, Accepted |
| over the budget | no | Rejected, nothing changes |

So the budget of a topic in an epoch is the number of **distinct peers**
granted an admission, at most the cap the strategy applies. Nothing removes
a peer from the set but a change of epoch: not a Terminated, not a repeated
Request. A peer that requests, terminates and requests again any number of
times spends one admission, once, and is never answered Rejected in the
epoch that admitted it. With *m* peers asking, the set never holds more than
min(*m*, cap) peers.

A change of epoch clears `admitted` and `refused_dials`. Until epochs are
installed from snapshots (WP14) the change of epoch a CIP-profile state sees
is the existing `Event::Epoch`, and its fold clears both.

### The two vocabularies

A state in the CIP profile drops the prototype's three connection messages
before their handlers run. A state in the prototype profile drops
`Message::Link`. Neither is answered or reported. The prototype's handlers,
its counter and the bytes of its messages are as they were.

### Where the design documents differ, and what was built

Where `DESIGN.md` and appendix A differ, `DESIGN.md` wins. The differences
from what the two list:

- **A Request for a link the node already holds spends nothing.** DESIGN
  7.3 names two free cases, the crossing and the peer already in the set,
  and charges every other accepted request. The strategy answers "accept"
  for a link already held (check 4), so as written a Request for a link the
  node holds through its own completed dial, from a peer that is in no set,
  would have been charged. The CIP says that "a node's own selections do
  not consume its admission budget" and that at check 4 the acceptor
  "re-sends Accepted and stops", before the cap; appendix A 3.7 charges only
  "the first insertion into downstream". *Held* was added to the free cases.
  Test: `a_request_for_a_link_the_node_selected_and_holds_spends_nothing`.
- **A Request before readiness is dropped.** DESIGN 7.3 has no readiness
  check; appendix A has one (decision D11, section 3.7). Without it a state
  fed by the registry streams answers from a partial view, in which a large
  topic looks small: its gate is off and its budget is the number of peers
  seen. The check of the prototype's request handlers (ADR 0031) is run,
  after checks 1a to 2 and before the strategy. Once epochs are installed
  from snapshots, check 2 fails for a node in no epoch; whether this check
  then stays is for the package that installs them. Test:
  `a_request_before_the_node_is_synced_is_dropped_silently`.
- **A message with no CIP form fails check 1c and is reported.** The design
  does not say what happens when `signed_bytes` is `None`. Such a message
  has no bytes a signature could cover, and only the peer that delivered it
  can have built it.
- **The epoch change that clears the two sets is `Event::Epoch`** for now
  (DESIGN 7.3 names `install_epoch`, which does not exist yet; PLAN, WP07:
  "until WP14 a CIP test state takes its epoch from the existing
  `Event::Epoch`"). The prototype's fold clears two collections that are
  always empty in the prototype profile.
- **The replies and the shutdown notices are built through
  `control_message`** as well as the dial requests. DESIGN 7.1 names the
  heartbeat only; appendix A 4 lists `handle_shutdown`, `accepted_reply`
  and `reject_over_capacity` with it, and that was followed. Without
  this a CIP-profile state would have answered, and announced its shutdown,
  in the prototype vocabulary. The heartbeat builds the message before it
  records the pending dial, so that a dial with no message in the node's
  profile leaves no pending entry. The prototype path produces the bytes it
  did: `control_message` always has a message there.
- **Drop causes are log tags** (`link_vocabulary_disabled`,
  `emitter_not_sender`, `self_emitter`, `invalid_link_signature`,
  `epoch_mismatch`, `prototype_vocabulary_disabled`, `unsolicited_reject`),
  as appendix A 3.7 has them. The enum of DESIGN 7.2 and 8.3 arrives with
  the message path (WP09). No test reads them.
- **`Message::Recovery` is not dispatched** (DESIGN 7.5 lists it beside
  `Message::Link`): the variant belongs to a later package.
- **Files beyond the plan's list**: `src/lib.rs` (the two message types and
  `ProfileError` exported), `src/profile.rs` (`ProfileError`; a lint
  allowance on `Profile::deployment` removed, it now has a reader),
  `src/state/handlers/symmetric.rs` (the visibility of `handle_accepted`,
  nothing else), `src/state/tests/mod.rs` (the fixtures `cip_state` and
  `cip_state_with`) and `src/state/tests/epoch_context.rs` (two tests of
  WP06 that put prototype messages to a CIP-profile state now put link
  messages to it).

## Consequences

- A signature made for one node or one deployment is of no use at another,
  and a captured message is of no use to anyone but its emitter. What
  remains is the emitter repeating its own message within the epoch, which
  is what a re-dial is; each action is idempotent or bounded by the set.
- One identity costs a node at most one admission per topic and epoch,
  whatever it sends. The degree of a node on a topic stays within its own
  picks plus the cap.
- An admitted peer is never refused for capacity in the epoch that admitted
  it, also after the budget is spent. This is what makes a restart or a
  lost reply repairable by dialling again.
- **Known limit.** A peer the node selected itself, whose link was
  established and which then sends Terminated and a new Request before the
  node's next dial pass, is not a crossing (there is no pending dial), not
  held and not in the set: it is charged one admission, or answered
  Rejected if the budget is spent. The CIP's sentence that admitting other
  peers "cannot make it refuse a request from a peer it selected itself" is
  met for pending and for held selections, not for one the peer itself
  closed. The cost is bounded by one admission per identity, and the node's
  next dial pass asks that peer again. Closing it needs the node's
  selection of the epoch as state, which the design does not have; the
  CIP leaves "the complete handshake state machine" as an activation
  requirement.
- `refused_dials` grows by at most one entry per pending dial the node made
  and is cleared at the epoch; `admitted` by at most the cap per topic. No
  peer can add to either without the node having dialled it or admitted it.
- On the in-memory network the report of a 1a or 1c failure is logged by
  the shell as a severed connection and nothing else. Mapping it to the
  closing of the peer's session is the transport's (DESIGN 7.2, 13).
- The prototype profile keeps its counter and therefore the draining
  behaviour described in the context. The test
  `the_prototype_profile_keeps_its_counter` holds that the set did not
  reach it; the experiments pin (ADR 0064) passes with its digests
  unedited.

### Tests

In `src/state/tests/cip_link.rs`, through `apply`, with real Ed25519 keys;
a reply counts only if it is a link message from the node at its epoch's
index whose signature verifies for the peer it is sent to. Each check has a
test in which a message failing only that check changes nothing, beside a
control in which the valid message does change the state.

Two properties hold the admission rule. One peer that requests and
terminates in any pattern, beside other peers, spends one admission and is
never rejected. Any interleaving of up to 120 steps (requests,
terminations, acceptances, refusals, dial passes, epoch changes, peers
leaving and joining the topic, messages of another epoch, messages relayed
by a third party, messages made for another node, requests of outsiders),
over random pick counts, bucket counts and budgets, is compared step by
step with a model of the set; the set never exceeds the budget, the number
of peers that asked or the members of the topic.

Each of the following single changes to the code was shown to fail at least
one test: any of the four checks removed; the signature verified for the
sender and not for the node; the two checks in the other order; a report
left out; each of the three free cases removed; the count not mirrored; the
prototype's counter in place of the set; a Terminated restoring the budget;
a refusal not remembered, or remembered unsolicited, or ignored by the dial
pass; either set kept across the epoch; a message built for the node itself
or at another epoch's index; prototype messages taken by a CIP-profile
state. The readiness check was added after its test had failed without it.

## Alternatives considered

- **Carry the recipient and the deployment in the message.** A receiver
  would then have to compare both with its own before verifying, and a
  forgotten comparison verifies a message made for someone else. Leaving
  them out makes the binding the only way a signature can verify.
- **Keep the counter and refund it on Terminated.** The CIP forbids it: the
  budget "is not restored when a link is severed", because a refund lets a
  set of peers rotate through one node's budget without bound.
- **Keep the counter and refuse a peer that was admitted once and asks
  again.** One admission per identity, as with the set, but an honest peer
  that lost a reply or restarted could not come back in the epoch.
- **Count a crossing or a held link as an admission.** Contradicts the CIP
  ("a crossing is not an admission"; own selections are never charged) and
  breaks the degree bound's premise that the two budgets are separate.
- **Treat an epoch mismatch as misbehaviour.** Two honest nodes are in
  different epochs around every boundary; the report would close sessions
  between them at each one.
- **Check the epoch before the signature.** Cheaper for stale messages, but
  the CIP gives the order as normative, and a forged message that carries
  another epoch would then be dropped as stale and not attributed to the
  peer that delivered it.
