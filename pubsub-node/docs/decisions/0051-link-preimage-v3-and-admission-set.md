# ADR 0051: Link handshake preimage v3 and the admission set

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP07)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 4.6, 6.1, 6.6, 7.1 to 7.3, 7.5 and 19; `design/encodings-keys-profile.md` decisions D9 to D11, sections 3.6, 3.7 and 4; the CIP, "The serving cap" and "Link establishment"
**Amended by**: ADR 0052 (an epoch of the CIP profile changes by an install, which clears the links as well as the three sets, and no longer by `Event::Epoch`. The known limit under "Consequences" is closed. The readiness check of a Request is removed, and the tests named below for a link or a dial carried over a change of epoch and for that check are replaced; see ADR 0052, "Where the design documents differ, and what was built" and "What changed in the tests of earlier packages")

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
- **A report severs nothing.** The message may concern a link the node does
  not hold, and no link is removed. On the message path the same effect
  means that the link that admitted a payload was removed;
  `Effect::is_handshake_violation` tells the two apart, by the two causes
  of this handler. The topic of a report is the one the message names, and
  no check has passed that says anything about it: a topic given by a name
  is text of the sender's choosing, of any length. The handler logs the
  drop without it, and the shell logs the report as its own event
  (`link_violation`: the peer and the cause) and not as a severed
  connection.
- The order is held by tests at each step. 1a before 1b: a message in the
  node's own name delivered by another peer is reported, where the self
  check alone would drop it in silence. 1b before 1c: the node's own
  message with a bad signature is a self message, not a signature failure.
  1c before 2, as the CIP orders them: a message that fails both is a
  signature failure and is reported.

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

`selected: BTreeSet<(TopicId, PeerId)>` holds the pairs a dial pass of the
current epoch picked: the node's own selections. The dial pass adds a pair
when it builds the Request for it, and also when it picks the pair and does
not ask: because it holds the link already, or because the peer refused the
node in this epoch. A pick that has no link message is not added. Nothing
removes a pair but a change of epoch, whatever becomes of the dial.

A Request that passed checks 1a to 2 is first dropped, without a reply, if
the node has not folded its registry snapshots yet. It then goes to the
acceptance strategy, which checks membership (3), a link already held (4),
the gate (5) and the budget (6) in that order, and the outcome is combined
with four facts read before the strategy is asked:

- *crossing*: the node holds a pending dial of its own for the pair;
- *selected*: a dial pass of this epoch picked the pair;
- *held*: the node holds the link already;
- *already admitted*: the peer is in the topic's set.

| Strategy says | Any of the four facts | Outcome |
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

A Request from a peer the node selected itself never adds that peer to the
set and is never answered Rejected in the epoch of the selection, whatever
the peer did with the node's dial: accepted it and closed the link, closed it while it was pending, or
refused it for capacity. This is the CIP's rule: "A node's own selections
do not consume its admission budget. Admitting other peers cannot make it
refuse a request from a peer it selected itself." A pending dial alone does
not give it. A peer that refuses the node's dial is not asked again in the
epoch, so its own Request can never be a crossing; and any peer the node
picked could turn itself into an admission by sending Terminated first. Each
adversarial identity among the node's picks would then take one unit of a
budget that is sized on the assumption that picks are free.

A change of epoch clears `admitted`, `refused_dials` and `selected`. Until
epochs are installed from snapshots (WP14) the change of epoch a CIP-profile
state sees is the existing `Event::Epoch`, and its fold clears the three.
That fold leaves the links as they are, as it does in the prototype profile,
so *crossing* and *held* still answer for a dial or a link that is older
than the epoch. The first dial pass of the new epoch that picks such a pair
selects it again, although it asks nothing of a peer whose link it holds or
whose carried dial was refused since: after that pass the peer is free also
when it closes the link and asks again.

**Until WP14 the epoch index does not separate epochs.** `Event::Epoch`
puts a state in the prototype's epoch of the nonce it carries, and the index
of that epoch is zero. A CIP-profile state therefore stays at index zero
through every change of epoch it can see, and a link message signed before
an `Event::Epoch` passes checks 1c and 2 after it. Nothing is gained by it:
only its emitter can deliver it (1a), and the fold has cleared the
admissions, the refusals and the selections, so it is the emitter's own
message of the new epoch. But the tests of check 2 reach another index only
by writing it into the state, and the property's epoch step cannot replay a
message of the epoch before and expect it dropped. The index moves when
epochs are installed (WP14), and the case is on that package's test list.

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
- **A Request from a peer the node selected in this epoch spends nothing,**
  also when the dial is no longer pending. DESIGN 7.3 names the crossing
  only and DESIGN 6.6 has no state for the node's selections. As written,
  a peer the node picked was charged an admission, or answered Rejected
  once the budget was spent, if it had refused the node's dial (after which
  the node does not ask it again in the epoch) or had sent Terminated
  before its Request. That is against the CIP's sentence quoted under "The
  admission set", it leaves DESIGN 17's "draining the admission budget"
  open to the node's own picks, and it makes DESIGN 7.4's "the peer
  re-requests its own, free of charge under 7.3" false for a peer both ends
  picked. The state gains `selected`, and *selected* is the fourth free
  case. Tests: `a_selected_peer_that_refused_the_dial_is_not_charged`,
  `a_spent_budget_does_not_refuse_a_peer_the_node_selected`,
  `the_peers_the_node_dials_are_its_selections_of_the_epoch`,
  `a_new_epoch_forgets_the_nodes_selections`.
- **The dial pass selects every pair it picks, not only those it asks.** A
  pass asks nothing of a pick whose link it holds, nor of one that refused
  the node in the epoch. While the selections were made only where a
  Request was built, a link carried over an `Event::Epoch`, which clears
  the selections and leaves the links, was with a peer that every pass of
  the new epoch picked and none selected: once that peer sent Terminated
  and then Request it was charged an admission, or answered Rejected with
  the budget spent, until the next pass dialled it. The same held for a
  dial carried over the change and refused after it, and that peer is not
  dialled again in the epoch. Both are the node's own picks, which the
  CIP's sentence quoted under "The admission set" frees. The pass now
  remembers the pick in both cases. Tests:
  `a_held_link_the_dial_pass_picks_again_is_a_selection_of_the_new_epoch`,
  `a_refused_peer_the_dial_pass_picks_is_a_selection_of_the_new_epoch`,
  `an_admitted_peer_the_dial_pass_picks_is_selected_and_stays_charged`.
- **The report of a handshake violation is marked, and logged without its
  topic.** DESIGN 6.3 leaves `Effect::Misbehaved` as it is and DESIGN 7.2
  has the shell tell the reports of this handler by their causes. The
  causes of 1a and 1c are constants of `src/state/link.rs`, and
  `Effect::is_handshake_violation` is the one place that reads them; the
  shell's executor branches on it. They move into the enum of drop causes
  with the others (WP09). The mapping of such a report to the closing of
  the peer's session (DESIGN 7.2) comes with the transport.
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
- **The epoch change that clears the sets is `Event::Epoch`** for now
  (DESIGN 7.3 names `install_epoch`, which does not exist yet; PLAN, WP07:
  "until WP14 a CIP test state takes its epoch from the existing
  `Event::Epoch`"). The prototype's fold clears three collections that are
  always empty in the prototype profile. The fold was not changed to move
  the index in the CIP profile: the engine that moves it is WP14's, and
  what follows from an index that stays at zero is stated under "The
  admission set".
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
  the message path (WP09). No test reads them as text; the tests of the
  reports ask `Effect::is_handshake_violation`.
- **`Message::Recovery` is not dispatched** (DESIGN 7.5 lists it beside
  `Message::Link`): the variant belongs to a later package.
- **Files beyond the plan's list**: `src/lib.rs` (the two message types and
  `ProfileError` exported), `src/profile.rs` (`ProfileError`; a lint
  allowance on `Profile::deployment` removed, it now has a reader),
  `src/state/handlers/symmetric.rs` (the visibility of `handle_accepted`,
  nothing else), `src/state/tests/mod.rs` (the fixtures `cip_state` and
  `cip_state_with`), `src/state/tests/epoch_context.rs` (the three tests of
  WP06 on a CIP-profile state are built on the fixture, with Ed25519 keys,
  and put link messages to it), `src/node.rs` (the executor's event for a
  handshake violation) and `src/strategies/acceptance/` (what a policy
  counts, ADR 0062).

## Consequences

- A signature made for one node or one deployment is of no use at another,
  and a captured message is of no use to anyone but its emitter. What
  remains is the emitter repeating its own message within the epoch, which
  is what a re-dial is; each action is idempotent or bounded by the set.
- One identity costs a node at most one admission per topic and epoch,
  whatever it sends, and an identity the node picked itself costs none. The
  links of a node on a topic are with peers it picked in the epoch or
  admitted in it: at most its own picks plus the cap. With the topic's
  members fixed for the epoch, as a snapshot fixes them, every pass picks
  the same *k* peers, and the bound is the CIP's *k* + *C*.
- An admitted peer is never refused for capacity in the epoch that admitted
  it, also after the budget is spent. This is what makes a restart or a
  lost reply repairable by dialling again.
- **Known limit.** A selection exists from the dial pass that makes it. A
  peer the node would pick at its next pass and has not picked yet is an
  admission like any other if its Request comes first: it is charged, or
  answered Rejected if the budget is spent. While the membership of a topic
  comes from the registry streams this is a peer that joined the topic
  after the last pass, and any peer between an `Event::Epoch` and the pass
  that follows it, unless a pending dial or a held link of the epoch before
  answers for it. From that pass on, a link or a refused dial carried over
  the change is with a selection of the new epoch like any other pick, so
  nothing of this limit outlasts the pass. Once an epoch's members are
  fixed by its snapshot and the install dials at once (WP14), every
  selection of an epoch is made before a Request of that epoch can pass
  check 2, and the case does not arise.
  Asking the selection strategy at each Request would close it now, at the
  price of a draw over the topic's members for every Request received.
- `refused_dials` grows by at most one entry per dial the node made and
  `selected` by at most one per pair its selection strategy picked; both
  are cleared at the epoch. `admitted` grows by at most the cap per topic.
  No peer can add to any of them without the node having picked it or
  admitted it.
- The report of a 1a or 1c failure is logged by the shell as a link
  violation by the peer, without the topic the message named. Mapping it to
  the closing of the peer's session is the transport's (DESIGN 7.2, 13).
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
step with a model of the sets; the admission set never exceeds the budget,
the number of peers that asked or the members of the topic, and a peer a
dial pass of the epoch picked is never rejected and never charged. The
model takes the picks of each pass from the selection strategy and not from
what the pass did: every pick is a selection, and the pass must ask exactly
the picks whose link is not held and that have not refused.

Each of the following single changes to the code was shown to fail at least
one test: any of the four checks removed; the signature verified for the
sender and not for the node; the signature and the epoch checked in the
other order; the self check before the sender check, or after the
signature check; a report left out, or not marked as a handshake violation,
or the report of a severed link marked as one; each of the four free cases
removed; the count not mirrored; the prototype's counter in place of the
set; a Terminated restoring the budget; a refusal not remembered, or
remembered unsolicited, or ignored by the dial pass; a dial not remembered
as a selection, or remembered although it has no message; a pick the pass
finds held, or one that refused, not remembered as a selection; any of the
three sets kept across the epoch; a dial with no CIP form answered with a
panic, or its pending entry made before its message; a message built for
the node itself or at another epoch's index; prototype messages taken by a
CIP-profile state. The readiness check was added after its test had failed
without it, and the tests of a selected peer failed before `selected` was
read.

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
- **Free a peer in `refused_dials`, and keep no set of selections.** One
  line, and it closes the refused dial only: a picked peer that sends
  Terminated on the pending dial, or on the link after accepting it, is
  still charged, at any time in the epoch and as often as there are picks.
- **Ask the selection strategy whether the peer is one the node would
  pick.** Closes the known limit above as well, but runs the pick draw over
  the topic's members for every Request, which a peer can send at will.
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
