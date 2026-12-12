# ADR 0052: Epoch engine: prepared inputs, phases and degraded mode

**Status**: Accepted
**Date**: 2026-12-06
**Feature**: 018-cip-reference-node (work packages WP14 and WP15)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 6.2, 6.4 to 6.6, 9 and 19; `design/epochs-chain.md` decisions D6 to D10 and section 2.11; `design/PLAN.md`, WP14 and WP15; the CIP, "Link establishment", "The topic registry", "The parameter output" and "Lifecycle and the registration cutoff"

## Context

The CIP derives everything a node does on a topic from an epoch: which
topics exist, who their members are, which keys may publish, which pairs
may link and how many admissions a node grants. It fixes where an epoch
comes from. "A node MUST derive the epoch from the snapshot, and MUST NOT
derive it from the chain as it currently stands", and "the snapshot fixes
exactly the inputs the topology is a function of: the registered
identities, their topic interests, and the parameters the admission rules
read" ("Lifecycle and the registration cutoff", step 5). It also fixes what
an epoch does to the links: "Nodes derive fresh links for each epoch and
tear down the outgoing epoch's links at its end. They MUST NOT forward
messages over links derived for an epoch that has ended" ("Link
establishment").

Until this record a state of the CIP profile had none of that. Its topics
and members came from the two registry streams of the prototype profile,
one event at a time, as the registries stood when each event was made. Its
epoch index was zero and no event moved it (`analysis.md`, F41), so a link
message signed before a change of epoch was in the node's epoch after it.
The registered node keys, a topic's retention and the index a message's
retention is counted from were read by the message path and written only by
tests (`deviations.md`, W09-4). ADR 0051 records a limit that follows from
the streams: a peer that joins a topic between two dial passes is charged
an admission although the node would pick it.

Four questions had to be answered before a state could be in an epoch as
the CIP means it.

**Who decides that an epoch begins.** The inputs of an epoch come from the
chain and its beginning from the time. If the shell compared the two and
told the core "epoch *e* starts now", the rule for which epoch a node
enters after it was held up, and what it does when it has no next epoch,
would be outside `apply` and outside the tests of the state.

**What changes at a boundary, and in how many steps.** Membership, topics,
randomness, the admission budget and the links depend on one another. A
state that has the members of one epoch and the randomness of another
accepts and refuses links that no node in either epoch would.

**What happens to the links.** The handshake binds the epoch's index, and
an acceptor drops a Request whose index is not its own ("The epoch index
MUST equal the acceptor's current epoch"). The CIP leaves the handover
open: "The handover procedure, including whether next-epoch links may be
established before the boundary, remains to be specified", and
"uninterrupted forwarding during rotation is not yet guaranteed".

**What a node does when it cannot derive the next epoch.** The CIP says
what to do when the parameter output cannot be read ("the node MUST NOT
derive a topology for the epoch and MUST NOT open links", "The parameter
output"). It does not say what to do when the chain source is merely out
of reach at a boundary.

## Decision

Epochs change in one function of the pure core, `advance`, from values the
shell prepared. The engine is `src/state/epoch.rs`.

### Two registry modes

A state is fed in one of two ways, and never by both.

| Mode | Profile | Membership, topics, epoch from | Ignored |
| --- | --- | --- | --- |
| `Streams` | prototype | `MembershipUpdate`, `TopicRegistryUpdate`, `Synced`, `Epoch` | `SlotTick`, `EpochInputs` |
| `Snapshots` | CIP | installs | the four events of the streams |

`NodeState::new` builds the first and `into_cip` (ADR 0062) the second,
with the engine's settings in `CipParts.epoch`. An ignored event returns
no effects and changes nothing. The prototype profile therefore runs the
code it ran before: the engine of a `Streams` state does nothing, and the
experiments pin (ADR 0064) passes with its digests unedited.

`into_cip` carries nothing over that the streams feed. The topics, the
members, the subscriptions (those `NodeState::new` was given among them),
the links, the admission count and the readiness of the state are dropped
as it enters the profile, so that "never by both" does not rest on the
caller: a state of the CIP profile holds of these only what an install
wrote. No peer is told of a dropped link; a caller enters the profile
before it applies an event. The epoch nonce is left as it is: nothing
reads it in a state that is in no epoch, and the first install replaces
it.

`Event::Epoch` is the prototype profile's alone. Its fold clears the
prototype's admission count and nothing of the CIP profile: the admitted
peers, the refused dials and the node's own selections are written in the
CIP profile only, and cleared there by the install.

The streams are not folded in the CIP profile at all, also not before the
first install and not as a supplement to a snapshot. A stream event states
the registries at the tip, which is what the CIP forbids as the source of
an epoch, and it would undo what an install fixed. One case shows it: a
`Registered` event replaces a topic's entry whole and reads an empty
publisher list as an open topic, so one such event would open a topic the
snapshot restricts to nobody.

### Two events

```rust
Event::SlotTick { slot: Slot }          // the shell's slot clock, once per slot
Event::EpochInputs(Box<EpochInputs>)    // one prepared epoch, from the chain reader
```

`EpochInputs` (`src/epoch/inputs.rs`) carries the epoch's index, its first
slot and the slot after its last, its randomness and the registry snapshot
of its cutoff. The core reads no chain and no clock. The slot is the wall
clock's and not the latest block's, so an epoch whose inputs are fixed
begins on time on a quiet or halted chain.

The clock never goes back: the engine keeps the greatest slot it was told.

### Prepared epochs

The inputs come from the chain reader and are checked before they are kept.
They are dropped, and change nothing, when

- the snapshot is of another deployment than the node's profile,
- the epoch does not start before it ends,
- the index is not above that of the epoch the node installed last: an
  epoch is installed once and a node never goes back to one.

Inputs that pass are kept by index, in place of earlier ones for the same
index (the reader sends an epoch again after it rebuilt it). At most four
are kept (`MAX_PREPARED`); of more, the smallest indexes are let go. The
bound is on what the reader can make the state hold: a snapshot is the
size of the registries.

What became of each prepared epoch can be read from the log. Inputs that
are kept are logged as `epoch_prepared`, with the index, the first slot,
the digest of the snapshot and whether they took the place of kept ones.
Inputs that are not kept, or not kept any longer, are logged as
`epoch_inputs_dropped` with the cause: one of the three checks above,
`too_many_prepared`, or `superseded` for a prepared epoch that a later
one's install skips. The install is logged as `epoch_installed` with the
digest of its snapshot, so that after the reader rebuilt an epoch the log
says which of the two snapshots the node is in. No test reads the log.

### `advance`, the only place an epoch changes

Both events end in `advance`:

1. If the first slot of a prepared epoch has come, the one of them with
   the greatest index is installed and every prepared epoch before it is
   let go. This holds in every phase. A node that was held up enters the
   epoch the clock says and not each one it missed, whose links no peer
   would answer.
2. Otherwise, if the node's epoch has ended and nothing can be installed,
   the degraded rules below apply.
3. Otherwise, in an epoch whose next dial pass is due, the pass is made
   and the one after it is scheduled.
4. Otherwise nothing.

### The install

One transition replaces everything the topology is a function of, in this
order:

1. The links in both directions, the admissions granted, their count, the
   refusals received and the node's own selections are dropped.
2. The registered topics are the snapshot's topics that are live in the
   epoch, each with the policy and the retention the snapshot states. A
   topic whose end is the epoch's index is gone, and with it the node's
   subscription and links ("nodes MUST drop their subscriptions and tear
   down their links for it at that epoch boundary", "The topic registry").
3. The registered nodes are the identity keys of every entry of the
   snapshot, active or withdrawing.
4. The node subscribes to the topics its own entry lists, if it has an
   entry and the entry is active, and of those to the live ones. A node
   with no entry, or a withdrawing one, subscribes to nothing.
5. The members of each subscribed topic are the active entries that list
   it, the node's own among them ("Entries marked withdrawing in that
   snapshot MUST be excluded from both this count and the eligible peer
   list").
6. The epoch context is the epoch's index and randomness; the node is in
   the epoch and ready. Readiness, which the streams reach with `Synced`,
   is the first install.
7. The dial retries are scheduled from the current slot.
8. The first dial pass of the epoch is made. Its requests are the effects.

### Links are of their epoch: break before make, with dial retries

No link is carried over an install and no peer is told. Both ends reach
the boundary by the same schedule; a Terminated per link from every node
at the same slot would be a burst across the network that says nothing
the schedule does not. After step 1 no link of an ended epoch carries a
message in either direction, because forwarding reads the downstream links
and the receive path the upstream ones.

Links of an epoch are requested only once the node has installed it. A
peer whose clock is a slot behind has not, and answers nothing to a
Request that names the new index (DESIGN 20, item 32). The dial pass is
therefore repeated, each time 1, 2, 4, 8 and 16 slots after the pass
before it (1, 3, 7, 15 and 31 slots after the install), and from then on
every `redial_interval_slots` (30 unless configured). A repeated pass asks the
peers whose dial is still pending and leaves alone a link that is held and
a peer that refused ("A dialler that is rejected does not retry that peer
within the epoch"). A pass is made once: a tick that repeats a slot dials
nothing, and after a jump of the clock one pass is made and the next gap
counted from it.

Messages published while the links are being made again are recovered by
catch-up on the new links (DESIGN 14.6).

### Phases

```rust
pub enum EpochPhase { Idle, Running, Overrun { since: Slot }, Stopped { since: Slot } }
```

| Phase | The node |
| --- | --- |
| `Idle` | has installed no epoch yet |
| `Running` | is in the epoch it installed |
| `Overrun` | is past the end of its epoch and keeps that epoch's topology |
| `Stopped` | takes no part until it can install an epoch |

A node of the CIP profile is in an epoch in `Running` and `Overrun` only.
`NodeState::epoch_context` is `None` otherwise, and every reader of the
epoch goes through it (ADR 0062): a node in no epoch makes no dial pass,
answers no link message, and the acceptance point refuses a message with
`NotParticipating`. A node of the prototype profile is always in the
epoch of its nonce.

A link message is not always dropped unreported by a node in no epoch.
The checks keep the order of DESIGN 7.2 in every phase, and the epoch is
check 2. A message that another peer than its emitter delivered (check
1a), or whose signature does not verify (check 1c), is reported with
`Effect::Misbehaved` before the node looks at its epoch, also before its
first install; the signature is verified there too. Only a message that
passes checks 1a to 1c is dropped at check 2, without an answer and
without a report. Tests:
`a_node_in_no_epoch_reports_a_forwarded_message_and_a_bad_signature` and
`a_request_before_the_first_epoch_is_installed_is_dropped_silently`. The
package that adds `Stopped`, and the transport, which closes the session
of a reported peer, build on this.

### Degraded mode

When a node's epoch has ended and no next epoch can be installed:

| Cause | The node |
| --- | --- |
| The next epoch's inputs are not there yet (the cutoff is not final, the chain source is out of reach, the chain has halted), policy `Hold` (the default) | goes to `Overrun` and keeps the epoch that ended, its index, links, budget and snapshot, for at most `max_hold_epochs` epoch lengths (one unless configured), then stops |
| The same, policy `Stop` | stops at the end of its epoch |
| The parameters of the next epoch are unreadable, or its schedule is inconsistent | stops at the end of its epoch, whatever the policy |
| Confirmed history changed under the snapshot of the epoch the node is in | stops at once |

Stopping clears the links. A stopped node resumes with the next epoch it
can install, by rule 1 of `advance`.

Holding is this implementation's answer to a gap in the CIP (DESIGN 20,
item 11). A held node keeps the last topology every node agreed on, so it
stays consistent with every other node that also cannot advance, and it
stops after a bounded time instead of drifting. Stopping on unreadable
parameters is the CIP's rule; holding there would keep a topology alive
for a deployment whose parameter output is gone.

### Revocation at the tip is sticky within an epoch

A publisher the confirmed tip has removed from a topic's policy after the
epoch's cutoff is refused from then on, and a later transaction that adds
the key again does not restore it before the next snapshot: two nodes may
have seen the two transactions at different horizons (DESIGN 20, item
13). The narrowing of each prepared and current epoch is kept by the
engine and read through `publisher_standing` (ADR 0062). Each tip view
for the current epoch narrows what the engine holds further and never
widens it, so the rule holds whatever views the reader sends.

### What the node reports

`NodeState::epoch_status` gives an `EpochStatus`: the phase, the index,
slots and snapshot digest of the epoch installed last, the slot the clock
last told, for how long the node has been in `Overrun`, and what the chain
reader last said of itself. The digest is the snapshot's own field; the
state does not compute it (`deviations.md`, W12-1). Two nodes in the same
epoch report the same digest.

### What each of the two packages builds

WP14 builds the two registry modes, the two events, the prepared epochs,
rules 1, 3 and 4 of `advance`, the install, the dial retries, the gate on
`epoch_context` and `epoch_status`. WP15 builds rule 2 of `advance` with
the phases `Overrun` and `Stopped`, the events that carry the chain
reader's status and the view of the tip, and the narrowing with the
standing `RevokedAtTip`.

Between the two packages a node whose epoch had ended with nothing
prepared stayed `Running` in that epoch, the fields `overrun_slots` and
`chain` of `EpochStatus` were `None`, and the inputs' `narrowings` were
carried and not read. WP15 built the rest; what it decided where the
design is silent or differs is below ("Where the design documents differ,
for WP15").

### Where the design documents differ, and what was built

Where `DESIGN.md` and appendix B differ, `DESIGN.md` wins: this record is
ADR 0052, which appendix B numbers 0053 for decisions D6 to D10. The
differences from what `DESIGN.md` lists, for WP14:

- **No check for randomness of no bytes.** DESIGN 9.2 and the plan drop
  inputs whose randomness is empty. `EpochRandomness` holds between 1 and
  64 bytes and has no empty value, so the case
  cannot reach the handler and a check for it could not be tested. The
  check is made where the bytes become a value, and its test is with the
  type: `randomness_rejects_zero_and_sixty_five_bytes` in
  `src/epoch/context.rs`. The tests of the engine have none: no change to
  the engine could make one fail.
- **The install clears the node's own selections too.** DESIGN 9.4 step 1
  lists the links, the admissions, their count and the refusals. The set
  `selected` came with ADR 0051 after the design was written and is of the
  epoch like the other two: kept across an install, a peer selected in the
  epoch before and not picked in the new one would pass as a selection and
  be admitted free of the budget (`analysis.md`, F34). Test:
  `an_install_clears_links_admissions_refusals_and_selections`.
- **The retries are counted, not stepped.** DESIGN 9.1 keeps a
  `dial_step: u64` that goes "1, 2, 4, 8, 16, then
  `redial_interval_slots`". As a value it cannot tell a step of the ladder
  from the interval when the configured interval is 16 or less: with an
  interval of 4, a step of 4 is either. The engine keeps the number of
  passes scheduled in the epoch, `dial_passes`, and reads the gap from the
  ladder by it. What is observed is as the design states it.
- **An interval of zero is read as one slot.** `EpochConfig` is a plain
  record and the configuration that fills it is a later package's. With
  zero the next pass would be due in the slot of the one just made, and
  every prepared epoch that arrives would make another: a dial pass per
  event. Test: `the_interval_of_the_later_dial_passes_is_the_configured_one`.
- **`EpochConfig` is `PartialEq` and `Eq`**, beside the design's `Clone`
  and `Debug`, and its default is stated here: `Hold`, 30 slots, one epoch
  length (`deviations.md`, W12-2).
- **The recovery hooks are not called.** DESIGN 9.3 runs
  `recovery::on_tick` after `advance` and DESIGN 9.4 step 9 appends
  `recovery::on_epoch_installed`. Neither function exists; they come with
  the package that builds recovery in the state, which adds the two calls.
- **`epoch_status` is read by tests only**, until the status view of the
  runtime reads it. The lint expectation on it says so and fails the build
  when that is no longer true.
- **The heartbeat's guard is the gate on `epoch_context`.** The plan names
  "a guard in `handle_heartbeat`". The dial pass has refused to run in a
  CIP-profile state without an epoch context since a state could be in
  that profile (ADR 0062), when the context could not yet be absent. The
  guard needed no change; what changed is that `epoch_context` can now be
  `None`. It is always `Some`
  in `Streams` mode, which is what keeps the experiments as they were.
  Test: `an_idle_node_dials_nobody`. A state in no epoch that an event
  can reach has no subscription and no member, and its dial pass has
  nobody to pick whatever guards it. The test therefore writes a state in
  no epoch that is ready, subscribed and knows three members, holds a
  link with one of them and was refused by another, and requires that a
  heartbeat and a tick send nothing, begin no dial and remember no pick.
  The link and the refusal are there because a request cannot be built
  without an epoch in any case: a pass that ran would ask nobody, and
  would still remember the held and the refused pick as selections of an
  epoch the node is not in.
- **`into_cip` drops what the state held.** DESIGN 6.4 says that it sets
  the profile, the mode and the store. It also clears what the streams
  and the constructor wrote (above, "Two registry modes"). Test:
  `into_cip_drops_what_the_registry_streams_and_the_prototype_handshake_left`.
- **A link Request has no readiness check of its own any more.** ADR 0051
  added one (appendix A has it, DESIGN 7.3 does not), against a state that
  answers from a partial view while the streams are still being folded,
  and left to this package whether it stays. It does not. A Request
  reaches its handler past check 2 only, at a node that is in an epoch; a
  node is in one from an install; and the install makes it ready and fixes
  the members, the randomness and the budget in one step. The check could
  not fail and no test could reach it. Test:
  `a_request_before_the_first_epoch_is_installed_is_dropped_silently`,
  which was `a_request_before_the_node_is_synced_is_dropped_silently`.

### Where the design documents differ, for WP15

- **The hold is bounded from the end slot in every phase.** DESIGN 9.3
  stops a node that holds an ended epoch when "the phase is `Overrun` and
  `now ≥ end_slot + max_hold_epochs × (end_slot − start_slot)`". Read so,
  a node still `Running` when the clock jumps past that slot goes to
  `Overrun` first and stops at the next tick, holding past the bound,
  and `max_hold_epochs = 0` holds for a slot. The engine compares with
  the bound whatever the phase: past it, a running node stops at once,
  and with no epoch length to hold it stops at the end slot. Tests:
  `stopped_after_max_hold_epochs` (a jump past the limit, a hold of
  none).
- **An epoch installed after its end is under rule 2 at once.** DESIGN
  9.3 returns from rule 1 with the install's effects, so inputs that
  arrive after their epoch's end slot left the node `Running` with a full
  dial pass until the next tick, under the `Stop` policy too and past the
  hold. After the install the engine applies rule 2: within the hold the
  node is in `Overrun` and its dial pass is sent; under `Stop`, or past
  the hold, it stops in the same transition and sends nothing. Test:
  `inputs_of_an_epoch_that_has_ended_are_held_or_stopped_at_once`; the
  interleaving property's model applies rule 2 after an install as well.
- **A bound the slots cannot express is never reached.** The bound is
  computed with checked arithmetic over values that came from the chain;
  where `max_hold_epochs × length` or the sum with the end slot does not
  fit in a slot, the node holds without end rather than stopping at the
  last slot a saturated sum gives. Test: the same, with
  `max_hold_epochs = u64::MAX`.
- **`Stopped { since }` is the slot the node stopped at**, as DESIGN 9.3
  says; appendix B 2.11 writes the end slot. They differ for a node that
  held its epoch or stopped on a diverged snapshot in the middle of one.
- **Where an epoch's narrowings are kept.** DESIGN 9.2 stores the
  inputs' narrowings beside the prepared epoch, and 9.6 replaces them by
  a tip view. Inputs sent again for a prepared epoch replace both what
  they replace and the narrowings held for it, a tip view's among them:
  the reader sends inputs again after it rebuilt the epoch, and they are
  then its latest word. At the install the narrowings held for the epoch
  come into force, which are the inputs' unless a tip view replaced them
  since; those of earlier epochs are let go, and a prepared epoch let go
  beyond `MAX_PREPARED` takes its own with it. A tip view's narrowings
  for any other epoch are not kept: inputs for it bring their own.
  Tests: `a_prepared_epochs_narrowing_is_in_force_from_its_install`,
  `a_tip_view_is_ignored_for_unknown_epochs`, which also require that
  the engine holds narrowings for the current and prepared epochs only.
- **A tip view narrows the current epoch further; it replaces a
  prepared epoch's narrowings.** DESIGN 9.6 replaces the stored map with
  the view's for every epoch, so stickiness within the epoch rested on
  the reader alone: a view that omitted a topic, or carried a weaker
  narrowing, restored a revoked publisher in the middle of the epoch, and
  DESIGN 11.7 step 1 has the follower discard its accumulators on a deep
  rollback and rebuild them over later polls. DESIGN 17 makes stickiness
  a security decision. For the epoch the node installed last, the engine
  therefore folds each topic's narrowing of the view into the one it
  holds (`TipNarrowing::absorb`, the same as observing the view's states
  here), and a topic the view does not name keeps its own. On the
  cumulative views a correct reader sends this is the same as taking the
  view. A prepared epoch's map is still replaced whole: nobody has acted
  on it, and the reader rebuilds it from the cutoff. Of two maps for one
  epoch in a view, both are folded for the current epoch and the later is
  kept for a prepared one (the view is a list; the design does not say
  what a repeated index means). Tests:
  `a_tip_view_narrows_the_current_epoch_and_never_widens_it`, the
  property `a_publisher_revoked_at_the_tip_stays_revoked_whatever_the_later_views_omit`
  (views that are not cumulative), the replacement of a prepared epoch's
  view in `a_prepared_epochs_narrowing_is_in_force_from_its_install`, and
  `absorbing_a_narrowing_observes_its_states` in `src/epoch/inputs.rs`.
- **`SnapshotDiverged` stops a node that is in its epoch.** Said of the
  current epoch while the node is stopped already, it changes nothing,
  and the node reports the slot it first stopped at. Said of an epoch the
  node does not know, it is stored and changes nothing else. Said of a
  prepared epoch, it lets that epoch go, with its narrowings: DESIGN 11.7
  step 4.5 sends `SnapshotDiverged` *instead of* the rebuilt inputs, so
  nothing would replace the prepared ones, and rule 1 of `advance` would
  install a snapshot the reader has said is not the confirmed one. DESIGN
  9.5 names only the current epoch; its reason ("confirmed history changed
  under an epoch the node is running") holds as much once the prepared
  epoch would be the running one. The node is not stopped: it finishes its
  own epoch and at its end holds it or stops as if nothing had been
  prepared. Inputs sent for the epoch after the status are kept as any.
  Test: `snapshot_diverged_for_a_prepared_epoch_lets_it_go`, which tells
  the status in the middle of the epoch and one slot before its end, and
  to a stopped node.
- **Only the statuses that can stop a node run `advance`.** A
  `ParameterUnreadable` or `ScheduleInconsistent` that arrives while the
  node holds an ended epoch stops it at once; the other statuses are
  stored and change nothing else, so a status never makes a dial pass.
- **An unreadable status lets go the prepared epochs from the one it
  names.** DESIGN 9.5 only sets `unreadable`, and rule 1 of `advance`
  installs a prepared epoch before rule 2 reads it, so a status naming an
  epoch already prepared did not keep the node from deriving and running
  that epoch, which CIP l.645 forbids ("MUST NOT derive a topology for
  the epoch"). The follower re-checks pushed epochs after a rollback
  (DESIGN 11.7 step 4) and stops its pass at the epoch it cannot read, so
  the inputs held for that epoch and every later one were built before
  the check and are not checked again until the reader sends them anew.
  They are let go with their narrowings; inputs sent after the status are
  kept, and their install clears `unreadable` (9.4 step 6). This is a gap
  in the design, raised with its owner here. Test:
  `an_unreadable_status_lets_the_prepared_epochs_from_the_one_named_go`,
  and the case of the epoch after the next in
  `parameter_unreadable_and_schedule_inconsistent_stop_the_node_at_the_end_of_its_epoch`.
- **`unreadable` keeps the greatest epoch named.** DESIGN 9.5 writes
  `unreadable = Some(epoch)`, so a report of the current epoch, which the
  follower can make when it re-checks after a rollback, erased one of the
  next and the node held an epoch it should stop at the end of. The
  engine keeps the greater of the two; only an install that reaches the
  epoch clears it. Test: the two-status sequence in
  `parameter_unreadable_and_schedule_inconsistent_stop_the_node_at_the_end_of_its_epoch`.
- **A stop tells no peer, and its peers keep their links until their own
  next install.** Unlike an install, a stop happens when only this node
  chooses: `degraded_policy` and `max_hold_epochs` are per-node settings,
  and `SnapshotDiverged` stops only the nodes whose reader reports it. A
  peer that holds a link with the stopped node keeps it `Active`, does
  not dial it again, and sends on it messages the stopped node drops
  (`NotLinked`), for up to `max_hold_epochs` epoch lengths. This follows
  D10 ("nothing is sent or accepted until an epoch is installed"), which
  the moment of stopping is taken to fall under, and is kept: a
  `Terminated` would not give the peer a link it could use, since within
  the epoch its selection is fixed and a request to the stopped node is
  answered by nothing; it would only spare the peer the sends into the
  void. Raised with the design owner as a possible refinement.
- **The recovery hook of DESIGN 9.6 is not called.**
  `recovery::on_authorisation_changed` does not exist yet; the package
  that builds recovery in the state adds the call with the other two.
- **The install still clears `unreadable` when it names the installed
  epoch or an earlier one** (DESIGN 9.4 step 6), and no test can see it:
  the stop condition compares `unreadable` with the index of the current
  epoch, which after that install is at least as great. The other side,
  a later epoch named by `unreadable` surviving an install, has its test
  (`parameter_unreadable_and_schedule_inconsistent_stop_the_node_at_the_end_of_its_epoch`).
- **The reasons for leaving an epoch are logged** beside the records of
  WP14: `epoch_overrun` (the end slot and the slot the hold ends at) and
  `epoch_stopped` with the cause `stop_policy`, `hold_expired`,
  `next_epoch_unreadable` or `snapshot_diverged`. No test reads them.

### What changed in the tests of earlier packages

- `src/state/tests/cip_link.rs` reached its topic and members through the
  registry streams and its epochs through `Event::Epoch` or by writing
  `state.epoch.index`. It installs snapshots now. Within an epoch the
  members are fixed, so "a peer the node did not select" is no longer a
  peer that joined after the dial pass: the fixture has a dial strategy
  whose picks the test sets.
- Four tests of ADR 0051 held behaviour across `Event::Epoch` that an
  install does not have, because an install clears the links: a dial
  pending across the change, a link held across it and reaffirmed without
  spending, and a held or refused peer the next pass picks. In
  their place `a_link_of_the_epoch_before_is_not_held_in_the_new_epoch`
  holds what an install leaves of a link, and
  `a_new_epoch_forgets_the_nodes_selections` and
  `a_new_epoch_forgets_refusals_and_refunds_the_budget` are written on
  installs. That a pass remembers a pick it does not ask is held by
  `an_admitted_peer_the_dial_pass_picks_is_selected_and_stays_charged`,
  for a link held through an admission; a peer that refused was dialled
  in the same epoch and is a selection already.
  The interleaving property of ADR 0051 has one step for a new epoch, with
  the members it has and whether the node is among them, in place of the
  three steps for an epoch change, a peer leaving and a peer joining.
- With WP15 a node whose epoch has ended with nothing prepared no longer
  stays in it. `is_dropped` in `cip_epoch.rs` holds an ended epoch for
  ten epoch lengths, so that its state is still in epoch 3 at the first
  slot of epoch 7. The interleaving property's model has the phases: an
  ended epoch is held for one epoch length and the node then stops, and
  its epoch context is the epoch's while it is in one. The test that a
  prototype state ignores the engine's events covers the two new ones.
- `src/state/tests/cip_message.rs` and `epoch_context.rs` enter their
  epoch by an install. The message tests install a snapshot with no
  entries and then write the topics, retentions, node keys and links of
  each case, as before: a snapshot cannot state a topic with no retention,
  which some of those tests need. Two of them still move to a later epoch
  by writing the index, with the topics and links as they are: they hold
  what the store counts from the epoch's index, and an install would
  replace what the test wrote. The install's own effect on the message
  path has its tests in `cip_epoch.rs`.

## Consequences

- A state of the CIP profile is never a mixture of two epochs. What an
  epoch fixes is written in one function and read through the accessors of
  ADR 0062.
- The registered nodes, a topic's retention and the epoch's index, which
  the message path reads (ADR 0058), are set by the node itself. The
  refusal `NotParticipating` is reachable and tested on a state that is in
  no epoch (`the_acceptance_point_refuses_a_state_that_is_in_no_epoch`).
- A link message of the epoch before an install changes nothing after it
  and is not reported, for each of the four actions
  (`a_link_message_of_the_epoch_before_an_install_changes_nothing_after_it`).
- The known limit of ADR 0051 is closed. The members of a topic are fixed
  for the epoch and the install dials at once, so every selection of an
  epoch is made before a Request of that epoch can pass the epoch check.
  The node's links on a topic are bounded by its picks plus the cap, the
  CIP's *k* + *C*.
- Forwarding is interrupted at each boundary until the links are made
  again; the CIP does not yet guarantee otherwise. Two nodes whose clocks
  differ by a few slots are linked by the first retries
  (`a_request_for_an_epoch_not_yet_installed_is_ignored_and_succeeds_after_the_install`).
- What the reader can make a state hold is four snapshots beside the
  current one. A reader that sends more loses the earliest, which a node
  on time has installed already.
- A node that has no entry in the snapshot, or is withdrawing, is in the
  epoch and subscribes to nothing. It makes no link and accepts no
  message.
- The shell must send a tick for each slot and the inputs of each epoch
  before its first slot. Inputs that arrive late are installed when they
  arrive; an epoch whose inputs never arrive is skipped. The slot
  ticker (WP18) tells every slot when its period is shorter than a slot.
  A slot the wall clock passes over between two readings is not told,
  and the engine acts on the greatest slot it was told
  (`deviations.md`, W18-1).

### Tests

In `src/state/tests/cip_epoch.rs`, through `apply`, on states with Ed25519
keys built by `into_cip`: 32 tests from WP14. The install is tested on a
snapshot with open, restricted, ended, ending and unlisted topics and with active,
withdrawing and absent entries. Each cause for which inputs are dropped
has a test in which only that cause differs from inputs that are
installed. One property feeds any interleaving of ticks and prepared
epochs to a state and to a model: the index never decreases and is the
greatest prepared index whose first slot has come. Two states with
different clocks are run against each other. Each of the four stream
events is shown to change nothing in a CIP-profile state, in an epoch and
before the first, and each of the two new events to change nothing in a
prototype state.

The tests were run against handlers of the two events that do nothing:
28 of the 32 fail. The four that pass hold that something does not happen
(a state is in no epoch before an install, the streams bring a
CIP-profile state into none, a prototype state is in its epoch and ignores
the new events) and each fails under a change named below.

Each of the following single changes to the code was shown to fail at
least one test: any of the six clears of the install left out; the topics
not filtered to the live ones, a topic's retention or its policy not taken
from the snapshot; the registered nodes left empty, or taken from the
active entries only; a withdrawing node subscribing; the subscriptions not
intersected with the live topics; the node left out of a topic's members;
the index, the randomness, the readiness or the phase not set by the
install; the install not dialling, not scheduling its retries, or not
starting the ladder again; each of the three checks of the inputs
removed, and the two comparisons made strict or loose by one; a bound of
three or of five prepared epochs, or the greatest index let go; inputs
for a prepared index not replacing the ones kept; the smallest started
epoch installed, or the greatest whether started or not, or one whose
first slot is the current slot not installed; the prepared epochs before
the installed one kept; the clock going back; a gap of the ladder
changed, or the ladder shortened; the configured interval not read, or
zero taken as it is; a pass due at its slot made a slot late, or made at
every tick; the passes not counted; either event not ending in
`advance`; a CIP-profile state in an epoch whatever its phase; a
prototype state in no epoch; `epoch_context` always `Some`; the status
without the digest, with the slots exchanged or without the clock's slot;
each of the four stream events handled in a CIP-profile state; the slot
tick handled in a prototype state; `into_cip` leaving the state on the
streams, or keeping any one of the seven fields it clears; the dial pass
without its guard for a node in no epoch; the epoch looked at before
checks 1a and 1c of a link message, or a failure of check 1a not reported
by a node in no epoch.

Two single changes pass every test, and change nothing a test could see.
`advance` asks whether the node is in an epoch before it makes a dial
pass that is due; without the question the dial pass itself refuses, by
its own guard for a node in no epoch, and dials nothing. The question is
kept so that a node in no epoch does no work at each slot. The guard of
the dial pass is not such a change: without it, alone or together with
the question of `advance`, `an_idle_node_dials_nobody` fails. And a
prototype state that handled `EpochInputs` would drop them at the first
check, because it has no deployment; the arm that ignores them says so
without relying on it.

The first form of this record named those two and no other, while the
guard of the dial pass could be removed with every test passing: the
test of an idle node ran on a state with nobody to dial (`analysis.md`,
F127).

WP15 added 15 tests to the same file (47 in all), through `apply`: the
phases `Overrun` and `Stopped` under each cause, what a stopped node does
not do (dial, answer a link message, accept a message) and what it keeps
(subscriptions, members, readiness, the epoch it reports), the resumption
at the next install after each of the four ways of stopping, the statuses
that change nothing but the report, the tip view narrowing the current
epoch further (replacing the narrowings whole, before the review) and
ignored for unknown epochs, `PublisherRevoked` on
the receive and the publish paths before the signature is checked, a
publisher removed and listed again, the narrowings of a prepared epoch
and `epoch_status` with `overrun_slots` and the chain. One property feeds
any sequence of policy states, accumulated as the reader accumulates
them, and requires that a key may publish exactly while the snapshot
authorises it and every state so far permits it, that a refused key is
never restored within the epoch, and that the next install restores it.
Against handlers of the two events that do nothing, an `advance` without
rule 2 and a standing that does not read the narrowing, every one of the
15 fails, and so does the interleaving
property with its model of the phases.

Each of the following single changes fails at least one test:
`overrun_slots` not counted from the end slot, or the chain status not
reported; the inputs' narrowings not stored, or the install taking them
over a tip view's; `unreadable` cleared by every install; a stop on an
unreadable epoch not later than the current one, or never; the `Stop`
policy not read; the hold bound strict, or never reached; rule 2 one slot
late; `Overrun` since the current slot; a stop leaving the downstream
links, or stopping since slot zero; a tip view kept for any epoch, or
for no prepared one; `SnapshotDiverged` acted on by a stopped node, or
for any epoch; an unreadable status not running `advance`; rule 2 not
called; the narrowing not read, or read against no node keys; the
narrowings of ended epochs, or of a prepared epoch let go, kept. One
change passes every test and changes nothing a test could see: the
install not clearing `unreadable` (above).

The corrections made after the review of WP15 added three tests and two
properties (one in `src/epoch/inputs.rs`) and rewrote the tip view test,
and each of these single changes was shown to fail at least one of them:
`SnapshotDiverged` not letting a prepared epoch go; an unreadable status
letting go only the epoch it names, or none; `unreadable` overwritten by
a smaller index; rule 2 not applied after an install, or a stopped
install still sending its dial pass; a tip view replacing the current
epoch's narrowings, or folded into a prepared epoch's; `absorb` taking
the other list in place of intersecting it. The control of the
dropped-inputs tests now installs from the `Overrun` state they drop in.

## Alternatives considered

- **The shell decides and sends one "epoch starts" event.** The rule for
  which epoch a held-up node enters, and the degraded rules, would be
  outside `apply` and tested only through processes.
- **The chain tip's slot as the clock.** An epoch whose inputs are fixed
  would wait for a block, and every node would lag by its reader's delay,
  each by another amount.
- **Implement the two registry traits over the chain and send deltas at
  each boundary.** A stream of deltas cannot change membership, topics,
  randomness and budget in one step; between two deltas the state would be
  of two snapshots.
- **Install every epoch a node missed, in order.** Each install dials, and
  no peer answers a Request for an epoch it has left. The work is done for
  nothing and delays the epoch the node should be in.
- **Request the links of the next epoch before the boundary.** An acceptor
  must drop a Request whose index is not its current epoch, so this
  contradicts the CIP as written, and it needs a second set of links per
  topic.
- **Keep a link to a peer that is also picked in the next epoch.** The
  handshake binds the index; the link of the new epoch is another link.
  Keeping it would also keep an admission out of the new epoch's budget.
- **Send Terminated on every link at the boundary.** A burst from every
  node at the same slot that carries no information; the CIP requires the
  notice on shutdown only.
- **One retry, or retries at the fixed interval only.** One retry does not
  cover a clock that is two slots behind; a fixed interval that is short
  enough for the first seconds is a dial pass every few slots for the
  whole epoch.
- **Always stop when the next epoch cannot be derived.** One outage of a
  chain source at a boundary would disconnect every node that uses it.
- **Always hold.** A deployment whose parameter output is gone would keep
  its last topology without end.
