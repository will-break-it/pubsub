//! The epoch engine of the CIP profile: which dissemination epoch the node
//! is in, and the one place where it changes.
//!
//! A node of the CIP profile derives an epoch from the registries as they
//! stood at the epoch's registration cutoff, and from the epoch's
//! randomness (CIP, "The snapshot and the registration cutoff"). The chain
//! reader prepares both and hands them to the state as one value, an
//! [`EpochInputs`], some time before the epoch starts. The shell's slot
//! clock tells the state the slot, once per slot. From these two events the
//! engine decides, inside [`apply`](super::apply):
//!
//! - **Which epoch.** The inputs the reader sent are kept as *prepared*
//!   epochs. On either event the engine installs the prepared epoch with
//!   the greatest index whose first slot has come ([`advance`]). The slot
//!   is the wall clock's, so an epoch whose inputs are fixed begins on
//!   time whatever the chain does meanwhile.
//! - **What an epoch is.** Installing an epoch replaces, in one transition,
//!   everything the topology is a function of: the topics that are live in
//!   the epoch with their policies and retentions, the registered node
//!   keys, the node's own subscriptions and each subscribed topic's
//!   members ([`install_epoch`]). The links, the admissions, the refusals
//!   and the node's own selections are of the epoch that ended and go with
//!   it. Nothing is carried over and nothing is told to the peers: both
//!   ends of a link reach the boundary by the same schedule.
//! - **When to dial.** The install runs the first dial pass of the epoch.
//!   A peer whose clock is a slot behind has not installed the epoch yet
//!   and answers nothing to a request that names it, so the pass is
//!   repeated: 1, 2, 4, 8 and 16 slots apart, and then at a fixed
//!   interval.
//! - **What to do when the next epoch is not there.** At the end slot of
//!   its epoch, with nothing to install, a node keeps the epoch's topology
//!   for a bounded time (`Overrun`) and then stops (`Stopped`), or stops at
//!   once under the policy that says so. It stops at the end of its epoch
//!   whatever the policy when the chain reader says the next epoch's
//!   parameters cannot be read, and at once when the snapshot of the epoch
//!   it is in turns out to have changed ([`handle_chain_status`]). A
//!   stopped node resumes with the next epoch it installs.
//! - **Who may still publish.** A change of a topic's policy that the chain
//!   confirms after the epoch's cutoff and that leaves a publisher out
//!   revokes it at once. The chain reader sends what is left of each
//!   policy ([`handle_tip_view`]), and the state reads it for the epoch it
//!   is in ([`NodeState::publisher_standing`]).
//!
//! A state is in one of two **registry modes**. In the prototype profile
//! the mode is *streams*: membership and topics come from the two registry
//! streams and the epoch from `Event::Epoch`, as they always did, and the
//! events of this module are ignored. In the CIP profile the mode is
//! *snapshots*: everything comes from installs, and the four events of the
//! streams are ignored. A state is never fed by both: what the streams wrote
//! into a state before it entered the CIP profile is dropped as it enters
//! ([`NodeState::into_cip`]).
//!
//! A node in snapshots mode is in an epoch only while its phase says so
//! ([`EpochState::in_epoch`]). Before its first install it is in none, and
//! neither is it while stopped: it dials nobody, answers no link message
//! and accepts no message.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::{handle_heartbeat, recovery, Effect, NodeState};
use crate::chain::Slot;
use crate::crypto::PublicKey;
use crate::epoch::frozen::frozen_inputs;
use crate::epoch::{
    ChainStatus, DegradedPolicy, EpochContext, EpochIndex, EpochInputs, Narrowings,
    RegistrySnapshot, TipNarrowing, TipView,
};
use crate::peer::PeerId;
use crate::recovery::AppNotification;
use crate::topic::TopicId;
use crate::topic_registry::TopicEntry;

/// How many prepared epochs a state keeps. Beyond it the ones with the
/// smallest indexes are let go: the reader prepares the epochs ahead of the
/// node, and of more than it should hold the furthest ahead are the ones no
/// earlier value replaces.
pub(crate) const MAX_PREPARED: usize = 4;

/// The slots between one dial pass of an epoch and the next, for the first
/// retries after the install. From then on the interval is the configured
/// one ([`EpochConfig::redial_interval_slots`]).
const DIAL_RETRY_GAPS: [u64; 5] = [1, 2, 4, 8, 16];

/// Where a state's membership, topics and epoch come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistryMode {
    /// From the registry streams and `Event::Epoch`: the prototype profile.
    Streams,
    /// From the snapshot of each installed epoch: the CIP profile.
    Snapshots,
}

/// Where a node of the CIP profile stands with respect to its epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochPhase {
    /// No epoch was installed yet. The node takes no part.
    Idle,
    /// The node is in an epoch.
    Running,
    /// The node's epoch has ended and the next could not be prepared: the
    /// node keeps the topology of the epoch that ended.
    Overrun {
        /// The slot the epoch ended at.
        since: Slot,
    },
    /// The node takes no part until it can install an epoch.
    Stopped {
        /// The slot at which it stopped.
        since: Slot,
    },
}

/// The settings of the epoch engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochConfig {
    /// What the node does when its epoch has ended and the next cannot be
    /// prepared.
    pub degraded_policy: DegradedPolicy,
    /// The slots between two dial passes of an epoch, once the first
    /// retries after the install are done. Zero is read as one.
    pub redial_interval_slots: u64,
    /// For how many epoch lengths at most a node keeps the topology of an
    /// epoch that ended.
    ///
    /// A node that keeps an ended epoch while nothing reads the chain for
    /// it is told of no revocation, so this is also for how long, past
    /// the end of its epoch, it may go on with publication policies it
    /// cannot refresh.
    pub max_hold_epochs: u64,
    /// The operator's pinned checkpoint, under [`DegradedPolicy::Freeze`]
    /// only: the node installs nothing from the chain and runs frozen from
    /// the pinned epoch's snapshot from its start.
    pub pin: Option<EpochPin>,
}

/// A checkpoint the operator names: the last epoch whose snapshot is
/// trusted, and that snapshot's digest. The shell finds the snapshot by
/// its digest; the state reads the epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochPin {
    /// The pinned epoch.
    pub epoch: EpochIndex,
    /// The digest of its snapshot.
    pub snapshot: [u8; 32],
}

impl Default for EpochConfig {
    /// Hold the topology of an ended epoch, for one epoch length at most,
    /// and dial again every 30 slots.
    fn default() -> Self {
        Self {
            degraded_policy: DegradedPolicy::Hold,
            redial_interval_slots: 30,
            max_hold_epochs: 1,
            pin: None,
        }
    }
}

/// The epoch a node is in, as the engine installed it.
///
/// The epoch's randomness is the state's epoch context, the identity keys
/// of its snapshot are the state's registered nodes: neither is repeated
/// here.
#[derive(Clone, Debug)]
pub(crate) struct CurrentEpoch {
    /// Which epoch this is.
    pub(crate) index: EpochIndex,
    /// The epoch's first slot.
    pub(crate) start_slot: Slot,
    /// The slot after the epoch's last.
    pub(crate) end_slot: Slot,
    /// The registries the epoch was derived from.
    pub(crate) snapshot: Arc<RegistrySnapshot>,
}

/// The engine's own state, beside what an install writes into the fields
/// of [`NodeState`].
pub(crate) struct EpochState {
    mode: RegistryMode,
    /// The engine's settings: `Some` exactly in snapshots mode.
    config: Option<EpochConfig>,
    /// The greatest slot the slot clock has told.
    now: Slot,
    /// Whether the slot clock has told a slot yet: until it has, `now` is
    /// no slot of the clock's.
    clock_told: bool,
    phase: EpochPhase,
    current: Option<CurrentEpoch>,
    /// The epochs the reader prepared and the node has not reached, by
    /// index: every index is above the current one, and there are at most
    /// [`MAX_PREPARED`].
    prepared: BTreeMap<EpochIndex, Box<EpochInputs>>,
    /// What is left of each topic's publication policy at the chain tip in
    /// the current epoch: in force, and narrowed further by every tip view
    /// that names the epoch. A prepared epoch's are in its inputs, replaced
    /// by every tip view that names it, and held apart from these until it
    /// is installed: a frozen epoch and the chain's prepared epoch of the
    /// same index have narrowings of their own.
    in_force: Arc<Narrowings>,
    /// The slot from which the next dial pass of the epoch is due.
    next_dial: Slot,
    /// How many dial passes of the epoch were scheduled: the place in
    /// [`DIAL_RETRY_GAPS`] of the gap that follows the next one.
    dial_passes: usize,
    /// The greatest epoch the chain reader said cannot be prepared, its
    /// parameters being unreadable or its schedule inconsistent, since an
    /// install that reached it.
    unreadable: Option<EpochIndex>,
    /// What the chain reader last said of itself.
    chain: Option<ChainStatus>,
    /// The last epoch the chain gave, with the narrowings it had come to:
    /// the base of every frozen epoch. Installed in this process, or kept
    /// from before it ([`EpochState::keep_base`]).
    base: Option<EpochInputs>,
    /// Whether the installed epoch is frozen, and since when: `Some`
    /// exactly while it is.
    frozen: Option<FrozenStatus>,
}

/// What the node reports of a frozen epoch it is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrozenStatus {
    /// The first frozen epoch of this stretch.
    pub since_epoch: EpochIndex,
    /// The digest of the snapshot the frozen epochs carry.
    pub snapshot_digest: [u8; 32],
    /// Whether that snapshot is the operator's pinned checkpoint.
    pub pinned: bool,
}

/// What the node reports of its epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStatus {
    /// Where the node stands.
    pub phase: EpochPhase,
    /// The index of the epoch the node installed last, if any.
    pub index: Option<EpochIndex>,
    /// That epoch's first slot.
    pub start_slot: Option<Slot>,
    /// The slot after that epoch's last.
    pub end_slot: Option<Slot>,
    /// The digest of the snapshot that epoch was derived from, as the
    /// snapshot states it. Two nodes in the same epoch hold the same.
    pub snapshot_digest: Option<[u8; 32]>,
    /// The greatest slot the slot clock has told.
    pub now: Slot,
    /// For how many slots the node has kept the topology of an epoch that
    /// ended; `None` in every phase but [`EpochPhase::Overrun`].
    pub overrun_slots: Option<u64>,
    /// How the chain reader is doing, as it last said; `None` until it
    /// has.
    pub chain: Option<ChainStatus>,
    /// Whether the epoch the node is in is frozen; `None` if it is not.
    pub frozen: Option<FrozenStatus>,
}

/// Why a prepared epoch was not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputsRefusal {
    /// The snapshot is of another deployment than the node's.
    WrongDeployment,
    /// The epoch has no slot: it does not start before it ends.
    EmptyInterval,
    /// The node is in this epoch already, or in a later one.
    NotAhead,
    /// The operator pinned a checkpoint: nothing from the chain is
    /// installed.
    Pinned,
}

impl InputsRefusal {
    /// The cause the operator's log shows.
    const fn log_tag(self) -> &'static str {
        match self {
            Self::WrongDeployment => "wrong_deployment",
            Self::EmptyInterval => "empty_slot_interval",
            Self::NotAhead => "epoch_not_ahead",
            Self::Pinned => "pinned_checkpoint",
        }
    }
}

impl EpochState {
    /// The engine of a state fed by the registry streams: it does nothing,
    /// and the state is in the epoch its epoch context says.
    pub(super) fn streams() -> Self {
        Self::new(RegistryMode::Streams, None)
    }

    /// The engine of a state fed by snapshots, with its settings: no epoch
    /// installed, the clock at slot zero.
    pub(super) fn snapshots(config: EpochConfig) -> Self {
        Self::new(RegistryMode::Snapshots, Some(config))
    }

    fn new(mode: RegistryMode, config: Option<EpochConfig>) -> Self {
        Self {
            mode,
            config,
            now: Slot(0),
            phase: EpochPhase::Idle,
            current: None,
            prepared: BTreeMap::new(),
            in_force: Arc::default(),
            clock_told: false,
            next_dial: Slot(0),
            dial_passes: 0,
            unreadable: None,
            chain: None,
            base: None,
            frozen: None,
        }
    }

    /// Keep `base`, the inputs of an epoch the node installed from the
    /// chain before it started, as the base of frozen epochs: used only
    /// under [`DegradedPolicy::Freeze`], and only if the node has installed
    /// no later epoch from the chain since.
    pub(super) fn keep_base(&mut self, base: EpochInputs) {
        if self
            .base
            .as_ref()
            .is_none_or(|held| held.index < base.index)
        {
            self.base = Some(base);
        }
    }

    /// The operator's pin, under the policy that freezes.
    fn pin(&self) -> Option<EpochPin> {
        self.config
            .as_ref()
            .filter(|config| config.degraded_policy == DegradedPolicy::Freeze)
            .and_then(|config| config.pin)
    }

    /// Where the state's membership, topics and epoch come from.
    pub(super) fn mode(&self) -> RegistryMode {
        self.mode
    }

    /// Whether the node is in an epoch. Always so in streams mode, where
    /// the state's epoch context is the epoch. In snapshots mode only
    /// while an installed epoch runs or its topology is being kept.
    pub(super) fn in_epoch(&self) -> bool {
        match self.mode {
            RegistryMode::Streams => true,
            RegistryMode::Snapshots => {
                matches!(self.phase, EpochPhase::Running | EpochPhase::Overrun { .. })
            }
        }
    }

    /// What the node reports of its epoch.
    pub(super) fn status(&self) -> EpochStatus {
        let current = self.current.as_ref();
        EpochStatus {
            phase: self.phase,
            index: current.map(|epoch| epoch.index),
            start_slot: current.map(|epoch| epoch.start_slot),
            end_slot: current.map(|epoch| epoch.end_slot),
            snapshot_digest: current.map(|epoch| epoch.snapshot.digest),
            now: self.now,
            overrun_slots: match self.phase {
                EpochPhase::Overrun { since } => Some(self.now.0.saturating_sub(since.0)),
                EpochPhase::Idle | EpochPhase::Running | EpochPhase::Stopped { .. } => None,
            },
            chain: self.chain.clone(),
            frozen: self.frozen,
        }
    }

    /// Whether the entry of `key` is active in the snapshot of the epoch
    /// the node installed last. `false` in a state that installed none,
    /// for a key the snapshot has no entry of, and for an entry that is
    /// withdrawing.
    pub(super) fn is_active_in_snapshot(&self, key: &PublicKey) -> bool {
        self.current.as_ref().is_some_and(|epoch| {
            epoch
                .snapshot
                .nodes
                .get(key)
                .is_some_and(|record| record.active)
        })
    }

    /// Whether the entries of `own` and of `peer` are both active and list
    /// a common topic that is live, in an epoch that is prepared and not
    /// installed. `false` in a state that has none prepared.
    pub(super) fn share_a_prepared_topic(&self, own: &PublicKey, peer: &PublicKey) -> bool {
        self.prepared.values().any(|inputs| {
            let nodes = &inputs.snapshot.nodes;
            let active = |key: &PublicKey| nodes.get(key).filter(|record| record.active);
            let (Some(own), Some(peer)) = (active(own), active(peer)) else {
                return false;
            };
            let mut shared = own.topics.intersection(&peer.topics);
            shared.any(|topic| inputs.snapshot.topic_live(topic, inputs.index))
        })
    }

    /// What is left at the chain tip of the publication policy of `topic`
    /// in the epoch the node installed last; `None` if no policy state of
    /// the topic was confirmed since the epoch's cutoff, and in a state
    /// that installed no epoch.
    pub(super) fn narrowing(&self, topic: &TopicId) -> Option<&TipNarrowing> {
        self.current.as_ref()?;
        self.in_force.get(topic)
    }

    /// The epochs whose narrowings the engine holds, in ascending order:
    /// the current one's and the prepared ones'.
    #[cfg(test)]
    pub(super) fn narrowed_epochs(&self) -> impl Iterator<Item = EpochIndex> + '_ {
        self.current
            .iter()
            .map(|current| current.index)
            .chain(self.prepared.keys().copied())
    }

    /// The slots from the dial pass being scheduled to the one after it.
    fn next_dial_gap(&self) -> u64 {
        DIAL_RETRY_GAPS
            .get(self.dial_passes)
            .copied()
            .unwrap_or_else(|| {
                self.config
                    .as_ref()
                    .map_or(1, |config| config.redial_interval_slots.max(1))
            })
    }

    /// Schedule the dial pass that follows the one made at the current
    /// slot.
    fn schedule_next_dial(&mut self) {
        self.next_dial = Slot(self.now.0.saturating_add(self.next_dial_gap()));
        self.dial_passes = self.dial_passes.saturating_add(1);
    }
}

/// Transition for the slot clock's tick: the clock never goes back, and
/// whatever the new slot makes due is done ([`advance`]).
pub(super) fn handle_slot_tick(state: &mut NodeState, slot: Slot) -> Vec<Effect> {
    let engine = &mut state.epoch_state;
    engine.now = engine.now.max(slot);
    engine.clock_told = true;
    let now = engine.now;
    let mut effects = advance(state);
    effects.extend(recovery::on_tick(state, now.0));
    effects
}

/// Transition for a prepared epoch.
///
/// The value comes from the chain reader and is checked before it is kept.
/// It is dropped, and changes nothing, if its snapshot is of another
/// deployment than the node's, if the epoch has no slot (it does not start
/// before it ends), or if its index is not above that of the epoch the
/// node installed last: an epoch is installed once, and the node never
/// goes back to one. Randomness of no bytes, which is refused as well, is
/// not a value the type of the field can hold.
///
/// A value that passes is kept as a prepared epoch, in place of an earlier
/// one for the same index: the reader sends an epoch again when it has
/// rebuilt it. Its narrowings take the place of those held for the epoch,
/// a tip view's among them. Of more than [`MAX_PREPARED`] the smallest indexes are let
/// go. Then whatever is due is done ([`advance`]): an epoch whose first
/// slot has come is installed at once.
pub(super) fn handle_epoch_inputs(state: &mut NodeState, inputs: Box<EpochInputs>) -> Vec<Effect> {
    if let Some(refusal) = refuse_inputs(state, &inputs) {
        tracing::warn!(
            target: "pubsub_node::node",
            event = "epoch_inputs_dropped",
            cause = refusal.log_tag(),
            self_id = %state.self_id,
            epoch = %inputs.index,
        );
        return Vec::new();
    }
    let engine = &mut state.epoch_state;
    let (index, start_slot) = (inputs.index, inputs.start_slot);
    let digest = hex::encode(inputs.snapshot.digest);
    let replaced = engine.prepared.insert(index, inputs).is_some();
    tracing::info!(
        target: "pubsub_node::node",
        event = "epoch_prepared",
        self_id = %state.self_id,
        epoch = %index,
        start_slot = start_slot.0,
        snapshot_digest = %digest,
        replaced,
    );
    while engine.prepared.len() > MAX_PREPARED {
        if let Some((index, _)) = engine.prepared.pop_first() {
            tracing::warn!(
                target: "pubsub_node::node",
                event = "epoch_inputs_dropped",
                cause = "too_many_prepared",
                self_id = %state.self_id,
                epoch = %index,
            );
        }
    }
    advance(state)
}

/// Why `inputs` cannot be kept, if they cannot.
fn refuse_inputs(state: &NodeState, inputs: &EpochInputs) -> Option<InputsRefusal> {
    if state.profile.deployment() != Some(&inputs.snapshot.deployment) {
        return Some(InputsRefusal::WrongDeployment);
    }
    if inputs.start_slot >= inputs.end_slot {
        return Some(InputsRefusal::EmptyInterval);
    }
    let engine = &state.epoch_state;
    if engine.pin().is_some() {
        return Some(InputsRefusal::Pinned);
    }
    // A frozen epoch is replaced by the chain's inputs for its own index
    // as well as for a later one.
    let behind = engine.current.as_ref().is_some_and(|current| {
        if engine.frozen.is_some() {
            inputs.index < current.index
        } else {
            inputs.index <= current.index
        }
    });
    behind.then_some(InputsRefusal::NotAhead)
}

/// Do what is due at the current slot. The only place an epoch changes.
///
/// 1. If the first slot of a prepared epoch has come, the one of them
///    with the greatest index is installed ([`install_epoch`]), and every
///    prepared epoch before it is let go: a node that was held up enters
///    the epoch the clock says, not each one it missed. This holds in
///    every phase, so a stopped node resumes with the next epoch it can
///    install. An epoch whose end slot has come already is then under
///    rule 2 at once: the node holds it, or stops and its dial pass is
///    not sent.
/// 2. Otherwise, if the node is in an epoch whose end slot has come, it
///    cannot go on in it as before ([`overrun_or_stop`]): it keeps the
///    epoch's topology for a bounded time, or stops.
/// 3. Then, in an epoch whose next dial pass is due, the pass is made and
///    the one after it scheduled.
/// 4. Otherwise nothing.
fn advance(state: &mut NodeState) -> Vec<Effect> {
    let engine = &mut state.epoch_state;
    let now = engine.now;
    // Inputs kept while the node was in an epoch before a frozen one it
    // entered since may be of an index that epoch has passed: they are
    // let go when they are due, for the node never goes back to an index.
    let behind = |index: EpochIndex| {
        engine.current.as_ref().is_some_and(|current| {
            index < current.index || (index == current.index && engine.frozen.is_none())
        })
    };
    let due = engine
        .prepared
        .iter()
        .rev()
        .find(|(_, inputs)| inputs.start_slot <= now)
        .map(|(index, _)| *index);
    if let Some(index) = due.filter(|index| behind(*index)) {
        let ahead = engine.prepared.split_off(&index);
        let behind = std::mem::replace(&mut engine.prepared, ahead);
        let passed = engine.prepared.pop_first().map(|(index, _)| index);
        for index in behind.keys().copied().chain(passed) {
            tracing::warn!(
                target: "pubsub_node::node",
                event = "epoch_inputs_dropped",
                cause = "not_ahead",
                self_id = %state.self_id,
                epoch = %index,
            );
        }
        return advance(state);
    }
    if let Some(index) = due {
        let mut from_due = engine.prepared.split_off(&index);
        if let Some((_, inputs)) = from_due.pop_first() {
            // What is left behind the split are the epochs before the one
            // installed, which the node skips.
            let skipped = std::mem::replace(&mut engine.prepared, from_due);
            for earlier in skipped.keys() {
                tracing::info!(
                    target: "pubsub_node::node",
                    event = "epoch_inputs_dropped",
                    cause = "superseded",
                    self_id = %state.self_id,
                    epoch = %earlier,
                    installed = %index,
                );
            }
            let (Installed { notices, dials }, told) = install_epoch(state, *inputs, Origin::Chain);
            // An epoch installed after its end is under rule 2 at once:
            // stopped, it asks nobody for a link; frozen, it asks for the
            // links of the frozen epoch.
            let frozen = overrun_or_stop(state);
            let stopped = matches!(state.epoch_state.phase, EpochPhase::Stopped { .. });
            let mut effects = notices;
            if frozen.is_none() && !stopped {
                effects.extend(dials);
            }
            effects.extend(told);
            // What the install does to the node's streams the application
            // is told in either case.
            effects.extend(recovery::on_epoch_installed(state, index));
            effects.extend(frozen.unwrap_or_default());
            return effects;
        }
    }
    if let Some(effects) = overrun_or_stop(state) {
        return effects;
    }
    let engine = &mut state.epoch_state;
    if engine.in_epoch() && now >= engine.next_dial {
        engine.schedule_next_dial();
        return handle_heartbeat(state);
    }
    Vec::new()
}

/// Tells the operator, once a topic for as long as the node runs, that a
/// topic it subscribes to lists a publisher under a scheme the node has no
/// verifier for: the node drops that publisher's messages
/// ([`DropCause::SchemeNotBuilt`](super::DropCause::SchemeNotBuilt)).
fn tell_unverifiable_schemes(state: &mut NodeState) {
    for topic in &state.subscriptions {
        let Some(entry) = state.registered_topics.get(topic) else {
            continue;
        };
        let unverifiable = entry
            .listed_schemes()
            .find(|scheme| !state.verifiers.verifies(*scheme));
        if let Some(scheme) = unverifiable {
            if state.unverifiable_told.insert(topic.clone()) {
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "scheme_not_built",
                    topic = %topic,
                    scheme = scheme.name(),
                    "a publisher of the topic signs under a scheme this build cannot verify; \
                     its messages are dropped",
                );
            }
        }
    }
}

/// Whether the engine's policy is to freeze.
fn freezes(engine: &EpochState) -> bool {
    engine
        .config
        .as_ref()
        .is_some_and(|config| config.degraded_policy == DegradedPolicy::Freeze)
}

/// Where the inputs of an install come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    /// The chain reader prepared them.
    Chain,
    /// They are a frozen epoch's, derived from the base.
    Frozen {
        /// Whether the base is the operator's pinned checkpoint.
        pinned: bool,
    },
}

/// Install `inputs` ([`install_epoch_parts`]) and say what changed of the
/// node's frozen-snapshot mode. Returns what the install sends, then the
/// effects that tell: an install from the chain is kept as
/// the base of frozen epochs ([`Effect::KeepEpoch`]), and entering or
/// leaving frozen-snapshot mode is told to the application.
fn install_epoch(
    state: &mut NodeState,
    inputs: EpochInputs,
    origin: Origin,
) -> (Installed, Vec<Effect>) {
    let (index, start_slot, end_slot) = (inputs.index, inputs.start_slot, inputs.end_slot);
    let (eta, snapshot) = (inputs.eta, Arc::clone(&inputs.snapshot));
    let dials = install_epoch_parts(state, inputs, matches!(origin, Origin::Frozen { .. }));
    let engine = &mut state.epoch_state;
    let digest = snapshot.digest;
    let mut told = Vec::new();
    match origin {
        Origin::Chain => {
            let narrowings = Arc::clone(&engine.in_force);
            let base = EpochInputs {
                index,
                start_slot,
                end_slot,
                eta,
                snapshot,
                narrowings,
            };
            if engine.frozen.take().is_some() {
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "frozen_left",
                    self_id = %state.self_id,
                    epoch = %index,
                );
                told.push(Effect::Notify(AppNotification::FrozenLeft { epoch: index }));
            }
            // Only a node that may freeze has a use for its base after a
            // restart. An epoch before the base, which a reader behind the
            // others may still give a restarted node, does not replace it:
            // the base is the last epoch the chain gave, as the node's
            // peers have it.
            if engine.base.as_ref().is_none_or(|held| held.index <= index) {
                if freezes(engine) {
                    told.push(Effect::KeepEpoch(Box::new(base.clone())));
                }
                engine.base = Some(base);
            }
        }
        Origin::Frozen { pinned } => {
            let since_epoch = engine.frozen.map_or(index, |frozen| frozen.since_epoch);
            let entering = engine.frozen.is_none();
            engine.frozen = Some(FrozenStatus {
                since_epoch,
                snapshot_digest: digest,
                pinned,
            });
            if entering {
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "frozen_entered",
                    self_id = %state.self_id,
                    epoch = %index,
                    snapshot_digest = %hex::encode(digest),
                    pinned,
                );
                told.push(Effect::Notify(AppNotification::FrozenEntered {
                    epoch: index,
                    snapshot_digest: digest,
                    pinned,
                }));
            }
        }
    }
    (dials, told)
}

/// Put the node in the epoch of `inputs`. In this order:
///
/// 1. The links, the admissions granted, the refusals received and the
///    node's own selections are of the epoch that ended, and are dropped.
///    No peer is told: links are derived afresh for each epoch, and both
///    ends reach the boundary by the same schedule. From here on no link
///    of an ended epoch carries a message in either direction.
/// 2. The registered topics are the snapshot's topics that are live in
///    the epoch, each with the policy and the retention the snapshot
///    states.
/// 3. The registered nodes are the identity keys of every entry of the
///    snapshot, active or withdrawing.
/// 4. The node subscribes to the topics its own entry lists, if it has an
///    entry and the entry is active, and of those to the live ones only. A
///    node with no entry, or one that is withdrawing, subscribes to
///    nothing.
/// 5. The members of each subscribed topic are the active entries that
///    list it, the node's own among them.
/// 6. The epoch context is the epoch's index and randomness, and the node
///    is in the epoch and ready. The epoch's narrowings of the policies at
///    the chain tip are in force, and those of earlier epochs are let go.
/// 7. The dial retries are scheduled from the current slot.
/// 8. The first dial pass of the epoch is made; its requests are the
///    effects, after a `Terminated` for each link dropped in 1 if the
///    epoch has the index of the one it replaces.
fn install_epoch_parts(state: &mut NodeState, inputs: EpochInputs, frozen: bool) -> Installed {
    // Taken apart by name, so that a part added later cannot be left out.
    let EpochInputs {
        index,
        start_slot,
        end_slot,
        eta,
        snapshot,
        narrowings,
    } = inputs;

    // A node that goes over from a frozen epoch to the chain's of the
    // same index tells its peers of the links it drops: a peer checks a
    // link message by its index alone, and would hold the links on as
    // links of the epoch the node is in.
    let notices = if state
        .epoch_context()
        .is_some_and(|context| context.index == index)
    {
        super::terminations(state)
    } else {
        Vec::new()
    };
    state.upstream.clear();
    state.downstream.clear();
    state.admitted.clear();
    state.admitted_counts.clear();
    state.refused_dials.clear();
    state.selected.clear();

    state.registered_topics = snapshot
        .topics
        .iter()
        .filter(|(topic, _)| snapshot.topic_live(topic, index))
        .map(|(topic, record)| {
            let entry = TopicEntry::from_policy(record.policy.clone())
                .with_retention(record.retention)
                .with_schemes(record.schemes.clone());
            (topic.clone(), entry)
        })
        .collect();

    state.registered_nodes = Arc::new(snapshot.node_keys().cloned().collect());

    let subscriptions: BTreeSet<_> = snapshot
        .nodes
        .get(state.self_id.as_public_key())
        .filter(|own| own.active)
        .map(|own| {
            own.topics
                .iter()
                .filter(|topic| state.registered_topics.contains_key(*topic))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    state.candidates = subscriptions
        .iter()
        .map(|topic| {
            let members: BTreeSet<PeerId> =
                snapshot.members(topic).cloned().map(PeerId::new).collect();
            (topic.clone(), Arc::new(members))
        })
        .collect();
    state.subscriptions = subscriptions;
    tell_unverifiable_schemes(state);

    state.epoch = EpochContext {
        index,
        randomness: eta,
    };
    state.synced = true;
    tracing::info!(
        target: "pubsub_node::node",
        event = "epoch_installed",
        self_id = %state.self_id,
        epoch = %index,
        start_slot = start_slot.0,
        end_slot = end_slot.0,
        snapshot_digest = %hex::encode(snapshot.digest),
        topics = state.registered_topics.len(),
        subscriptions = state.subscriptions.len(),
        frozen,
    );

    let engine = &mut state.epoch_state;
    engine.current = Some(CurrentEpoch {
        index,
        start_slot,
        end_slot,
        snapshot,
    });
    // The epoch's narrowings come into force: those its inputs brought,
    // or those of a tip view that named the epoch since. The narrowings of
    // the epoch before it end here.
    engine.in_force = narrowings;
    if engine.unreadable.is_some_and(|epoch| epoch <= index) {
        engine.unreadable = None;
    }
    engine.phase = EpochPhase::Running;
    engine.dial_passes = 0;
    engine.schedule_next_dial();

    Installed {
        notices,
        dials: handle_heartbeat(state),
    }
}

/// What an install sends: the notices of the links it dropped
/// ([`install_epoch_parts`]), which go out whatever becomes of the epoch,
/// and the requests of its first dial pass.
struct Installed {
    notices: Vec<Effect>,
    dials: Vec<Effect>,
}

/// Rule 2 of [`advance`]: what a node does when the end slot of its epoch
/// has come and no next epoch could be installed.
///
/// It stops, clearing its links, if the chain reader said that a later
/// epoch than its own cannot be prepared (its parameters are unreadable or
/// its schedule inconsistent), if the policy is to stop, or if it has kept
/// the ended epoch for `max_hold_epochs` epoch lengths. Otherwise a node
/// that was running goes on in the ended epoch, under its index and with
/// its topology, and reports how long it has done so.
///
/// Under [`DegradedPolicy::Freeze`] a node that would stop for an
/// unreadable epoch or a hold that ran out installs a frozen epoch instead
/// ([`freeze`]), and so does one whose frozen epoch has ended. A node with
/// no epoch installed that holds a base, kept from before it started,
/// freezes once the hold of that base would have run out, and at once if
/// the base is the operator's pinned checkpoint. Returns the effects of a
/// frozen install, `None` if there was none.
///
/// Nothing changes before the end slot, nor for a node that is not in an
/// epoch and holds no base.
fn overrun_or_stop(state: &mut NodeState) -> Option<Vec<Effect>> {
    let engine = &mut state.epoch_state;
    let config = engine.config.as_ref()?;
    let freezes = config.degraded_policy == DegradedPolicy::Freeze;
    let now = engine.now;
    let Some(current) = engine.current.as_ref() else {
        // A node that installed nothing in this process: only a base kept
        // from before can make it freeze. Unpinned, it waits until the
        // chain is known to be away: a reader that is healthy, or has not
        // said yet, is about to give the epochs, and a node restarted
        // after a long stop does not freeze on a stale base meanwhile. A
        // chain read without fault whose tip is an epoch's length behind
        // the clock has stopped, and is away too.
        // The frozen epoch is the one the clock is in, which a node the
        // clock told no slot does not know.
        let base = engine
            .base
            .as_ref()
            .filter(|_| freezes && engine.clock_told)?;
        let epoch_slots = base.end_slot.0.saturating_sub(base.start_slot.0);
        let away = engine.chain.as_ref().is_some_and(|chain| match chain {
            ChainStatus::Healthy { horizon } => horizon.slot.0.saturating_add(epoch_slots) <= now.0,
            _ => true,
        });
        let due = engine.pin().is_some()
            || (away
                && (engine.unreadable.is_some_and(|epoch| epoch > base.index)
                    || hold_until(config, base.start_slot, base.end_slot)
                        .is_some_and(|until| now.0 >= until)));
        return due.then(|| freeze(state)).flatten();
    };
    if engine.frozen.is_some() {
        return (now >= current.end_slot && engine.in_epoch())
            .then(|| freeze(state))
            .flatten();
    }
    if !engine.in_epoch() || now < current.end_slot {
        return None;
    }
    let hold_until = hold_until(config, current.start_slot, current.end_slot);
    let cause = if engine.unreadable.is_some_and(|epoch| epoch > current.index) {
        Some("next_epoch_unreadable")
    } else if config.degraded_policy == DegradedPolicy::Stop {
        Some("stop_policy")
    } else if hold_until.is_some_and(|until| now.0 >= until) {
        Some("hold_expired")
    } else {
        None
    };
    match cause {
        Some(_) if freezes => return freeze(state),
        Some(cause) => stop(state, cause),
        None => {
            if engine.phase == EpochPhase::Running {
                let since = current.end_slot;
                engine.phase = EpochPhase::Overrun { since };
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "epoch_overrun",
                    self_id = %state.self_id,
                    epoch = %current.index,
                    end_slot = since.0,
                    hold_until,
                );
            }
        }
    }
    None
}

/// The slot from which an epoch with these slots that ended is no longer
/// kept. `None` for one that the slots cannot express, which is never
/// reached.
fn hold_until(config: &EpochConfig, start: Slot, end: Slot) -> Option<u64> {
    let length = end.0.saturating_sub(start.0);
    config
        .max_hold_epochs
        .checked_mul(length)
        .and_then(|hold| end.0.checked_add(hold))
}

/// Install the frozen epoch the clock is in, derived from the base: the
/// index the base snapshot's schedule gives the current slot, and never
/// one before the base or before an epoch the node installed. The
/// narrowings in force are carried. Returns the install's effects, and
/// the notification if the node enters frozen-snapshot mode here; `None`,
/// and the node stops, if the schedule cannot place the epoch.
fn freeze(state: &mut NodeState) -> Option<Vec<Effect>> {
    let engine = &state.epoch_state;
    let base = engine.base.as_ref()?;
    let floor = match engine.current.as_ref() {
        None => Some(base.index),
        Some(current) => current
            .index
            .checked_next()
            .map(|next| next.max(base.index)),
    };
    let at_clock = base.snapshot.schedule.epoch_at(engine.now);
    let index = floor.map(|floor| at_clock.map_or(floor, |index| index.max(floor)));
    // The narrowings the epoch the node is in came to, if it is frozen or
    // the base itself; those of a chain epoch before the base are not the
    // base's, which the node's peers carry.
    let narrowings = engine
        .current
        .as_ref()
        .filter(|current| engine.frozen.is_some() || current.index == base.index)
        .map_or_else(
            || Arc::clone(&base.narrowings),
            |_| Arc::clone(&engine.in_force),
        );
    let pinned = engine.pin().is_some();
    // From a frozen epoch the randomness goes on from its own, a step for
    // each index after it, and not again from the base.
    let from = engine
        .current
        .as_ref()
        .filter(|current| engine.frozen.is_some() && state.epoch.index == current.index)
        .map(|current| (current.index, state.epoch.randomness));
    let Some((index, inputs)) =
        index.and_then(|index| Some((index, frozen_inputs(base, from, index, narrowings)?)))
    else {
        stop(state, "frozen_epoch_unplaceable");
        return Some(Vec::new());
    };
    let (Installed { notices, dials }, told) =
        install_epoch(state, inputs, Origin::Frozen { pinned });
    let mut effects = notices;
    effects.extend(dials);
    effects.extend(told);
    effects.extend(recovery::on_epoch_installed(state, index));
    Some(effects)
}

/// Stop taking part: the links in both directions are cleared and the
/// node is in no epoch until it installs one. No peer is told: a stopped
/// node sends nothing. Unlike at an install, its peers have not reached a
/// boundary and keep their links with it until their own next install
/// (ADR 0052). What the node read from its epoch's snapshot is kept, and
/// so is the epoch it reports.
fn stop(state: &mut NodeState, cause: &'static str) {
    state.upstream.clear();
    state.downstream.clear();
    let engine = &mut state.epoch_state;
    engine.phase = EpochPhase::Stopped { since: engine.now };
    tracing::warn!(
        target: "pubsub_node::node",
        event = "epoch_stopped",
        cause,
        self_id = %state.self_id,
        epoch = ?engine.current.as_ref().map(|current| current.index.get()),
        slot = engine.now.0,
    );
}

/// Transition for the chain reader's tip view.
///
/// For the epoch the node installed last, the view narrows what the node
/// held further and never widens it: each topic's narrowing takes the
/// view's into account ([`TipNarrowing::absorb`]), and a topic the view
/// does not name keeps its own. A publisher revoked once in the epoch
/// stays revoked until the next install, whatever the reader sends later,
/// a view it rebuilt after a rollback among them. For a reader that
/// accumulates every policy state since the cutoff, as it should, this is
/// the same as taking its view.
///
/// For a prepared epoch the view takes the place of the narrowings held,
/// whole: nobody has acted on them yet, and the reader rebuilds them from
/// the epoch's cutoff. Narrowings for any other epoch are ignored and not
/// kept.
///
/// The current epoch's narrowings are in force at once: a publisher they
/// do not permit has the standing `RevokedAtTip` from here on
/// ([`NodeState::publisher_standing`]).
pub(super) fn handle_tip_view(state: &mut NodeState, view: &TipView) -> Vec<Effect> {
    let engine = &mut state.epoch_state;
    // A frozen epoch's narrowings are the base's, which the chain's of the
    // same index do not narrow; a pinned node, always frozen and refusing
    // every chain input, so takes nothing from the chain.
    let current = engine
        .current
        .as_ref()
        .filter(|_| engine.frozen.is_none())
        .map(|current| current.index);
    let mut taken = 0_usize;
    let mut narrowed = false;
    for (index, narrowings) in &view.narrowings {
        if current == Some(*index) {
            let mut held = Narrowings::clone(&engine.in_force);
            for (topic, narrowing) in narrowings.iter() {
                held.entry(topic.clone()).or_default().absorb(narrowing);
            }
            narrowed |= *engine.in_force != held;
            engine.in_force = Arc::new(held);
        } else if let Some(prepared) = engine.prepared.get_mut(index) {
            prepared.narrowings = Arc::clone(narrowings);
        } else {
            continue;
        }
        taken = taken.saturating_add(1);
    }
    tracing::debug!(
        target: "pubsub_node::node",
        event = "tip_view_taken",
        self_id = %state.self_id,
        horizon_height = view.horizon.height,
        epochs = taken,
        ignored = view.narrowings.len().saturating_sub(taken),
    );
    // The narrowings of the epoch the chain gave last go with it into
    // frozen epochs, so the base is kept again with them.
    let mut kept = Vec::new();
    if narrowed && engine.frozen.is_none() && freezes(engine) {
        if let (Some(base), Some(index)) = (engine.base.as_mut(), current) {
            if base.index == index {
                base.narrowings = Arc::clone(&engine.in_force);
                kept.push(Effect::KeepEpoch(Box::new(base.clone())));
            }
        }
    }
    // A publisher the current epoch's narrowings no longer permit has
    // lost its standing: the node stops asking for what its streams miss.
    if narrowed {
        kept.extend(recovery::on_authorisation_changed(state));
    }
    kept
}

/// Transition for the inputs of an epoch the node installed from the
/// chain before it started ([`EpochState::keep_base`]): kept as the base
/// of frozen epochs. Nothing is installed here: the node freezes on it at
/// the clock's next slot, if its hold has run out by then or it is pinned
/// ([`advance`]), so the frozen epoch is the one the clock is in, never
/// one placed by the slot the node had before the clock told it any.
pub(super) fn handle_last_chain_epoch(
    state: &mut NodeState,
    inputs: Box<EpochInputs>,
) -> Vec<Effect> {
    if let Some(cause) = refuse_kept(state, &inputs) {
        tracing::warn!(
            target: "pubsub_node::node",
            event = "epoch_inputs_dropped",
            cause,
            self_id = %state.self_id,
            epoch = %inputs.index,
        );
        return Vec::new();
    }
    state.epoch_state.keep_base(*inputs);
    Vec::new()
}

/// Why kept inputs are not taken, if they are not: they are of another
/// deployment than the node's, or their slots are not the ones their
/// snapshot's schedule gives the epoch.
fn refuse_kept(state: &NodeState, inputs: &EpochInputs) -> Option<&'static str> {
    if state.profile.deployment() != Some(&inputs.snapshot.deployment) {
        Some("wrong_deployment")
    } else if !inputs.slots_scheduled() {
        Some("slots_not_scheduled")
    } else {
        None
    }
}

/// Transition for the chain reader's status. It is kept for what the node
/// reports ([`EpochStatus::chain`]). Beyond that:
///
/// - The parameters of an epoch are unreadable, or its schedule is
///   inconsistent: the epoch cannot be prepared, and the node does not
///   hold its own epoch past its end waiting for it. It finishes the epoch
///   it is in and stops at its end; if that end has passed already, it
///   stops now ([`advance`]). The greatest epoch so named is the one
///   remembered, so a report of an earlier epoch does not undo one of a
///   later. The inputs held for the epoch named and every later one are
///   let go: the reader built them before it checked that epoch again,
///   and stops its pass at the epoch it cannot read. Inputs it sends after
///   the status are kept and installed as any, and the install forgets an
///   unreadable epoch it reaches.
/// - The snapshot of the epoch the node is in has changed: the history the
///   node's topology was derived from is not the confirmed one, and the
///   node stops at once.
/// - The snapshot of a prepared epoch has changed: its inputs were built
///   from history that is not the confirmed one, and the reader sends no
///   rebuilt inputs after the status. They are let go, with the epoch's
///   narrowings, and the node goes on in its own epoch: at its end it holds
///   it or stops as if nothing had been prepared. Inputs the reader sends
///   for the epoch later are kept as any.
/// - Anything else changes nothing: while no next epoch can be prepared
///   the node holds its epoch past the end, for a bounded time.
pub(super) fn handle_chain_status(state: &mut NodeState, status: ChainStatus) -> Vec<Effect> {
    // Kept first: what the node does at once may turn on it.
    let status = state.epoch_state.chain.insert(status).clone();
    match &status {
        ChainStatus::ParameterUnreadable { epoch }
        | ChainStatus::ScheduleInconsistent { epoch } => {
            let engine = &mut state.epoch_state;
            let epoch = *epoch;
            engine.unreadable = Some(engine.unreadable.map_or(epoch, |held| held.max(epoch)));
            let dropped = engine.prepared.split_off(&epoch);
            for index in dropped.keys() {
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "epoch_inputs_dropped",
                    cause = "next_epoch_unreadable",
                    self_id = %state.self_id,
                    epoch = %index,
                );
            }
            advance(state)
        }
        ChainStatus::SnapshotDiverged { epoch } => {
            let engine = &mut state.epoch_state;
            let current = engine.current.as_ref().map(|current| current.index);
            // A frozen epoch's snapshot is the base's, not the chain's of
            // its index: only a change to the base's own snapshot stops an
            // unpinned node, and nothing the chain says stops a pinned one.
            let diverged = match engine.frozen {
                None => current == Some(*epoch),
                Some(frozen) => {
                    !frozen.pinned
                        && engine
                            .base
                            .as_ref()
                            .is_some_and(|base| base.index == *epoch)
                }
            };
            if engine.in_epoch() && diverged {
                stop(state, "snapshot_diverged");
            } else if engine.prepared.remove(epoch).is_some() {
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "epoch_inputs_dropped",
                    cause = "snapshot_diverged",
                    self_id = %state.self_id,
                    epoch = %epoch,
                );
            }
            Vec::new()
        }
        ChainStatus::Healthy { .. }
        | ChainStatus::Unavailable { .. }
        | ChainStatus::DeepRollback { .. } => Vec::new(),
    }
}
