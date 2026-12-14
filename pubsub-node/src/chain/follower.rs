//! The follower: what turns a chain source into the inputs of epochs.
//!
//! A [`FollowerCore`] is asked to [poll](FollowerCore::step) its source
//! again and again, and each poll answers with what it found
//! ([`FollowerOutput`]): the inputs of an epoch that can now be derived,
//! the narrowing of publication policies by what the chain has confirmed
//! since, the endpoints of the registered nodes, and how the reading goes.
//! It knows nothing of the node's state and waits on nothing: whoever
//! holds it decides when to poll and where the answers go.
//!
//! For a node that is [`follower_loop`]: it polls at the follower's poll
//! interval, pushes the inputs, the views of the tip and the statuses
//! onto the node's event queue, and writes the addresses and the snapshot
//! keys into the [`AddressBook`]. It is the one part of this module that
//! waits, that knows the node's events, and that tells the operator's log
//! how the reading goes.
//!
//! # One poll
//!
//! 1. **The horizon.** The follower reads only blocks that lie the
//!    confirmation depth below the source's tip. The last such block is
//!    the horizon. Everything the node takes from the chain is read from
//!    that prefix, so nothing the follower holds is undone when the chain
//!    replaces blocks near its tip.
//! 2. **The registries at the horizon.** The transactions of the blocks
//!    confirmed since the last poll are applied to a [`RegistryIndex`]. A
//!    range is applied whole or not at all.
//! 3. **What holds at once.** The endpoints of the node entries are given
//!    when they change ([`FollowerOutput::Addresses`]). Every policy state
//!    confirmed after the cutoff of an epoch already given narrows that
//!    epoch ([`FollowerOutput::Tip`]): a revocation holds from the moment
//!    the chain confirms it (CIP, "The topic registry"). A topic left
//!    with no entry is narrowed to nobody.
//! 4. **The epochs.** For the epoch the wall clock is in and those after
//!    it, as far ahead as configured, in their order and until one cannot
//!    be prepared: the epoch's registration cutoff is computed from the
//!    parameters at the horizon; once a block after the cutoff is
//!    confirmed, the registries at the cutoff are read from a second index
//!    that is moved forward from cutoff to cutoff; the parameters there
//!    have to place the epoch at the same cutoff; and when the beacon has
//!    the epoch's randomness, the inputs are given
//!    ([`FollowerOutput::Inputs`]), once.
//!
//! A registration cutoff is final when the horizon's slot is after it: a
//! confirmed block lies beyond it, and slots do not decrease along a
//! chain, so no transaction in a slot up to the cutoff can still be
//! confirmed. The snapshot is read then and not before (CIP, "The snapshot
//! and the registration cutoff").
//!
//! # What the follower says when an epoch cannot be prepared
//!
//! Nothing, while the cause is that time has to pass: the cutoff is not
//! final, or the beacon does not have the randomness yet. Otherwise a
//! [`ChainStatus`] that names the epoch, at every poll for as long as it
//! is so:
//!
//! - [`ParameterUnreadable`](ChainStatus::ParameterUnreadable): the
//!   registries at the final cutoff give no parameters, whatever the
//!   reason ([`ViewError`]); or they make no snapshot ([`SnapshotError`]);
//!   or the parameters name a beacon this node cannot take randomness
//!   from. The same when the parameters cannot be read at the horizon, so
//!   that no cutoff can be computed: the status then names the epoch after
//!   the last one given, or epoch 0 if none was, since there is no
//!   schedule to name another by. It is given after the epochs given
//!   before a rollback were looked at again (below).
//! - [`ScheduleInconsistent`](ChainStatus::ScheduleInconsistent): the
//!   parameters at the cutoff place the epoch at another cutoff than those
//!   at the horizon; or the schedule gives the epoch no cutoff, no start
//!   or no end; or its cutoff lies before one the follower has read
//!   already.
//!
//! Either stops the node at the end of the epoch it is in. Both are
//! answers of the chain as it is confirmed, and every node that reads the
//! same chain gets the same one.
//!
//! # What the follower says when the source fails
//!
//! [`Unavailable`](ChainStatus::Unavailable), and the poll ends. Nothing
//! given before is taken back: the addresses, the snapshot keys and the
//! narrowings stand as last given. The same when a source answers with
//! something that cannot be the chain: transactions out of the chain's
//! order or outside the blocks asked for, slots that decrease. Such an
//! answer is not applied, and the next poll asks again.
//!
//! # Confirmed history that changes
//!
//! If the block at the horizon is no longer on the source's chain, or the
//! source says so itself, history deeper than the confirmation depth was
//! replaced. The follower says
//! [`DeepRollback`](ChainStatus::DeepRollback) and reads the chain again
//! from its start. Each epoch it gave before is looked at again when its
//! cutoff is final on the chain as it is now:
//!
//! - the same snapshot and randomness: the inputs are given again;
//! - another snapshot or other randomness:
//!   [`SnapshotDiverged`](ChainStatus::SnapshotDiverged), and then the
//!   inputs as they are now. A node that is in that epoch stops at once.
//!   One that has it prepared takes the new inputs in place of the old;
//! - no snapshot, with one of the statuses above: that status and
//!   `SnapshotDiverged`, at every poll.
//!
//! The inputs given again carry the epoch's narrowings on the chain as it
//! is now. A node that is in the epoch takes no inputs for it a second
//! time, and takes narrowings from a view of the tip only. So if those
//! narrowings are not the ones last given for the epoch, they are given in
//! a [`FollowerOutput::Tip`] as well, after the inputs of that poll: a
//! revocation that only the chain as it is now confirms reaches the node,
//! and a narrowing that chain does not confirm is taken back.
//!
//! That goes for the epochs the wall clock has left as well, since a node
//! may still be in one of them. Of such an epoch that has no snapshot any
//! more, `SnapshotDiverged` is said once and the epoch is let go: nothing
//! is to be prepared for it, and the epochs after it are read as by a
//! follower that never gave it.
//!
//! The parameters at the horizon may say nothing of an epoch given
//! before: a schedule is anchored at a later epoch once an announced
//! change is in force, and has no start for the epochs before its anchor.
//! That is no change to what such an epoch was derived from. It is looked
//! at again at the cutoff its snapshot was read at, where the parameters
//! have to place it as they did. A schedule that has a start for the
//! epoch and no cutoff is another matter: it does not place the epoch
//! where it was given, and the epoch is `ScheduleInconsistent` and has
//! diverged.
//!
//! While the parameters cannot be read at the horizon, there is no
//! schedule and no window of epochs. Each epoch given before is looked at
//! again all the same, at the cutoff its snapshot was read at, in its
//! order; the wall clock has left it once it is past the end the epoch was
//! given with. A node may be in such an epoch, and the chain as it is may
//! not hold it any more. No epoch that was not given is looked at.
//!
//! # What is held, and for how long
//!
//! - **Two indexes**, at the horizon and at the last cutoff read. An
//!   index holds every unspent output at the node registry whose datum
//!   decodes, entry or not, and the follower puts no bound of its own on
//!   their number: an output it left out would be one that another reader
//!   holds, and the two would make different snapshots; and a reader that
//!   stopped at a bound could be stopped by anyone who pays for that many
//!   outputs. What bounds them is what the ledger asks of whoever creates
//!   an output. A range is applied to a copy of the index, so a poll that
//!   reads transactions copies the index once, and once more when the
//!   range is fetched again.
//! - **The transactions after the last cutoff read**, with the policy
//!   states each one confirmed. Those up to it are dropped when the
//!   cutoff's registries are read, so the list does not grow with the
//!   chain's history. It does grow for as long as no cutoff can be read.
//! - **The epochs given**: the epoch the wall clock is in, those prepared
//!   ahead, and [`EPOCHS_KEPT_BEHIND`] before them. For each, its
//!   snapshot, its randomness and its narrowings. The oldest is let go
//!   when there are more.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::address_book::AddressBook;
use super::datum::{BeaconSource, Endpoint, ParametersDatum};
use super::index::{
    Applied, DeploymentConfig, RegistryIndex, RegistryRules, RegistryView, ViewError,
};
use super::snapshot::{
    build_snapshot, publication_policy, publisher_schemes, NarrowingAccumulator, SnapshotError,
};
use super::source::{ChainError, ChainSource};
use super::types::{BlockRef, ChainTx, NetworkKind, Slot};
use crate::crypto::ed25519::parse_public_key;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::PublicKey;
use crate::epoch::{
    beacon_for, check_cutoff_margin, cutoff_slot, max_cutoff_lead, Beacon, BeaconError,
    BeaconValue, ChainStatus, EpochIndex, EpochInputs, EpochRandomness, EpochSchedule,
    LedgerNonceSource, Narrowings, RegistrySnapshot, ScheduleError, SlotClock, TipView, WallClock,
};
use crate::event::{Event, EventQueue};
use crate::profile::DeploymentId;
use crate::topic::TopicId;
use crate::topic_registry::PublicationPolicy;

/// How many epochs before the one the wall clock is in the follower goes
/// on following: their narrowings are still given and their snapshots'
/// keys still count as keys in use.
///
/// A node that cannot prepare the next epoch keeps the one that ended for
/// a while, and a revocation has to reach it there. When no later epoch
/// was given, that epoch is the last one given, which is never the one
/// let go: it is followed for as long as no later one is given. So this
/// count does not bound how long a node may keep an ended epoch.
///
/// An epoch that is followed is narrowed by a poll that reads the chain,
/// and by no other. While the source cannot be asked no revocation is
/// given for any epoch, and what bounds the time a node then goes on
/// without one is its own setting of how long it keeps an ended epoch.
pub const EPOCHS_KEPT_BEHIND: u64 = 4;

/// How often one range of blocks is fetched at most: once, and once more
/// if what was read names credentials that were not watched.
const FETCHES_OF_ONE_RANGE: usize = 2;

/// How many horizons of earlier polls the follower remembers, to tell a
/// source behind its horizon that agrees with what was read from one
/// whose history changed.
const HORIZONS_REMEMBERED: usize = 64;

/// How a follower reads the chain.
#[derive(Clone, Debug)]
pub struct FollowerConfig {
    /// The deployment to follow.
    pub deployment: DeploymentConfig,
    /// How many blocks below the source's tip a block has to lie to be
    /// read. 0 on a devnet, whose chain never replaces a block.
    pub confirmation_depth: u64,
    /// How long whoever drives the follower waits between two polls:
    /// [`follower_loop`] reads it, the follower itself does not.
    pub poll_interval: Duration,
    /// How many epochs after the one the wall clock is in are prepared.
    pub prepare_ahead: u64,
}

/// One thing a poll found. See the [module documentation](self).
#[derive(Clone, Debug)]
pub enum FollowerOutput {
    /// The inputs of an epoch.
    Inputs(Box<EpochInputs>),
    /// The narrowings of the epochs given, after a policy state that
    /// changed one of them was confirmed, or after an epoch was given
    /// again with other narrowings than were last given for it.
    Tip(Box<TipView>),
    /// How the reading goes.
    Status(ChainStatus),
    /// The endpoints of every node entry at the horizon, by identity key:
    /// active and withdrawing entries alike, and an entry that lists no
    /// endpoint with none. Given when they differ from those given last.
    ///
    /// An entry whose identity is not a key the node accepts is left out:
    /// no session can be authenticated to it.
    Addresses(BTreeMap<PublicKey, Vec<Endpoint>>),
    /// The node keys of the snapshots of the epochs the follower follows.
    /// Given before the inputs that change them, so that whoever asks
    /// knows a snapshot's keys by the time the node can act on it.
    SnapshotKeys(Arc<BTreeSet<PublicKey>>),
    /// The deployment's parameters break a rule of its beacon, or name
    /// a ledger the source's network is not ([`deployment_refusal`]); the
    /// reason. The follower follows the deployment no further, and the
    /// node is not to take part in it. Given once, last.
    Refused(String),
}

/// What makes the snapshot of the registries at a cutoff:
/// [`build_snapshot`].
type BuildSnapshot =
    fn(&RegistryView, DeploymentId, Slot) -> Result<RegistrySnapshot, SnapshotError>;

/// How many windows of one width the source answers in a row before the
/// reader asks for windows twice as wide.
const WIDEN_AFTER: u32 = 4;

/// Reads one deployment from a chain source, poll by poll. See the
/// [module documentation](self).
pub struct FollowerCore {
    config: FollowerConfig,
    deployment: DeploymentId,
    rules: Arc<dyn RegistryRules>,
    /// [`build_snapshot`]. It is held as a value so that a test can put a
    /// function that makes no snapshot in its place: `build_snapshot`
    /// fails only for a schedule that no datum that decodes states and for
    /// more entries than a digest can count, and no chain of a test has
    /// either.
    build_snapshot: BuildSnapshot,
    nonces: Option<SharedNonces>,
    /// The beacon, with the descriptor it was built for.
    beacon: Option<(BeaconSource, Box<dyn Beacon>)>,
    /// The last confirmed block read. `None` before the first poll and
    /// while the chain is read again from its start.
    horizon: Option<BlockRef>,
    /// The horizons of the polls since the chain was last read from its
    /// start, oldest first, [`HORIZONS_REMEMBERED`] at most.
    horizons: VecDeque<BlockRef>,
    /// How many blocks one range of transactions spans at most, and how
    /// many windows of that width the source has answered in a row: `None`
    /// until the source refused a range as too large. The width halves at
    /// each refusal and doubles after [`WIDEN_AFTER`] answers in a row, so
    /// that a stretch of the chain dense with registrations does not keep
    /// the reader at narrow windows over the sparse stretches after it,
    /// while a source that refuses a width is asked for it again at most
    /// once in that many answers.
    window: Option<(u64, u32)>,
    /// The beacon, the cutoff margin and the least notice of the
    /// parameters last found to keep the rules of the beacon.
    checked: Option<(BeaconSource, u64, u64)>,
    /// Whether the deployment was refused: nothing is asked any more.
    refused: bool,
    /// The registries at the horizon.
    index: RegistryIndex,
    /// The parameters at the horizon.
    parameters: Result<ParametersDatum, ViewError>,
    cursor: Cursor,
    /// The transactions read that the cursor has not applied: those in a
    /// slot after the cutoff it stands at, in the chain's order.
    pending: VecDeque<Ingested>,
    /// The epochs whose inputs were given.
    epochs: BTreeMap<EpochIndex, Followed>,
    /// The greatest epoch whose inputs were ever given. It stays when that
    /// epoch is let go.
    last_given: Option<EpochIndex>,
    /// The addresses as last given.
    addresses: BTreeMap<PublicKey, Vec<Endpoint>>,
    /// The snapshot keys as last given.
    snapshot_keys: Arc<BTreeSet<PublicKey>>,
}

/// The registries at a registration cutoff: a second index, which is only
/// ever moved forward.
struct Cursor {
    index: RegistryIndex,
    /// The cutoff the index stands at: it has applied every transaction
    /// read in a slot up to it.
    slot: Option<Slot>,
    /// The greatest epoch the index was moved for.
    epoch: Option<EpochIndex>,
    /// What was read at `slot`, once it has been.
    read: Option<AtCutoff>,
}

/// What the registries at a cutoff give for every epoch with that cutoff.
#[derive(Clone)]
struct AtCutoff {
    beacon: BeaconSource,
    cutoff_margin: u64,
    snapshot: Arc<RegistrySnapshot>,
}

/// A transaction read, with the policy states it confirmed.
struct Ingested {
    tx: ChainTx,
    observed: Vec<Observed>,
}

/// One policy state a transaction confirmed: the topic, its policy, and
/// the scheme of each listed publisher that is not Ed25519.
type Observed = (
    TopicId,
    PublicationPolicy,
    BTreeMap<PublicKey, SignatureScheme>,
);

/// An epoch whose inputs were given.
struct Followed {
    /// The snapshot and the randomness as last given.
    snapshot: Arc<RegistrySnapshot>,
    eta: EpochRandomness,
    /// The narrowings as last given, with the inputs or in a view of the
    /// tip. They are kept while the chain is read again from its start: a
    /// node that is in the epoch holds these, and takes others only from a
    /// view of the tip.
    given: Arc<Narrowings>,
    /// What narrows the epoch on the chain as read. `None` from the moment
    /// the chain is read again from its start until the epoch has been
    /// looked at again.
    live: Option<NarrowingAccumulator>,
}

/// What a poll needs of the horizon to prepare epochs.
struct Pass {
    /// The parameters at the horizon and their schedule, if they can be
    /// read.
    placing: Option<(ParametersDatum, EpochSchedule)>,
    horizon: BlockRef,
    wall_slot: Slot,
}

/// What looking at one epoch came to.
enum Looked {
    /// Its inputs are given, now or before, or the node is past it.
    Done,
    /// Time has to pass: its cutoff is not final, or the beacon does not
    /// have its randomness yet. The same holds for every later epoch.
    Waiting,
    /// It cannot be prepared from the chain as it is.
    Refused(ChainStatus),
}

/// What reading an epoch at its final cutoff gave.
enum Read {
    Ready(Ready),
    /// The beacon does not have the randomness yet.
    NotYet,
    /// The epoch cannot be prepared from the chain as it is.
    Refused(ChainStatus),
}

struct Ready {
    start_slot: Slot,
    end_slot: Slot,
    eta: EpochRandomness,
    snapshot: Arc<RegistrySnapshot>,
}

/// What ends a poll before its end.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Interrupted {
    /// The source did not answer, or not with the chain.
    Unavailable(String),
    /// The source says that history it gave as confirmed is no longer on
    /// its chain, from this height.
    RolledBack(u64),
    /// The source does not answer a range of transactions this wide at
    /// once ([`ChainError::RangeTooLarge`]); what it said of it.
    TooLarge(String),
}

impl From<ChainError> for Interrupted {
    fn from(error: ChainError) -> Self {
        match error {
            ChainError::DeepRollback { height } => Self::RolledBack(height),
            too_large @ ChainError::RangeTooLarge { .. } => Self::TooLarge(too_large.to_string()),
            other => Self::Unavailable(other.to_string()),
        }
    }
}

/// What a source behind the blocks already read is.
fn behind() -> Interrupted {
    Interrupted::Unavailable("the source is behind the blocks already read".to_owned())
}

/// The block at `height`, which the follower is about to take as
/// confirmed above the block at `after` in slot `floor`: the source
/// has to give the height asked for, in a slot not before `floor`.
fn confirmed_block(
    source: &mut dyn ChainSource,
    height: u64,
    after: u64,
    floor: Slot,
) -> Result<BlockRef, Interrupted> {
    let block = source.block_at(height)?;
    if block.height != height {
        return Err(malformed(format!(
            "asked for the block at height {height} and given one at height {}",
            block.height
        )));
    }
    if block.slot < floor {
        return Err(malformed(format!(
            "the block at height {height} is in slot {}, before slot {} of the block at height {after}",
            block.slot.0, floor.0
        )));
    }
    Ok(block)
}

/// Why a deployment with `parameters` is not one a node on `network`
/// takes part in, if it is not (DESIGN 10.3; appendix B, R-B3):
///
/// - the deterministic beacon off a devnet;
/// - a cutoff margin below the floor of the beacon
///   ([`check_cutoff_margin`]);
/// - a least notice below the longest lead of a cutoff
///   ([`max_cutoff_lead`]): a change announced with that notice could
///   fall after the cutoff of an epoch it changes.
///
/// Whether the descriptor of a ledger beacon is the network's is the
/// source's to say ([`ChainSource::beacon_mismatch`]).
#[must_use]
pub fn deployment_refusal(parameters: &ParametersDatum, network: NetworkKind) -> Option<String> {
    let beacon = &parameters.beacon;
    if matches!(beacon, BeaconSource::Deterministic { .. }) && network != NetworkKind::Devnet {
        return Some(BeaconError::TestBeaconOffDevnet.to_string());
    }
    if let Err(error) = check_cutoff_margin(beacon, parameters.cutoff_margin) {
        return Some(error.to_string());
    }
    let lead = max_cutoff_lead(beacon, parameters.cutoff_margin);
    (parameters.min_notice < lead).then(|| {
        format!(
            "the least notice of {} slots is below the longest lead of a registration cutoff \
             before its epoch, {lead} slots",
            parameters.min_notice
        )
    })
}

/// An answer of the source that cannot be the chain.
fn malformed(what: String) -> Interrupted {
    ChainError::Malformed(what).into()
}

/// The one nonce source of a follower, which outlives the beacon built
/// over it: a deployment read again after a rollback may name another
/// beacon.
#[derive(Clone)]
struct SharedNonces(Arc<Mutex<Box<dyn LedgerNonceSource>>>);

impl LedgerNonceSource for SharedNonces {
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError> {
        // The lock is never held across a panic of this crate's own; a
        // source that panicked is asked again.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ledger_epoch_nonce(ledger_epoch)
    }
}

impl Cursor {
    fn new(config: &FollowerConfig, rules: &Arc<dyn RegistryRules>) -> Self {
        Self {
            index: RegistryIndex::new(config.deployment.clone(), Arc::clone(rules)),
            slot: None,
            epoch: None,
            read: None,
        }
    }
}

impl FollowerCore {
    /// A follower of the deployment `config` names that has read nothing.
    ///
    /// `rules` are the checks of an entry ([`CipRules`](super::CipRules)
    /// for a node). `nonces` is where the ledger epoch nonces are read if
    /// the deployment's beacon is the ledger's; a deployment with that
    /// beacon and no such source has no epoch.
    #[must_use]
    pub fn new(
        config: FollowerConfig,
        rules: Arc<dyn RegistryRules>,
        nonces: Option<Box<dyn LedgerNonceSource>>,
    ) -> Self {
        Self {
            deployment: DeploymentId::from_script_hash(config.deployment.parameter_script),
            build_snapshot,
            nonces: nonces.map(|nonces| SharedNonces(Arc::new(Mutex::new(nonces)))),
            beacon: None,
            horizon: None,
            horizons: VecDeque::new(),
            window: None,
            checked: None,
            refused: false,
            index: RegistryIndex::new(config.deployment.clone(), Arc::clone(&rules)),
            parameters: Err(ViewError::ParameterAbsent),
            cursor: Cursor::new(&config, &rules),
            pending: VecDeque::new(),
            epochs: BTreeMap::new(),
            last_given: None,
            addresses: BTreeMap::new(),
            snapshot_keys: Arc::default(),
            config,
            rules,
        }
    }

    /// One poll of `source`, at a moment when the wall clock reads
    /// `wall_slot`. Returns what it found, in the order in which it is to
    /// be acted on.
    ///
    /// The call asks the source its questions and returns: it does not
    /// wait and keeps no time of its own.
    pub fn step(&mut self, source: &mut dyn ChainSource, wall_slot: Slot) -> Vec<FollowerOutput> {
        let mut out = Vec::new();
        if self.refused {
            return out;
        }
        match self.poll(source, wall_slot, &mut out) {
            Ok(()) => {}
            Err(Interrupted::Unavailable(reason) | Interrupted::TooLarge(reason)) => {
                out.push(FollowerOutput::Status(ChainStatus::Unavailable { reason }));
            }
            Err(Interrupted::RolledBack(height)) => {
                self.forget();
                out.push(FollowerOutput::Status(ChainStatus::DeepRollback { height }));
            }
        }
        out
    }

    /// The registries at the horizon, as the follower holds them: for a
    /// view of how many outputs it read as nothing
    /// ([`RegistryIndex::unread`]) and how many node outputs it holds
    /// ([`RegistryIndex::node_outputs`]).
    #[must_use]
    pub fn registries(&self) -> &RegistryIndex {
        &self.index
    }

    fn poll(
        &mut self,
        source: &mut dyn ChainSource,
        wall_slot: Slot,
        out: &mut Vec<FollowerOutput>,
    ) -> Result<(), Interrupted> {
        let tip = source.tip()?;
        let target = tip.height.saturating_sub(self.config.confirmation_depth);

        if let Some(read) = self.horizon {
            // A source behind what was read is measured by the latest
            // horizon it has reached: one that agrees with it lags, and
            // says nothing of the blocks above. One that it has not
            // reached says nothing either; whatever took the place of the
            // blocks read is found once the chain is as long again.
            let measure = if tip.height < read.height {
                let Some(reached) = self
                    .horizons
                    .iter()
                    .rev()
                    .find(|seen| seen.height <= tip.height)
                    .copied()
                else {
                    return Err(behind());
                };
                reached
            } else {
                read
            };
            if source.block_at(measure.height)?.hash != measure.hash {
                self.forget();
                out.push(FollowerOutput::Status(ChainStatus::DeepRollback {
                    height: read.height,
                }));
            } else if measure != read {
                return Err(behind());
            }
        }

        let horizon = self.ingest(source, target, out)?;
        if self.horizons.back() != Some(&horizon) {
            if self.horizons.len() == HORIZONS_REMEMBERED {
                self.horizons.pop_front();
            }
            self.horizons.push_back(horizon);
        }
        if let Some(reason) = self.check_deployment(source)? {
            self.refused = true;
            out.push(FollowerOutput::Refused(reason));
            return Ok(());
        }
        out.push(FollowerOutput::Status(ChainStatus::Healthy { horizon }));
        self.give_tip_view(horizon, out);
        let prepared = self.prepare(source, wall_slot, horizon, out);
        // An epoch given again after the chain was read from its start may
        // have other narrowings than were last given for it. A node that
        // is in the epoch takes no inputs for it, so they are given in a
        // view of the tip, after the inputs and whatever ended the pass.
        self.give_tip_view(horizon, out);
        prepared
    }

    /// Checks the parameters at the horizon against the rules of their
    /// beacon and the source's network, when they are not those last
    /// found to keep them. `Some` is why the deployment is refused.
    fn check_deployment(
        &mut self,
        source: &mut dyn ChainSource,
    ) -> Result<Option<String>, Interrupted> {
        let Ok(parameters) = &self.parameters else {
            return Ok(None);
        };
        let key = (
            parameters.beacon.clone(),
            parameters.cutoff_margin,
            parameters.min_notice,
        );
        if self.checked.as_ref() == Some(&key) {
            return Ok(None);
        }
        let refusal = match deployment_refusal(parameters, source.network()) {
            Some(reason) => Some(reason),
            None => source
                .beacon_mismatch(&parameters.beacon)?
                .map(|detail| BeaconError::DescriptorMismatch(detail).to_string()),
        };
        if refusal.is_none() {
            self.checked = Some(key);
        }
        Ok(refusal)
    }

    /// Forgets everything read from the chain, to read it again from its
    /// start. What was given stays as the measure of what is read then:
    /// the epochs with their snapshots, randomness and narrowings, the
    /// addresses and the snapshot keys. The beacon stays too, with the
    /// nonces it has read.
    fn forget(&mut self) {
        self.horizon = None;
        self.horizons.clear();
        self.index = RegistryIndex::new(self.config.deployment.clone(), Arc::clone(&self.rules));
        self.parameters = Err(ViewError::ParameterAbsent);
        self.cursor = Cursor::new(&self.config, &self.rules);
        self.pending.clear();
        for followed in self.epochs.values_mut() {
            followed.live = None;
        }
    }

    /// Reads the blocks confirmed since the last poll, up to the one at
    /// `target`, and returns the horizon.
    fn ingest(
        &mut self,
        source: &mut dyn ChainSource,
        target: u64,
        out: &mut Vec<FollowerOutput>,
    ) -> Result<BlockRef, Interrupted> {
        let (after, floor) = match self.horizon {
            // Nothing new is confirmed. The tip may also have gone back
            // within the confirmation depth: what was read stands.
            Some(read) if target <= read.height => return Ok(read),
            Some(read) => (read.height, read.slot),
            None => (0, Slot(0)),
        };
        // The range is read in windows of heights: as one, until the
        // source refuses a range as too large, and from then in windows
        // that halve at each refusal down to one block, and widen again
        // after a run of answers. The horizon moves
        // with each window read, so what was read stays read whatever the
        // next window meets.
        let mut took_in = false;
        let read = self.ingest_windows(source, (after, floor), target, &mut took_in);
        // A read that met a deep rollback is thrown away whole: what it
        // took in is not handed on.
        if took_in && !matches!(read, Err(Interrupted::RolledBack(_))) {
            self.take_view(out);
        }
        read
    }

    /// [`ingest`](Self::ingest), window by window, from the block at the
    /// height `after.0` in the slot `after.1`; `took_in` says whether a
    /// window held a transaction for the index.
    fn ingest_windows(
        &mut self,
        source: &mut dyn ChainSource,
        (after, floor): (u64, Slot),
        target: u64,
        took_in: &mut bool,
    ) -> Result<BlockRef, Interrupted> {
        let mut from = after;
        let mut floor = floor;
        loop {
            let width = self
                .window
                .map_or(target - from, |(window, _)| window.min(target - from));
            let upto = from + width;
            let block = confirmed_block(source, upto, from, floor)?;
            if upto > from {
                let fetched = self.fetch(source, from, upto, floor, block.slot);
                // The source may have switched forks since the horizon was
                // looked at, or since the window's last block was: the
                // window is taken only if both ends are still the blocks
                // they were, and otherwise the chain is read again.
                if fetched.is_ok() {
                    let below = self.horizon.filter(|read| read.height == from);
                    let moved = source.block_at(upto)?.hash != block.hash
                        || match below {
                            Some(read) => source.block_at(read.height)?.hash != read.hash,
                            None => false,
                        };
                    if moved {
                        return Err(Interrupted::RolledBack(from));
                    }
                }
                match fetched {
                    Ok(Some((index, ingested))) => {
                        self.index = index;
                        self.take_in(ingested);
                        *took_in = true;
                    }
                    Ok(None) => {}
                    Err(Interrupted::TooLarge(_)) if width > 1 => {
                        self.window = Some((width / 2, 0));
                        continue;
                    }
                    Err(error) => {
                        // A refusal of one block ends the run as well.
                        if matches!(error, Interrupted::TooLarge(_)) {
                            self.window = Some((1, 0));
                        }
                        return Err(error);
                    }
                }
                self.window = self.window.map(|(window, answered)| {
                    // A window cut short by the target says nothing of
                    // whether a wider one would be answered.
                    let answered = if width == window {
                        answered + 1
                    } else {
                        answered
                    };
                    if answered >= WIDEN_AFTER {
                        (window.saturating_mul(2), 0)
                    } else {
                        (window, answered)
                    }
                });
            }
            self.horizon = Some(block);
            if upto == target {
                return Ok(block);
            }
            from = upto;
            floor = block.slot;
        }
    }

    /// Fetches the transactions of the blocks above `after` up to `upto`
    /// and applies them to a copy of the index, which it returns with
    /// them: `None` if those blocks hold no transaction for the index. The
    /// follower's own index is left as it is.
    ///
    /// The index has to be given every output at a credential it watches
    /// once a transaction is applied, and the transaction that creates the
    /// first parameter output adds the two registries to those. A source
    /// that was asked for the parameter script alone left the registries'
    /// outputs out. So if the copy watches other credentials than were
    /// asked for, it is dropped and the range fetched again for those. The
    /// registries of an index do not change afterwards, so a second fetch
    /// settles it; a source whose second answer does not is not followed.
    fn fetch(
        &self,
        source: &mut dyn ChainSource,
        after: u64,
        upto: u64,
        floor: Slot,
        ceiling: Slot,
    ) -> Result<Option<(RegistryIndex, Vec<Ingested>)>, Interrupted> {
        let mut watched = self.index.watched();
        for _ in 0..FETCHES_OF_ONE_RANGE {
            let txs = source.transactions(&watched, after, upto)?;
            check_range(&txs, after, upto, floor, ceiling)?;
            // Copied when the first transaction is applied.
            let mut index = Cow::Borrowed(&self.index);
            let mut ingested = Vec::with_capacity(txs.len());
            for tx in txs {
                let applied = index
                    .to_mut()
                    .apply(&tx)
                    .map_err(|out_of_order| malformed(out_of_order.to_string()))?;
                ingested.push(Ingested {
                    observed: observed(applied),
                    tx,
                });
            }
            let now = index.watched();
            if now == watched {
                return Ok(match index {
                    Cow::Borrowed(_) => None,
                    Cow::Owned(index) => Some((index, ingested)),
                });
            }
            watched = now;
        }
        Err(malformed(format!(
            "two answers for the blocks after {after} up to {upto} name different registries"
        )))
    }

    /// Takes transactions that were applied to the index into everything
    /// else the follower holds.
    fn take_in(&mut self, ingested: Vec<Ingested>) {
        // Every transaction read from here on lies after the cutoff of
        // every epoch given: an epoch is given only once the horizon's slot
        // is after its cutoff, and no transaction is taken in a slot before
        // the horizon's.
        for followed in self.epochs.values_mut() {
            if let Some(live) = &mut followed.live {
                for (topic, policy, schemes) in ingested.iter().flat_map(|read| &read.observed) {
                    live.observe_stated(topic, policy, schemes);
                }
            }
        }
        self.pending.extend(ingested);
    }

    /// Takes the registries at the horizon as they are now: the addresses,
    /// if they changed, and the parameters.
    fn take_view(&mut self, out: &mut Vec<FollowerOutput>) {
        match self.index.view() {
            Ok(view) => {
                let addresses = addresses(&view);
                if addresses != self.addresses {
                    self.addresses.clone_from(&addresses);
                    out.push(FollowerOutput::Addresses(addresses));
                }
                self.parameters = Ok(view.parameters);
            }
            // The addresses stay as last given: with no parameters there
            // is no saying which outputs are entries.
            Err(error) => self.parameters = Err(error),
        }
    }

    /// Gives the narrowings of every epoch followed, if those of one of
    /// them are not as last given. An epoch that has not been looked at
    /// again since the chain was last read from its start is left out:
    /// what narrows it on the chain as it is has not been read.
    fn give_tip_view(&mut self, horizon: BlockRef, out: &mut Vec<FollowerOutput>) {
        let mut changed = false;
        let mut narrowings = Vec::new();
        for (epoch, followed) in &mut self.epochs {
            let Some(live) = &mut followed.live else {
                continue;
            };
            let current = live.current();
            // An accumulator that observed nothing hands out the map it
            // handed out before.
            if !Arc::ptr_eq(&current, &followed.given) && *current != *followed.given {
                changed = true;
                followed.given = Arc::clone(&current);
            }
            narrowings.push((*epoch, current));
        }
        if changed {
            out.push(FollowerOutput::Tip(Box::new(TipView {
                horizon,
                narrowings,
            })));
        }
    }

    /// Prepares the epochs the wall clock asks for, in their order, until
    /// one cannot be prepared.
    fn prepare(
        &mut self,
        source: &mut dyn ChainSource,
        wall_slot: Slot,
        horizon: BlockRef,
        out: &mut Vec<FollowerOutput>,
    ) -> Result<(), Interrupted> {
        let placing = self.parameters.as_ref().ok().and_then(|parameters| {
            let schedule = EpochSchedule::from_parameters(parameters).ok()?;
            Some((parameters.clone(), schedule))
        });
        let window = placing
            .as_ref()
            .and_then(|(_, schedule)| window(schedule, wall_slot, self.config.prepare_ahead));
        // The epochs given before a rollback that are looked at again
        // before those of the window, each with whether the wall clock has
        // left it: nothing is prepared for one it has left. With a
        // schedule at the horizon these are the epochs before the window.
        // With none there is no window, and each epoch given before is
        // looked at where its snapshot was read; the wall clock has left
        // it once it is past the end the epoch was given with.
        let again: Vec<(EpochIndex, bool)> = self
            .epochs
            .iter()
            .filter(|(_, followed)| followed.live.is_none())
            .filter_map(|(epoch, followed)| {
                if placing.is_some() {
                    window
                        .is_none_or(|(first, _)| *epoch < first)
                        .then_some((*epoch, true))
                } else {
                    let left = followed
                        .snapshot
                        .schedule
                        .end_slot(*epoch)
                        .is_ok_and(|end| end <= wall_slot);
                    Some((*epoch, left))
                }
            })
            .collect();
        let ahead = window
            .into_iter()
            .flat_map(|(first, last)| first.get()..=last.get())
            .map(|epoch| (EpochIndex::new(epoch), false));
        let unplaced = placing.is_none();
        let pass = Pass {
            placing,
            horizon,
            wall_slot,
        };
        let mut let_go = false;
        let mut ended = Ok(());
        let mut refused = false;
        for (epoch, left) in again.into_iter().chain(ahead) {
            let status = match self.look_at(source, &pass, epoch, out) {
                Ok(Looked::Done) => continue,
                Ok(Looked::Waiting) => break,
                Ok(Looked::Refused(status)) => status,
                Err(interrupted) => {
                    ended = Err(interrupted);
                    break;
                }
            };
            let diverged = FollowerOutput::Status(ChainStatus::SnapshotDiverged { epoch });
            if left {
                // The chain does not hold what was given for the epoch,
                // and the epoch is over: that is said once, and the epochs
                // after it are read as by a follower that never gave it.
                self.epochs.remove(&epoch);
                let_go = true;
                out.push(diverged);
                continue;
            }
            out.push(FollowerOutput::Status(status));
            if self.epochs.contains_key(&epoch) {
                // What was given for the epoch is not what the chain holds
                // now: it holds nothing the epoch is derived from.
                out.push(diverged);
            }
            refused = true;
            break;
        }
        if unplaced && ended.is_ok() && !refused {
            // No parameters, no schedule: no cutoff can be computed for an
            // epoch not given before, and the epoch that cannot be
            // prepared has no number of its own.
            let epoch = self
                .last_given
                .map_or(EpochIndex::ZERO, |last| last.checked_next().unwrap_or(last));
            out.push(FollowerOutput::Status(ChainStatus::ParameterUnreadable {
                epoch,
            }));
        }
        if let_go {
            // An epoch that was let go may have taken keys with it. The
            // keys are given after the epochs ahead were looked at, so
            // that a key of one of their snapshots is not taken back in
            // between, and also when the source ended the pass.
            self.give_snapshot_keys(out);
        }
        ended
    }

    /// Looks at one epoch: gives its inputs if they can be derived now and
    /// were not given, or not since the chain was last read from its
    /// start.
    fn look_at(
        &mut self,
        source: &mut dyn ChainSource,
        pass: &Pass,
        epoch: EpochIndex,
        out: &mut Vec<FollowerOutput>,
    ) -> Result<Looked, Interrupted> {
        let mut read_at = None;
        match self.epochs.get(&epoch) {
            Some(followed) if followed.live.is_some() => return Ok(Looked::Done),
            Some(followed) => read_at = Some(followed.snapshot.cutoff),
            None => {
                // The follower has read or given a later epoch: the clock
                // it is told has gone back, and the node is past this one.
                // The registries at its cutoff are no longer held.
                let passed = self
                    .cursor
                    .epoch
                    .max(self.epochs.keys().next_back().copied());
                if passed.is_some_and(|later| epoch < later) {
                    return Ok(Looked::Done);
                }
            }
        }

        let placed = pass.placing.as_ref().map(|(parameters, schedule)| {
            cutoff_slot(
                schedule,
                &parameters.beacon,
                parameters.cutoff_margin,
                epoch,
            )
        });
        let cutoff = match (placed, read_at) {
            (Some(Ok(cutoff)), _) => cutoff,
            // The schedule at the horizon is anchored at a later epoch
            // and says nothing of this one, which was given before; or
            // there are no parameters at the horizon to say anything of
            // it. Neither is a change to what the epoch was derived from.
            // The registries are read where its snapshot was read, and
            // have to place the epoch there as they did.
            (Some(Err(ScheduleError::BeforeAnchor(_))) | None, Some(read_at)) => read_at,
            // A schedule that has a start for the epoch and no cutoff does
            // not place it: not at all, and so not where it was read if it
            // was given before.
            (Some(Err(_)), _) => {
                return Ok(Looked::Refused(ChainStatus::ScheduleInconsistent { epoch }));
            }
            // With no parameters at the horizon only epochs given before
            // are looked at; this is for completeness.
            (None, None) => {
                return Ok(Looked::Refused(ChainStatus::ParameterUnreadable { epoch }));
            }
        };
        if pass.horizon.slot <= cutoff {
            // Not final. Once the wall clock is past the cutoff a source
            // that makes its own blocks is asked for one.
            if pass.wall_slot > cutoff {
                source.ensure_block_after(cutoff)?;
            }
            return Ok(Looked::Waiting);
        }
        if self.cursor.slot.is_some_and(|read| cutoff < read) {
            // Under one schedule the cutoffs do not decrease from epoch to
            // epoch. The schedule has moved under an epoch already read.
            return Ok(Looked::Refused(ChainStatus::ScheduleInconsistent { epoch }));
        }

        Ok(match self.read(cutoff, epoch, source.network())? {
            Read::Ready(ready) => {
                self.give(epoch, ready, out);
                Looked::Done
            }
            Read::NotYet => Looked::Waiting,
            Read::Refused(status) => Looked::Refused(status),
        })
    }

    /// Reads epoch `epoch` at its cutoff `cutoff`, which is final and not
    /// before the cutoff the cursor stands at.
    fn read(
        &mut self,
        cutoff: Slot,
        epoch: EpochIndex,
        network: NetworkKind,
    ) -> Result<Read, Interrupted> {
        self.move_cursor(cutoff, epoch)?;
        let at_cutoff = if let Some(read) = &self.cursor.read {
            read.clone()
        } else {
            let Ok(view) = self.cursor.index.view() else {
                return Ok(Read::Refused(ChainStatus::ParameterUnreadable { epoch }));
            };
            let snapshot = match (self.build_snapshot)(&view, self.deployment, cutoff) {
                Ok(snapshot) => Arc::new(snapshot),
                Err(error) => return Ok(Read::Refused(unbuildable(epoch, &error))),
            };
            let read = AtCutoff {
                beacon: view.parameters.beacon,
                cutoff_margin: view.parameters.cutoff_margin,
                snapshot,
            };
            self.cursor.read.insert(read).clone()
        };

        // The cutoff came from the parameters at the horizon. The
        // parameters at the cutoff, which are the ones the epoch is
        // derived from, have to place it there too.
        let schedule = &at_cutoff.snapshot.schedule;
        let inconsistent = Read::Refused(ChainStatus::ScheduleInconsistent { epoch });
        if cutoff_slot(schedule, &at_cutoff.beacon, at_cutoff.cutoff_margin, epoch) != Ok(cutoff) {
            return Ok(inconsistent);
        }
        let (Ok(start_slot), Ok(end_slot)) = (schedule.start_slot(epoch), schedule.end_slot(epoch))
        else {
            return Ok(inconsistent);
        };

        let beacon = match self.beacon(&at_cutoff.beacon, network) {
            Ok(beacon) => beacon,
            Err(error) => return without_randomness(epoch, &error).map(Read::Refused),
        };
        let eta = match beacon.eta(epoch, start_slot) {
            Ok(BeaconValue::Ready(eta)) => eta,
            Ok(BeaconValue::NotYet) => return Ok(Read::NotYet),
            Err(error) => return without_randomness(epoch, &error).map(Read::Refused),
        };
        Ok(Read::Ready(Ready {
            start_slot,
            end_slot,
            eta,
            snapshot: at_cutoff.snapshot,
        }))
    }

    /// Moves the cursor forward to `cutoff`: it applies every transaction
    /// read in a slot up to it, and those are dropped from the list.
    fn move_cursor(&mut self, cutoff: Slot, epoch: EpochIndex) -> Result<(), Interrupted> {
        if self.cursor.slot != Some(cutoff) {
            while let Some(next) = self.pending.front() {
                if next.tx.slot > cutoff {
                    break;
                }
                // The index at the horizon applied these in this order, so
                // this one does.
                self.cursor
                    .index
                    .apply(&next.tx)
                    .map_err(|out_of_order| malformed(out_of_order.to_string()))?;
                self.pending.pop_front();
            }
            self.cursor.slot = Some(cutoff);
            self.cursor.read = None;
        }
        self.cursor.epoch = self.cursor.epoch.max(Some(epoch));
        Ok(())
    }

    /// The beacon the descriptor `source` names, built when the follower
    /// has none for it.
    fn beacon(
        &mut self,
        source: &BeaconSource,
        network: NetworkKind,
    ) -> Result<&mut dyn Beacon, BeaconError> {
        let kept = match self.beacon.take() {
            Some(kept) if kept.0 == *source => kept,
            _ => {
                let nonces = self
                    .nonces
                    .clone()
                    .map(|nonces| Box::new(nonces) as Box<dyn LedgerNonceSource>);
                let beacon = beacon_for(source, *self.deployment.as_bytes(), network, nonces)?;
                (source.clone(), beacon)
            }
        };
        Ok(self.beacon.insert(kept).1.as_mut())
    }

    /// Gives the inputs of `epoch`, and follows the epoch from here on.
    fn give(&mut self, epoch: EpochIndex, ready: Ready, out: &mut Vec<FollowerOutput>) {
        // The cursor stands at the epoch's cutoff, so the transactions it
        // has not applied are those confirmed after the cutoff.
        let mut accumulator = NarrowingAccumulator::new();
        for (topic, policy, schemes) in self.pending.iter().flat_map(|read| &read.observed) {
            accumulator.observe_stated(topic, policy, schemes);
        }
        let narrowings = accumulator.current();
        let before = self.epochs.remove(&epoch);
        let diverged = before.as_ref().is_some_and(|before| {
            (before.snapshot.digest, before.eta) != (ready.snapshot.digest, ready.eta)
        });
        if diverged {
            out.push(FollowerOutput::Status(ChainStatus::SnapshotDiverged {
                epoch,
            }));
        }
        let followed = Followed {
            snapshot: Arc::clone(&ready.snapshot),
            eta: ready.eta,
            // Of an epoch given before, the narrowings last given stay the
            // measure: a node that is in the epoch does not take the
            // inputs, and is given what differs in a view of the tip.
            given: before.map_or_else(|| Arc::clone(&narrowings), |before| before.given),
            live: Some(accumulator),
        };
        self.epochs.insert(epoch, followed);
        self.last_given = self.last_given.max(Some(epoch));

        let kept = usize::try_from(
            self.config
                .prepare_ahead
                .saturating_add(1 + EPOCHS_KEPT_BEHIND),
        )
        .unwrap_or(usize::MAX);
        while self.epochs.len() > kept {
            self.epochs.pop_first();
        }
        // Before the inputs, so that whoever asks knows the snapshot's keys
        // by the time the node can act on it.
        self.give_snapshot_keys(out);

        out.push(FollowerOutput::Inputs(Box::new(EpochInputs {
            index: epoch,
            start_slot: ready.start_slot,
            end_slot: ready.end_slot,
            eta: ready.eta,
            snapshot: ready.snapshot,
            narrowings,
        })));
    }

    /// Gives the node keys of the snapshots of the epochs followed, if
    /// they are not as last given. Called where the epochs followed
    /// change, and not at every poll: the union is made over every key of
    /// every snapshot.
    fn give_snapshot_keys(&mut self, out: &mut Vec<FollowerOutput>) {
        let keys: BTreeSet<PublicKey> = self
            .epochs
            .values()
            .flat_map(|followed| followed.snapshot.node_keys().cloned())
            .collect();
        if keys != *self.snapshot_keys {
            self.snapshot_keys = Arc::new(keys);
            out.push(FollowerOutput::SnapshotKeys(Arc::clone(
                &self.snapshot_keys,
            )));
        }
    }
}

/// Refuses transactions that cannot be those of the blocks above `after`
/// up to `upto`, between a block in slot `floor` and one in slot
/// `ceiling`.
///
/// The follower takes a cutoff as final when a confirmed block lies after
/// it. That holds only if a transaction read later is in a later block and
/// in no earlier slot, so a source is held to it. That the transactions
/// are in the chain's order is checked where they are applied.
fn check_range(
    txs: &[ChainTx],
    after: u64,
    upto: u64,
    floor: Slot,
    ceiling: Slot,
) -> Result<(), Interrupted> {
    let mut last = floor;
    for tx in txs {
        let height = tx.position.height;
        if height <= after || height > upto {
            return Err(malformed(format!(
                "a transaction of the block at height {height} among those of the blocks after {after} up to {upto}"
            )));
        }
        if tx.slot < last || tx.slot > ceiling {
            return Err(malformed(format!(
                "a transaction in slot {} of the block at height {height}, between slots {} and {}",
                tx.slot.0, last.0, ceiling.0
            )));
        }
        last = tx.slot;
    }
    Ok(())
}

/// The policy states a transaction confirmed, as an epoch's narrowing
/// observes them.
///
/// A topic that has no entry after the transaction has no policy that
/// could permit anyone. It is observed as a policy restricted to nobody,
/// after which the narrowing permits no key: an epoch does not keep the
/// publishers of its snapshot on a topic whose entry went away.
fn observed(applied: Applied) -> Vec<Observed> {
    applied
        .policies
        .into_iter()
        .map(|(id, policy)| {
            let (policy, schemes) = policy.map_or_else(
                || {
                    (
                        PublicationPolicy::Restricted(BTreeSet::new()),
                        BTreeMap::new(),
                    )
                },
                |policy| (publication_policy(&policy), publisher_schemes(&policy)),
            );
            (TopicId::from_id(id), policy, schemes)
        })
        .collect()
}

/// The endpoints of the node entries of `view`, by identity key.
fn addresses(view: &RegistryView) -> BTreeMap<PublicKey, Vec<Endpoint>> {
    view.nodes
        .iter()
        .filter_map(|(id, datum)| Some((parse_public_key(id).ok()?, datum.endpoints.clone())))
        .collect()
}

/// The first and the last epoch to prepare when the wall clock reads
/// `wall_slot`: the epoch that slot is in, and `ahead` epochs after it.
/// Before the schedule's first epoch starts, that epoch is the first of
/// those ahead. `None` if there is no epoch to prepare.
fn window(
    schedule: &EpochSchedule,
    wall_slot: Slot,
    ahead: u64,
) -> Option<(EpochIndex, EpochIndex)> {
    let (first, ahead) = match schedule.epoch_at(wall_slot) {
        Some(now) => (now, ahead),
        None if wall_slot < schedule.anchor_slot() => {
            (schedule.anchor_epoch(), ahead.checked_sub(1)?)
        }
        // A slot beyond the last epoch that has a number.
        None => return None,
    };
    Some((first, EpochIndex::new(first.get().saturating_add(ahead))))
}

/// What the follower says of an epoch whose registries, at its final
/// cutoff, make no snapshot: the parameters there state no schedule, or
/// the registries hold more than a snapshot's digest can count.
///
/// Neither changes by asking again, and nothing is derived for the epoch.
fn unbuildable(epoch: EpochIndex, error: &SnapshotError) -> ChainStatus {
    match error {
        SnapshotError::Schedule(_) | SnapshotError::NoDigest => {
            ChainStatus::ParameterUnreadable { epoch }
        }
    }
}

/// What the follower does when the beacon gives no randomness for an
/// epoch, with an error.
///
/// A source of nonces that could not be asked is the chain source being
/// unavailable, and ends the poll. A descriptor that does not place the
/// epoch is a schedule that does not. Everything else is a beacon this
/// node cannot take randomness from, named by parameters it therefore
/// cannot derive an epoch from.
fn without_randomness(epoch: EpochIndex, error: &BeaconError) -> Result<ChainStatus, Interrupted> {
    match error {
        BeaconError::Unavailable(_) => Err(Interrupted::Unavailable(error.to_string())),
        BeaconError::Schedule(_) => Ok(ChainStatus::ScheduleInconsistent { epoch }),
        BeaconError::TestBeaconOffDevnet
        | BeaconError::DescriptorMismatch(_)
        | BeaconError::NonceSourceMissing
        | BeaconError::MarginBelowFloor { .. } => Ok(ChainStatus::ParameterUnreadable { epoch }),
    }
}

/// The shortest wait between two polls of [`follower_loop`]. A shorter
/// [`FollowerConfig::poll_interval`] is read as this one: a loop with no
/// wait would ask its source without end.
pub const SHORTEST_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// What the loop says of a reader that ended: the reason of the
/// [`ChainStatus::Unavailable`] it pushes then.
pub const READER_STOPPED: &str = "the chain reader stopped";

/// Drives `core` for a node: polls `source` every
/// [`FollowerConfig::poll_interval`] and acts on what each poll gave, in
/// the poll's order.
///
/// - The inputs of an epoch, a view of the tip and a status are pushed
///   onto `queue`, as [`Event::EpochInputs`], [`Event::TipView`] and
///   [`Event::ChainStatus`].
/// - The addresses and the snapshot keys are written into `book`.
///
/// A poll is told the slot `wall` is in by `clock`, read just before it.
/// The poll itself ([`FollowerCore::step`]) may wait on a file or on the
/// network, so it runs where blocking is allowed and the loop waits for
/// it; the next poll begins one interval after the last one ended.
///
/// Nothing is left out and nothing is said twice that the follower said
/// once: a status that holds over many polls is pushed at every one of
/// them, and a node takes a status it holds already as that one.
///
/// The future completes if a poll panics, with `None`. The follower and
/// its source are lost then; the loop pushes
/// [`ChainStatus::Unavailable`] with the reason [`READER_STOPPED`], once,
/// and ends, so that the node holds its epoch and then stops as it does
/// with any reader that is away. It completes as well when the follower
/// refuses the deployment ([`FollowerOutput::Refused`]), with the reason,
/// after it handed over what came before; whoever runs the node stops it
/// then. Otherwise the loop is a producer of a node
/// ([`Node::spawn_producer`](crate::Node::spawn_producer)), which ends it
/// when the node goes.
pub async fn follower_loop(
    queue: EventQueue,
    core: FollowerCore,
    source: Box<dyn ChainSource>,
    clock: SlotClock,
    wall: Arc<dyn WallClock>,
    book: AddressBook,
) -> Option<String> {
    let interval = core.config.poll_interval.max(SHORTEST_POLL_INTERVAL);
    let mut reader = (core, source);
    let mut told = Told::default();
    loop {
        let wall_slot = clock.slot_at(wall.now_unix_ms());
        let (mut core, mut source) = reader;
        let poll = tokio::task::spawn_blocking(move || {
            let outputs = core.step(source.as_mut(), wall_slot);
            (core, source, outputs)
        });
        let outputs = match poll.await {
            Ok((core, source, outputs)) => {
                reader = (core, source);
                outputs
            }
            Err(error) => {
                // The follower and its source went with the poll. A poll
                // that was cancelled is the runtime going, and there is
                // nobody to tell.
                if error.is_panic() {
                    tracing::error!(
                        target: "pubsub_node::chain",
                        event = "chain_reader_stopped",
                        "the chain reader stopped: a poll of the chain did not end; \
                         the node gets no further epoch",
                    );
                    queue.push(Event::ChainStatus(ChainStatus::Unavailable {
                        reason: READER_STOPPED.to_owned(),
                    }));
                }
                return None;
            }
        };
        told.log(&outputs);
        let refused = outputs.iter().find_map(|output| match output {
            FollowerOutput::Refused(reason) => Some(reason.clone()),
            _ => None,
        });
        hand_over(outputs, &book, |event| queue.push(event));
        if refused.is_some() {
            return refused;
        }
        tokio::time::sleep(interval).await;
    }
}

/// Acts on what one poll gave, in the order given: an output for the
/// node goes to `push`, one for the transport into `book`.
///
/// The order is the follower's, and matters: the keys of a snapshot are
/// in the book before the inputs that bring the snapshot are pushed.
fn hand_over(outputs: Vec<FollowerOutput>, book: &AddressBook, mut push: impl FnMut(Event)) {
    for output in outputs {
        match output {
            FollowerOutput::Inputs(inputs) => push(Event::EpochInputs(inputs)),
            FollowerOutput::Tip(view) => push(Event::TipView(view)),
            FollowerOutput::Status(status) => push(Event::ChainStatus(status)),
            FollowerOutput::Addresses(addresses) => book.replace_horizon(addresses),
            FollowerOutput::SnapshotKeys(keys) => book.set_snapshot_keys(keys),
            // The loop ends on it before it hands anything over.
            FollowerOutput::Refused(_) => {}
        }
    }
}

/// Something a poll said that an operator is told of: a status other
/// than that the reader follows the chain, without the text a source
/// gave, which may differ from poll to poll for one and the same trouble.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Trouble {
    Unavailable,
    DeepRollback,
    ParameterUnreadable(EpochIndex),
    ScheduleInconsistent(EpochIndex),
    SnapshotDiverged(EpochIndex),
}

impl Trouble {
    /// The trouble `status` states, if it states one.
    fn of(status: &ChainStatus) -> Option<Self> {
        match *status {
            ChainStatus::Healthy { .. } => None,
            ChainStatus::Unavailable { .. } => Some(Self::Unavailable),
            ChainStatus::DeepRollback { .. } => Some(Self::DeepRollback),
            ChainStatus::ParameterUnreadable { epoch } => Some(Self::ParameterUnreadable(epoch)),
            ChainStatus::ScheduleInconsistent { epoch } => Some(Self::ScheduleInconsistent(epoch)),
            ChainStatus::SnapshotDiverged { epoch } => Some(Self::SnapshotDiverged(epoch)),
        }
    }
}

/// What the operator's log was last told of the reading. The follower
/// says the same status at every poll for as long as it holds; the log
/// is told when it begins and when the reading is well again.
#[derive(Default)]
struct Told {
    /// The troubles of the last poll.
    troubles: Vec<Trouble>,
}

impl Told {
    /// Logs what `outputs`, the outputs of one poll, say that the last
    /// poll did not: each trouble that is new, the end of all trouble,
    /// and each epoch whose inputs are given.
    fn log(&mut self, outputs: &[FollowerOutput]) {
        let mut troubles = Vec::new();
        for output in outputs {
            match output {
                FollowerOutput::Status(status) => {
                    let Some(trouble) = Trouble::of(status) else {
                        continue;
                    };
                    if !self.troubles.contains(&trouble) && !troubles.contains(&trouble) {
                        log_trouble(status);
                    }
                    troubles.push(trouble);
                }
                // A record of its own: the node logs `epoch_prepared` for
                // the inputs it keeps, and may drop these.
                FollowerOutput::Inputs(inputs) => tracing::info!(
                    target: "pubsub_node::chain",
                    event = "epoch_read",
                    epoch = %inputs.index,
                    start_slot = inputs.start_slot.0,
                    end_slot = inputs.end_slot.0,
                    nodes = inputs.snapshot.nodes.len(),
                    topics = inputs.snapshot.topics.len(),
                    "the inputs of an epoch were read from the chain",
                ),
                FollowerOutput::Refused(reason) => tracing::error!(
                    target: "pubsub_node::chain",
                    event = "deployment_refused",
                    reason = %reason,
                    "the deployment's parameters are not ones this node takes part under; \
                     the node stops",
                ),
                FollowerOutput::Tip(_)
                | FollowerOutput::Addresses(_)
                | FollowerOutput::SnapshotKeys(_) => {}
            }
        }
        if troubles.is_empty() && !self.troubles.is_empty() {
            tracing::info!(
                target: "pubsub_node::chain",
                event = "chain_reader_well",
                "the chain reader follows the chain again",
            );
        }
        self.troubles = troubles;
    }
}

/// The operator's log record of a status that states a trouble.
fn log_trouble(status: &ChainStatus) {
    match status {
        ChainStatus::Healthy { .. } => {}
        ChainStatus::Unavailable { reason } => tracing::warn!(
            target: "pubsub_node::chain",
            event = "chain_source_unavailable",
            reason = %reason,
            "the chain source does not answer; what was read stands and the source is asked again",
        ),
        ChainStatus::DeepRollback { height } => tracing::warn!(
            target: "pubsub_node::chain",
            event = "chain_history_changed",
            height,
            "confirmed history changed; the chain is read again from its start",
        ),
        ChainStatus::ParameterUnreadable { epoch } => tracing::warn!(
            target: "pubsub_node::chain",
            event = "epoch_unreadable",
            epoch = %epoch,
            "the parameters of an epoch cannot be read from the chain; the epoch is not prepared",
        ),
        ChainStatus::ScheduleInconsistent { epoch } => tracing::warn!(
            target: "pubsub_node::chain",
            event = "epoch_schedule_inconsistent",
            epoch = %epoch,
            "the chain places an epoch at two different slots; the epoch is not prepared",
        ),
        ChainStatus::SnapshotDiverged { epoch } => tracing::warn!(
            target: "pubsub_node::chain",
            event = "epoch_snapshot_diverged",
            epoch = %epoch,
            "the registries an epoch was derived from are not the ones the chain confirms now",
        ),
    }
}

#[cfg(test)]
mod tests;
