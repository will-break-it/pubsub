//! The harness of the in-process tests of the CIP profile: nodes of the
//! reference implementation in one process, over the in-memory network,
//! each reading the same chain through a follower of its own.
//!
//! Nothing here is the prototype's: the keys are Ed25519 keys, the topic
//! is a 32-byte identifier derived as the CIP derives it, the registries
//! are datums in outputs of a chain, and a node learns its topics, its
//! peers and its epochs from that chain alone.
//!
//! # Time
//!
//! There are two clocks, and a test moves both by hand.
//!
//! - **The wall clock** is a `ManualClock` every node and the chain read.
//!   It says which slot it is. [`World::advance_to`] and [`World::until`]
//!   move it, one slot at a time.
//! - **The runtime's clock** is paused (`start_paused`). It is what the
//!   slot tickers and the follower loops wait on. [`World::settle`] lets
//!   one second of it pass, which costs no real time: a wait ends as soon
//!   as every task is waiting and no poll of the chain is under way. In
//!   that second every ticker reads the wall clock and every follower
//!   polls the chain several times, and every event that follows from it
//!   is applied.
//!
//! So after `settle` the nodes have seen everything the chain and the
//! wall clock hold, and a test asserts on getters. No test waits in real
//! time and none depends on how fast the machine is.
//!
//! # The deployment
//!
//! Slots last one second. Epoch `e` covers the slots from
//! [`start_of`]`(e)` up to the start of the next: 20 slots each, epoch 0
//! from slot 20. An epoch's randomness is fixed 2 slots before it starts
//! and its registration cutoff lies 3 slots before that, at
//! [`cutoff_of`]`(e)`: slot 15 for epoch 0 and slot 35 for epoch 1.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pubsub_node::chain::{
    devnet_tx_hash, encode_node, encode_parameters, encode_topic, AddressBook, Authority,
    BeaconSource, BlockRef, ChainError, ChainSource, ChainTx, CipRules, ClockAnchor, Credential,
    DatumPolicy, DeploymentConfig, DevnetChain, DevnetGenesis, DevnetOutput, DevnetTx, Durability,
    FollowerConfig, FollowerCore, Hash28, Hash32, MemoryChain, MemoryOutput, MemoryTx, NetworkKind,
    NodeDatum, NodeEntryState, OutputRef, ParametersDatum, Slot, TopicDatum, TopicEntryState,
};
use pubsub_node::cip::registration::sign_proof;
use pubsub_node::cip::topic_id;
use pubsub_node::epoch::{
    derive_eta_deterministic, slot_ticker, EpochRandomness, LedgerNonceSource, ManualClock,
    SlotClock, WallClock,
};
use pubsub_node::recovery::{Delivery, NoPersistence, RecoveryPersistence, RestoredRecovery};
use pubsub_node::runtime::NotificationHub;
use pubsub_node::{
    AppNotification, CipProfile, CipStrategyParams, DeploymentId, Ed25519Signer, Ed25519Verifier,
    EpochConfig, EpochIndex, EpochPhase, ForwardToAll, InMemoryNetwork, LinkState, MessageHash,
    MessagePayload, Node, NodeParts, NodeStrategies, NotificationSink, PeerId, PlainMessage,
    PopulationRange, Profile, PublicKey, PublisherId, RecoveryConfig, SignedMessage, Signer,
    Timestamp, TopicId,
};

// ---- the deployment -----------------------------------------------------------------

/// The script hash of the parameter output: the deployment's identity.
pub const PARAMS: Hash28 = [0x50; 28];
/// The script hash of the node registry.
pub const NODES: Hash28 = [0x4e; 28];
/// The script hash of the topic registry.
pub const TOPICS: Hash28 = [0x54; 28];
/// The key hash of the operator of every node entry.
pub const OPERATOR: Hash28 = [0xa1; 28];
/// The key hash of the topic's owner.
pub const OWNER: Hash28 = [0x0e; 28];
/// The lovelace a node entry locks.
pub const DEPOSIT: u64 = 100;
/// The seed of the deployment's deterministic beacon.
pub const BEACON_SEED: &[u8] = b"in-process";

/// The length of a slot in milliseconds.
pub const SLOT_MS: u64 = 1_000;
/// When slot 0 begins, in milliseconds since the Unix epoch.
pub const SYSTEM_START_MS: u64 = 1_700_000_000_000;
/// How many slots an epoch lasts.
pub const EPOCH_SLOTS: u64 = 20;
/// The slot at which epoch 0 starts.
pub const FIRST_EPOCH_SLOT: u64 = 20;
/// How many slots before an epoch's start its randomness is fixed.
pub const BEACON_LEAD: u64 = 2;
/// How many slots before that the registration cutoff lies.
pub const CUTOFF_MARGIN: u64 = 3;

/// How often a node's follower polls the chain, in the runtime's time.
pub const POLL_INTERVAL: Duration = Duration::from_millis(200);
/// How often a node's ticker reads the wall clock, in the runtime's time.
pub const TICK_PERIOD: Duration = Duration::from_millis(100);
/// How much of the runtime's time [`World::settle`] lets pass.
pub const SETTLE: Duration = Duration::from_secs(1);

/// The first slot of epoch `epoch`.
pub fn start_of(epoch: u64) -> u64 {
    FIRST_EPOCH_SLOT + epoch * EPOCH_SLOTS
}

/// The registration cutoff of epoch `epoch`: a registration counts for the
/// epoch if it is confirmed in a slot up to this one.
pub fn cutoff_of(epoch: u64) -> u64 {
    start_of(epoch) - BEACON_LEAD - CUTOFF_MARGIN
}

/// The randomness of epoch `epoch` in the deployment, computed apart from
/// any node.
pub fn eta_of(epoch: u64) -> EpochRandomness {
    derive_eta_deterministic(&PARAMS, BEACON_SEED, EpochIndex::new(epoch))
}

pub fn deployment() -> DeploymentId {
    DeploymentId::from_script_hash(PARAMS)
}

/// The profile every node of the tests speaks.
pub fn profile() -> Profile {
    Profile::Cip(CipProfile {
        deployment: deployment(),
    })
}

/// The ledger of [`World::with_ledger_beacon`]: ledger epochs of 40 slots
/// from slot 10, where ledger epoch 0 starts, and a nonce fixed 4 slots
/// before its ledger epoch. The epochs 0 and 1 start in ledger epoch 0
/// (cutoff `10 − 4 − 3 = 3`), the epochs 2 and 3 in ledger epoch 1 (cutoff
/// 43), the epochs 4 and 5 in ledger epoch 2 (cutoff 83).
pub const LEDGER_ZERO_SLOT: u64 = 10;
pub const LEDGER_EPOCH_SLOTS: u64 = 40;
pub const LEDGER_WINDOW: u64 = 4;

/// The parameters of a deployment with the ledger's beacon, the margin at
/// its floor, `⌈3 · 4 / 4⌉ = 3`, and the least notice equal to the longest
/// lead of a cutoff, `39 + 4 + 3 = 46`.
pub fn ledger_parameters() -> ParametersDatum {
    ParametersDatum {
        min_notice: LEDGER_EPOCH_SLOTS - 1 + LEDGER_WINDOW + CUTOFF_MARGIN,
        beacon: BeaconSource::LedgerEpochNonce {
            zero_epoch: 0,
            zero_slot: LEDGER_ZERO_SLOT,
            epoch_length: LEDGER_EPOCH_SLOTS,
            stabilisation_window: LEDGER_WINDOW,
        },
        ..parameters()
    }
}

fn parameters() -> ParametersDatum {
    ParametersDatum {
        node_registry: NODES,
        topic_registry: TOPICS,
        t_epoch: EPOCH_SLOTS,
        anchor_epoch: EpochIndex::new(0),
        anchor_slot: Slot(FIRST_EPOCH_SLOT),
        pending: None,
        authority: Authority::Authorised(Credential::Key([0xa7; 28])),
        cutoff_margin: CUTOFF_MARGIN,
        min_notice: 20,
        deposit: DEPOSIT,
        withdrawal_delay: 2,
        beacon: BeaconSource::Deterministic {
            seed: BEACON_SEED.to_vec(),
            lead: BEACON_LEAD,
        },
    }
}

// ---- keys ---------------------------------------------------------------------------

/// The signing key of the numbered node: an Ed25519 key from a seed that
/// spells the number.
pub fn signer(n: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[n.wrapping_add(1); 32])
}

/// The identity of the numbered node.
pub fn identity(n: u8) -> PeerId {
    PeerId::from_ed25519(&signer(n).public_key_bytes()).expect("a signer's key is valid")
}

/// The identity key of the numbered node, as a publisher's.
pub fn key(n: u8) -> PublicKey {
    identity(n).as_public_key().clone()
}

// ---- the chain ----------------------------------------------------------------------

/// Which chain a world's nodes read.
#[derive(Clone, Copy, Debug)]
pub enum ChainKind {
    /// A devnet's chain: a log in a directory, which every node opens for
    /// itself and which makes its own empty blocks when a reader needs
    /// one.
    Devnet,
    /// A chain in memory behind one lock, which makes a block when the
    /// test moves the wall clock to a new slot.
    Memory,
}

/// A chain in memory that several readers share; and how many times this
/// reader, and each reader, has asked for the transactions from its first
/// block.
#[derive(Clone)]
struct SharedMemory {
    chain: Arc<Mutex<MemoryChain>>,
    from_the_first: Arc<AtomicU64>,
    readers: Arc<Mutex<Vec<Arc<AtomicU64>>>>,
}

impl SharedMemory {
    /// The chain for a reader of its own, counted apart.
    fn reader(&self) -> Self {
        let from_the_first = Arc::new(AtomicU64::new(0));
        self.readers
            .lock()
            .expect("no test panics with the readers")
            .push(Arc::clone(&from_the_first));
        Self {
            chain: Arc::clone(&self.chain),
            from_the_first,
            readers: Arc::clone(&self.readers),
        }
    }

    fn with<R>(&self, ask: impl FnOnce(&mut MemoryChain) -> R) -> R {
        ask(&mut self.chain.lock().expect("no test panics with the chain"))
    }
}

impl LedgerNonceSource for SharedMemory {
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError> {
        self.with(|chain| chain.ledger_epoch_nonce(ledger_epoch))
    }
}

impl ChainSource for SharedMemory {
    fn network(&self) -> NetworkKind {
        self.with(|chain| chain.network())
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        self.with(ChainSource::clock_anchor)
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.with(ChainSource::tip)
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.with(|chain| chain.block_at(height))
    }

    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        if after == 0 {
            self.from_the_first.fetch_add(1, Ordering::SeqCst);
        }
        self.with(|chain| chain.transactions(watched, after, upto))
    }

    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.with(|chain| chain.ensure_block_after(slot))
    }
}

/// A reader's chain that the test can take away: while `down` holds,
/// every read but the clock's is unavailable, as an indexer that does not
/// answer. The chain itself goes on.
struct Outage {
    inner: Box<dyn ChainSource>,
    down: Arc<AtomicBool>,
}

impl Outage {
    fn up(&self) -> Result<(), ChainError> {
        if self.down.load(Ordering::SeqCst) {
            Err(ChainError::Unavailable("the chain is away".to_owned()))
        } else {
            Ok(())
        }
    }
}

impl ChainSource for Outage {
    fn network(&self) -> NetworkKind {
        self.inner.network()
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        self.inner.clock_anchor()
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.up()?;
        self.inner.tip()
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.up()?;
        self.inner.block_at(height)
    }

    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        self.up()?;
        self.inner.transactions(watched, after, upto)
    }

    fn beacon_mismatch(
        &mut self,
        beacon: &pubsub_node::chain::BeaconSource,
    ) -> Result<Option<String>, ChainError> {
        self.up()?;
        self.inner.beacon_mismatch(beacon)
    }

    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.up()?;
        self.inner.ensure_block_after(slot)
    }
}

/// The one chain of a world.
enum Chain {
    Devnet {
        /// Removed with the world.
        dir: tempfile::TempDir,
        /// The test's own handle, which submits.
        writer: Box<DevnetChain>,
    },
    Memory(SharedMemory),
}

impl Chain {
    fn new(kind: ChainKind, wall: &Arc<ManualClock>, network: NetworkKind) -> Self {
        match kind {
            ChainKind::Devnet => {
                let dir = tempfile::tempdir().expect("a temporary directory");
                DevnetChain::init(
                    dir.path(),
                    &DevnetGenesis {
                        system_start_unix_ms: SYSTEM_START_MS,
                        slot_length_ms: SLOT_MS,
                    },
                )
                .expect("a new devnet");
                let writer = DevnetChain::open(dir.path(), wall.clone(), Durability::NoSync)
                    .expect("the devnet opens");
                Self::Devnet {
                    dir,
                    writer: Box::new(writer),
                }
            }
            ChainKind::Memory => {
                let anchor = ClockAnchor {
                    slot: Slot(0),
                    unix_ms: SYSTEM_START_MS,
                    slot_length_ms: SLOT_MS,
                };
                Self::Memory(SharedMemory {
                    chain: Arc::new(Mutex::new(MemoryChain::new(anchor, network))),
                    from_the_first: Arc::new(AtomicU64::new(0)),
                    readers: Arc::default(),
                })
            }
        }
    }

    /// A reader's own access to the chain.
    fn source(&self, wall: &Arc<ManualClock>) -> Box<dyn ChainSource> {
        match self {
            Self::Devnet { dir, .. } => Box::new(
                DevnetChain::open(dir.path(), wall.clone(), Durability::NoSync)
                    .expect("the devnet opens"),
            ),
            Self::Memory(shared) => Box::new(shared.reader()),
        }
    }

    /// Where a reader reads the ledger epoch nonces: a chain in memory
    /// holds them; a devnet has none.
    fn nonces(&self) -> Option<Box<dyn LedgerNonceSource>> {
        match self {
            Self::Devnet { .. } => None,
            Self::Memory(shared) => Some(Box::new(shared.clone())),
        }
    }

    /// Puts `tx` on the chain in the slot `slot`, which the wall clock is
    /// in, and returns its identifier. The transaction takes effect.
    fn submit(&mut self, slot: Slot, tx: DevnetTx) -> Hash32 {
        let tx_hash = devnet_tx_hash(&tx);
        match self {
            Self::Devnet { writer, .. } => {
                let height = writer.submit(tx).expect("the record is appended");
                assert!(
                    writer.took_effect(height).expect("a height of the chain"),
                    "the transaction took no effect",
                );
            }
            Self::Memory(shared) => {
                let tx = MemoryTx {
                    tx_hash,
                    inputs: tx.inputs,
                    outputs: tx
                        .outputs
                        .into_iter()
                        .map(|output| MemoryOutput {
                            payment: output.payment,
                            lovelace: output.lovelace,
                            tokens: output.tokens,
                            inline_datum: output.inline_datum,
                        })
                        .collect(),
                    required_signers: tx.signers,
                };
                shared.with(|chain| chain.push_block(slot, vec![tx]));
            }
        }
        tx_hash
    }

    /// The wall clock has reached `slot`. A chain in memory makes no block
    /// of its own, so the test makes the block of the slot; a devnet's
    /// chain makes one when a reader asks.
    fn on_slot(&mut self, slot: Slot) {
        if let Self::Memory(shared) = self {
            shared.with(|chain| chain.push_block(slot, Vec::new()));
        }
    }

    /// Where a devnet's chain is kept.
    fn dir(&self) -> Option<PathBuf> {
        match self {
            Self::Devnet { dir, .. } => Some(dir.path().to_path_buf()),
            Self::Memory(_) => None,
        }
    }
}

fn pays(payment: Hash28, lovelace: u64, datum: Vec<u8>) -> DevnetOutput {
    DevnetOutput {
        payment,
        lovelace,
        tokens: Vec::new(),
        inline_datum: Some(datum),
    }
}

// ---- what a node tells its application ----------------------------------------------

/// A sink that keeps what it is handed, in order.
#[derive(Default)]
pub struct Told(Mutex<Vec<AppNotification>>);

impl NotificationSink for Told {
    fn notify(&self, notification: AppNotification) {
        self.0.lock().expect("not poisoned").push(notification);
    }
}

impl Told {
    /// The messages the node told its application it accepted, in order.
    pub fn deliveries(&self) -> Vec<Delivery> {
        self.0
            .lock()
            .expect("not poisoned")
            .iter()
            .filter_map(|notification| match notification {
                AppNotification::Delivered(delivery) => Some((**delivery).clone()),
                _ => None,
            })
            .collect()
    }

    /// Whether a catch-up round on `topic` ended with an answer.
    pub fn caught_up(&self, topic: &TopicId) -> bool {
        self.0
            .lock()
            .expect("not poisoned")
            .iter()
            .any(|notification| {
                matches!(
                    notification,
                    AppNotification::CatchUpCompleted { topic: on, answered, .. }
                        if on == topic && *answered > 0
                )
            })
    }

    /// What the node told of frozen-snapshot mode, in order.
    pub fn frozen(&self) -> Vec<AppNotification> {
        self.0
            .lock()
            .expect("not poisoned")
            .iter()
            .filter(|notification| {
                matches!(
                    notification,
                    AppNotification::FrozenEntered { .. } | AppNotification::FrozenLeft { .. }
                )
            })
            .cloned()
            .collect()
    }

    /// The hashes of those messages, in order.
    pub fn delivered_hashes(&self) -> Vec<MessageHash> {
        self.deliveries()
            .into_iter()
            .map(|delivery| delivery.hash)
            .collect()
    }
}

/// A sink that hands every notification to a [`Told`] and to a hub.
struct Both(Arc<Told>, Arc<NotificationHub>);

impl NotificationSink for Both {
    fn notify(&self, notification: AppNotification) {
        self.0.notify(notification.clone());
        self.1.notify(notification);
    }
}

/// How many notifications the hub of a member keeps.
pub const HUB_CAPACITY: usize = 4096;

// ---- the world ----------------------------------------------------------------------

/// What a node of the world is started with beyond its key.
pub struct NodeOptions {
    pub recovery: RecoveryConfig,
    pub persistence: Box<dyn RecoveryPersistence>,
    pub restored: RestoredRecovery,
    /// The publisher keys the node signs with beside its own.
    pub local_signers: Vec<Arc<dyn Signer>>,
    /// The verifiers of the schemes beside Ed25519 the node verifies.
    pub scheme_verifiers: Vec<(pubsub_node::SignatureScheme, Arc<dyn pubsub_node::Verifier>)>,
    /// The engine's settings.
    pub epoch: EpochConfig,
}

impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            recovery: RecoveryConfig::default(),
            persistence: Box::new(NoPersistence),
            restored: RestoredRecovery::default(),
            local_signers: Vec::new(),
            scheme_verifiers: Vec::new(),
            epoch: EpochConfig::default(),
        }
    }
}

/// One node of a world, with what the test reads of it.
pub struct Member {
    /// The node's number: [`signer`]`(n)` holds its key.
    pub n: u8,
    pub id: PeerId,
    pub node: Node,
    /// What the node told its application.
    pub told: Arc<Told>,
    /// The same, as a local interface serves it: the hub is told every
    /// notification `told` is.
    pub hub: Arc<NotificationHub>,
    /// What the node's follower wrote for a transport.
    pub book: AddressBook,
}

impl Member {
    /// The peers the node holds an active link with on `topic`, in both
    /// directions: a link of the CIP profile carries the topic both ways,
    /// so a peer counts only if it is both an active source and a target.
    pub fn linked(&self, topic: &TopicId) -> BTreeSet<PeerId> {
        let sources: BTreeSet<PeerId> = self
            .node
            .upstream_relays()
            .into_iter()
            .filter(|(_, on, state)| on == topic && *state == LinkState::Active)
            .map(|(peer, _, _)| peer)
            .collect();
        let targets: BTreeSet<PeerId> = self
            .node
            .downstream_relays()
            .into_iter()
            .filter(|(_, on)| on == topic)
            .map(|(peer, _)| peer)
            .collect();
        sources.intersection(&targets).cloned().collect()
    }

    /// Whether the node holds no link at all, in either direction and in
    /// any state.
    pub fn has_no_link(&self) -> bool {
        self.node.upstream_relays().is_empty() && self.node.downstream_relays().is_empty()
    }

    /// The index of the epoch the node is in, if it is in one.
    pub fn epoch(&self) -> Option<u64> {
        self.node.epoch_context().map(|epoch| epoch.index.get())
    }
}

/// A deployment on one chain, the nodes that read it, and the two clocks.
pub struct World {
    pub wall: Arc<ManualClock>,
    pub clock: SlotClock,
    chain: Chain,
    network: Arc<InMemoryNetwork>,
    pub members: Vec<Member>,
    /// The topic of the deployment, once deployed.
    topic: Option<[u8; 32]>,
    /// The output that holds the topic's entry now.
    topic_output: Option<OutputRef>,
    /// The parameters [`World::deploy`] puts on the chain.
    parameters: ParametersDatum,
    /// Whether the nodes' readers find the chain away.
    chain_down: Arc<AtomicBool>,
}

impl World {
    /// A world whose chain has no block and whose wall clock reads the
    /// first millisecond of slot 0.
    pub fn new(kind: ChainKind) -> Self {
        Self::on(kind, NetworkKind::Devnet, parameters())
    }

    /// A world on a chain in memory of a Cardano network, whose deployment
    /// has the ledger's beacon ([`ledger_parameters`]). No ledger epoch
    /// has a nonce until the test sets one
    /// ([`World::set_ledger_nonce`]).
    pub fn with_ledger_beacon() -> Self {
        Self::on(
            ChainKind::Memory,
            NetworkKind::Cardano { magic: 2 },
            ledger_parameters(),
        )
    }

    fn on(kind: ChainKind, network: NetworkKind, parameters: ParametersDatum) -> Self {
        let wall = Arc::new(ManualClock::new(SYSTEM_START_MS));
        let clock = SlotClock::new(ClockAnchor {
            slot: Slot(0),
            unix_ms: SYSTEM_START_MS,
            slot_length_ms: SLOT_MS,
        })
        .expect("slots of a second");
        Self {
            chain: Chain::new(kind, &wall, network),
            wall,
            clock,
            network: Arc::new(InMemoryNetwork::new()),
            members: Vec::new(),
            topic: None,
            topic_output: None,
            parameters,
            chain_down: Arc::new(AtomicBool::new(false)),
        }
    }

    /// From now on every node's reader finds the chain away (`true`), or
    /// back (`false`). The chain goes on making its blocks.
    pub fn set_chain_away(&mut self, away: bool) {
        self.chain_down.store(away, Ordering::SeqCst);
    }

    /// The height of the tip of a chain in memory.
    pub fn chain_height(&self) -> u64 {
        let Chain::Memory(shared) = &self.chain else {
            panic!("a devnet is not rolled back by the tests");
        };
        shared.with(|chain| chain.tip().expect("a tip").height)
    }

    /// How many times each reader of a chain in memory, in the order they
    /// were started, has asked for the transactions from its first block:
    /// when it begins to read, and again each time it reads the chain again
    /// from the start.
    pub fn reads_from_the_first_block(&self) -> Vec<u64> {
        let Chain::Memory(shared) = &self.chain else {
            panic!("a devnet is not counted by the tests");
        };
        shared
            .readers
            .lock()
            .expect("no test panics with the readers")
            .iter()
            .map(|reads| reads.load(Ordering::SeqCst))
            .collect()
    }

    /// A chain in memory loses its blocks above `height`; the blocks of
    /// the slots to come are put on what is left. Every reader finds the
    /// chain shorter than what it read: a rollback deeper than any
    /// confirmation depth the world's followers keep.
    pub fn roll_back_to(&mut self, height: u64) {
        let Chain::Memory(shared) = &self.chain else {
            panic!("a devnet is not rolled back by the tests");
        };
        shared.with(|chain| chain.rollback_to(height));
    }

    /// The nonce of ledger epoch `ledger_epoch` is `nonce` from now on.
    pub fn set_ledger_nonce(&mut self, ledger_epoch: u64, nonce: [u8; 32]) {
        let Chain::Memory(shared) = &self.chain else {
            panic!("a devnet has no ledger epochs");
        };
        shared.with(|chain| chain.set_ledger_nonce(ledger_epoch, nonce));
    }

    /// Where the chain is kept, if it is a devnet's.
    pub fn chain_dir(&self) -> Option<PathBuf> {
        self.chain.dir()
    }

    /// The slot the wall clock is in.
    pub fn slot(&self) -> u64 {
        self.clock.slot_at(self.wall.now_unix_ms()).0
    }

    /// The topic of the deployment.
    pub fn topic(&self) -> TopicId {
        TopicId::from_id(self.topic.expect("the deployment is on the chain"))
    }

    fn submit(&mut self, tx: DevnetTx) -> Hash32 {
        let slot = Slot(self.slot());
        self.chain.submit(slot, tx)
    }

    /// The registration of the numbered node: an active entry under the
    /// operator, with the proof by the node's key and the deposit, that
    /// lists the topic.
    fn registration(&self, n: u8) -> DevnetOutput {
        let datum = NodeDatum {
            node_id: signer(n).public_key_bytes(),
            pq_root: None,
            seq: 0,
            operator: Credential::Key(OPERATOR),
            topics: BTreeSet::from([self.topic.expect("the deployment is on the chain")]),
            endpoints: Vec::new(),
            deposit: DEPOSIT,
            registered_epoch: EpochIndex::new(0),
            state: NodeEntryState::Active,
            proof: sign_proof(&signer(n), &OPERATOR).expect("an Ed25519 signer"),
        };
        pays(NODES, DEPOSIT, encode_node(&datum))
    }

    fn topic_entry(&self, policy: DatumPolicy) -> DevnetOutput {
        let datum = TopicDatum {
            topic_id: self.topic.expect("the deployment is on the chain"),
            authority: pubsub_node::chain::TopicAuthority::of(Credential::Key(OWNER)),
            quorum: 1,
            pending: None,
            seq: 0,
            policy,
            retention: 3,
            state: TopicEntryState::Live,
        };
        pays(TOPICS, 2, encode_topic(&datum))
    }

    /// Puts the deployment on the chain, in the slot the wall clock is in:
    /// one transaction that creates the parameter output, the topic under
    /// `policy`, and the registrations of the nodes numbered `nodes`.
    pub fn deploy(&mut self, policy: DatumPolicy, nodes: &[u8]) {
        // The topic's identifier is derived from the transaction's input.
        let seed = OutputRef {
            tx_id: [0x01; 32],
            index: 0,
        };
        self.topic = Some(topic_id::derive(&seed));
        let mut outputs = vec![
            pays(PARAMS, 2, encode_parameters(&self.parameters)),
            self.topic_entry(policy),
        ];
        outputs.extend(nodes.iter().map(|n| self.registration(*n)));
        let tx_id = self.submit(DevnetTx {
            inputs: vec![seed],
            outputs,
            signers: vec![OPERATOR],
        });
        self.topic_output = Some(OutputRef { tx_id, index: 1 });
    }

    /// Registers the numbered node, in the slot the wall clock is in.
    pub fn register(&mut self, n: u8) {
        let registration = self.registration(n);
        self.submit(DevnetTx {
            inputs: Vec::new(),
            outputs: vec![registration],
            signers: vec![OPERATOR],
        });
    }

    /// Changes the topic's publication policy to `policy`, in the slot
    /// the wall clock is in: the topic's entry is spent and made again.
    pub fn set_policy(&mut self, policy: DatumPolicy) {
        let spent = self.topic_output.expect("the deployment is on the chain");
        let entry = self.topic_entry(policy);
        let tx_id = self.submit(DevnetTx {
            inputs: vec![spent],
            outputs: vec![entry],
            signers: vec![OWNER],
        });
        self.topic_output = Some(OutputRef { tx_id, index: 0 });
    }

    /// Starts the numbered node: a node of the CIP profile on the world's
    /// network, with a slot ticker over the world's wall clock and a
    /// follower of the world's chain. Returns its place in
    /// [`members`](Self::members).
    pub async fn start_node(&mut self, n: u8) -> usize {
        self.start_node_with(n, NodeOptions::default()).await
    }

    /// [`start_node`](Self::start_node), with the recovery settings and
    /// the persistence `options` give.
    pub async fn start_node_with(&mut self, n: u8, options: NodeOptions) -> usize {
        self.try_start_node_with(n, options)
            .await
            .expect("the parts make a node of the CIP profile")
    }

    /// [`start_node_with`](Self::start_node_with), or why the node was
    /// refused its parts.
    pub async fn try_start_node_with(
        &mut self,
        n: u8,
        options: NodeOptions,
    ) -> Result<usize, String> {
        let NodeOptions {
            recovery,
            persistence,
            restored,
            local_signers,
            scheme_verifiers,
            epoch,
        } = options;
        let signer = Arc::new(signer(n));
        let id = identity(n);
        let told = Arc::new(Told::default());
        let hub = Arc::new(NotificationHub::new(HUB_CAPACITY));
        let strategies = NodeStrategies::cip(CipStrategyParams {
            self_id: id.clone(),
            pick_count: 3,
            admission_budget: 3,
            selection_secret: signer.selection_secret(),
        })
        .expect("a pick count of 3");
        let mut node = Node::from_parts(NodeParts {
            profile: CipProfile {
                deployment: deployment(),
            },
            self_id: id.clone(),
            network: self.network.clone(),
            signer,
            verifier: Arc::new(Ed25519Verifier),
            strategies,
            fanout_strategy: Arc::new(ForwardToAll),
            epoch,
            recovery,
            notifications: Arc::new(Both(told.clone(), hub.clone())),
            population: PopulationRange::ANY,
            local_signers,
            scheme_verifiers,
            persistence,
            restored,
        })
        .await
        .map_err(|error| error.to_string())?;

        let mut source: Box<dyn ChainSource> = Box::new(Outage {
            inner: self.chain.source(&self.wall),
            down: Arc::clone(&self.chain_down),
        });
        let clock = SlotClock::new(source.clock_anchor().expect("the chain's anchor"))
            .expect("slots of a second");
        assert_eq!(clock, self.clock, "the chain's clock is the world's");
        let wall: Arc<dyn WallClock> = self.wall.clone();
        let ticker_wall = wall.clone();
        node.spawn_producer(move |queue| slot_ticker(queue, clock, ticker_wall, TICK_PERIOD));

        let core = FollowerCore::new(
            FollowerConfig {
                deployment: DeploymentConfig {
                    parameter_script: PARAMS,
                    parameter_token: None,
                    creation_guard: false,
                },
                confirmation_depth: 0,
                poll_interval: POLL_INTERVAL,
                prepare_ahead: 1,
            },
            Arc::new(CipRules),
            self.chain.nonces(),
        );
        let book = AddressBook::default();
        let loop_book = book.clone();
        node.spawn_producer(move |queue| async move {
            let refused =
                pubsub_node::chain::follower_loop(queue, core, source, clock, wall, loop_book)
                    .await;
            assert_eq!(refused, None, "the deployment of these tests is refused");
        });

        self.members.push(Member {
            n,
            id,
            node,
            told,
            hub,
            book,
        });
        Ok(self.members.len() - 1)
    }

    /// Shuts the numbered node down and takes it off the world and its
    /// network: it can be started again under its key.
    pub async fn stop_node(&mut self, n: u8) {
        let at = self
            .members
            .iter()
            .position(|member| member.n == n)
            .expect("a node of the world");
        let member = self.members.remove(at);
        member.node.shutdown().await;
        assert!(self.network.unregister(&member.id).await);
    }

    /// The member that is the numbered node.
    pub fn member(&self, n: u8) -> &Member {
        self.members
            .iter()
            .find(|member| member.n == n)
            .expect("a node of the world")
    }

    /// Lets the nodes see what the chain and the wall clock hold now, and
    /// act on it. See the [module documentation](self).
    pub async fn settle(&self) {
        tokio::time::sleep(SETTLE).await;
    }

    /// Moves the wall clock forward to the first millisecond of `slot`, a
    /// slot at a time, letting the nodes act in each.
    pub async fn advance_to(&mut self, slot: u64) {
        assert!(slot >= self.slot(), "the wall clock only goes forward");
        self.settle().await;
        while self.slot() < slot {
            self.next_slot().await;
        }
    }

    async fn next_slot(&mut self) {
        let next = Slot(self.slot() + 1);
        let now = self.wall.now_unix_ms();
        self.wall.advance(self.clock.unix_ms_of(next) - now);
        self.chain.on_slot(next);
        self.settle().await;
    }

    /// Lets slots pass, `slots` at most, until `reached` holds, and
    /// panics with `what` and where every node stands if it never does.
    pub async fn until(&mut self, what: &str, slots: u64, reached: impl Fn(&Self) -> bool) {
        self.settle().await;
        for _ in 0..slots {
            if reached(self) {
                return;
            }
            self.next_slot().await;
        }
        assert!(
            reached(self),
            "{what}: not within {slots} slots; at slot {} the nodes stand at {:#?}",
            self.slot(),
            self.standing(),
        );
    }

    /// Where every node stands, for the message of a failed wait.
    pub fn standing(&self) -> Vec<String> {
        self.members
            .iter()
            .map(|member| {
                format!(
                    "node {}: {:?}, links {:?}, {:?}, told {} deliveries",
                    member.n,
                    member.node.epoch_status(),
                    member.node.upstream_relays().len(),
                    member.node.downstream_relays().len(),
                    member.told.deliveries().len(),
                )
            })
            .collect()
    }

    /// Whether the nodes numbered `nodes` are in epoch `epoch` and form
    /// the full mesh on the topic: each holds an active link with every
    /// other of them and with nobody else.
    pub fn full_mesh(&self, epoch: u64, nodes: &[u8]) -> bool {
        let topic = self.topic();
        let all: BTreeSet<PeerId> = nodes.iter().map(|n| identity(*n)).collect();
        nodes.iter().all(|n| {
            let member = self.member(*n);
            let mut others = all.clone();
            others.remove(&member.id);
            member.epoch() == Some(epoch)
                && member.node.epoch_status().phase == EpochPhase::Running
                && member.linked(&topic) == others
        })
    }

    /// Whether every one of the nodes numbered `nodes` told its
    /// application of the message with the hash `hash`.
    pub fn all_told(&self, nodes: &[u8], hash: &MessageHash) -> bool {
        nodes
            .iter()
            .all(|n| self.member(*n).told.delivered_hashes().contains(hash))
    }

    /// The message with this sequence number and payload on the world's
    /// topic, of the numbered node as its publisher, not yet signed.
    fn plain(
        &self,
        publisher: u8,
        sequence: u64,
        parent: Option<MessageHash>,
        payload: &[u8],
    ) -> PlainMessage {
        PlainMessage {
            scheme: pubsub_node::SignatureScheme::Ed25519,
            topic: self.topic(),
            publisher_id: PublisherId::new(signer(publisher).public_key()),
            parent_hash: parent,
            sequence,
            timestamp: Timestamp::from_millis(self.wall.now_unix_ms()),
            payload: MessagePayload::Opaque(Arc::from(payload)),
        }
    }

    /// The message with this sequence number and payload on the world's
    /// topic, published and signed by the numbered node's key under the
    /// CIP's encodings.
    pub fn message(
        &self,
        publisher: u8,
        sequence: u64,
        parent: Option<MessageHash>,
        payload: &[u8],
    ) -> SignedMessage {
        profile()
            .sign_message(
                &signer(publisher),
                self.plain(publisher, sequence, parent, payload),
            )
            .expect("a message with a CIP form, signed by its publisher")
    }

    /// The same message with the numbered node's Ed25519 signature over
    /// the bytes the prototype profile signs, which are not the CIP's: a
    /// signature of the right key over the wrong bytes.
    pub fn message_signed_as_the_prototype(
        &self,
        publisher: u8,
        sequence: u64,
        payload: &[u8],
    ) -> SignedMessage {
        Profile::Prototype
            .sign_message(
                &signer(publisher),
                self.plain(publisher, sequence, None, payload),
            )
            .expect("the prototype profile signs any message")
    }
}

/// The hash of `message` under the CIP's encodings, computed apart from
/// any node.
pub fn hash_of(message: &SignedMessage) -> MessageHash {
    profile()
        .message_hash(&message.plain)
        .expect("a message with a CIP form")
}
