//! Tests of the follower: a chain in memory, a clock that is set by hand,
//! and one call of `step` for each poll. Nothing here waits.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use proptest::prelude::*;

use super::{
    without_randomness, BuildSnapshot, FollowerConfig, FollowerCore, FollowerOutput, Interrupted,
    EPOCHS_KEPT_BEHIND,
};
use crate::chain::{
    build_snapshot, encode_node, encode_parameters, encode_topic, Authority, BeaconSource,
    BlockRef, ChainError, ChainSource, ChainTx, CipRules, ClockAnchor, Credential, DatumPolicy,
    DeploymentConfig, Endpoint, Hash28, HostAddr, MemoryChain, MemoryOutput, MemoryTx, NetworkKind,
    NodeDatum, NodeEntryState, OutputRef, ParametersDatum, PendingChange, PublisherEntry,
    RegistryIndex, RegistryRules, Slot, SnapshotError, TopicDatum, TopicEntryState, ViewError,
};
use crate::cip::registration::sign_proof;
use crate::cip::topic_id;
use crate::crypto::ed25519::{parse_public_key, Ed25519Signer};
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::PublicKey;
use crate::epoch::{
    derive_eta_deterministic, derive_eta_ledger, BeaconError, ChainStatus, EpochIndex,
    EpochRandomness, LedgerNonceSource, ManualClock, Narrowings, RegistrySnapshot, ScheduleError,
    SlotClock, TipNarrowing, WallClock,
};
use crate::profile::DeploymentId;
use crate::topic::TopicId;
use crate::topic_registry::PublicationPolicy;

// ---- the deployment of the tests ---------------------------------------------

const PARAMS: Hash28 = [0x50; 28];
const NODES: Hash28 = [0x4e; 28];
const TOPICS: Hash28 = [0x54; 28];
const OPERATOR: Hash28 = [0xa1; 28];
const OWNER: Hash28 = [0x0e; 28];
const DEPOSIT: u64 = 100;
const SEED: &[u8] = b"seed";

/// The parameters of most tests. Epoch 3 starts at slot 1000 and every
/// epoch lasts 100 slots; an epoch's randomness is fixed 10 slots before
/// it starts and its cutoff lies 5 slots before that. So epoch `e` starts
/// at `1000 + (e − 3) × 100` and its cutoff is 15 slots earlier: 985 for
/// epoch 3, 1085 for epoch 4.
fn parameters() -> ParametersDatum {
    ParametersDatum {
        node_registry: NODES,
        topic_registry: TOPICS,
        t_epoch: 100,
        anchor_epoch: EpochIndex::new(3),
        anchor_slot: Slot(1000),
        pending: None,
        authority: Authority::Authorised(Credential::Key([0xa7; 28])),
        cutoff_margin: 5,
        min_notice: 20,
        deposit: DEPOSIT,
        withdrawal_delay: 2,
        beacon: BeaconSource::Deterministic {
            seed: SEED.to_vec(),
            lead: 10,
        },
    }
}

fn start_of(epoch: u64) -> u64 {
    1000 + (epoch - 3) * 100
}

fn cutoff_of(epoch: u64) -> u64 {
    start_of(epoch) - 15
}

/// Parameters with the ledger epoch nonce for a beacon. Ledger epochs last
/// 1000 slots from slot 0, where ledger epoch 10 starts, and a nonce is
/// determined 100 slots before its ledger epoch. Epoch 3 starts at slot
/// 2000 and epochs last 100 slots, so epochs 3 to 12 start in ledger
/// epoch 12 and share the cutoff `2000 − 100 − 80 = 1820`; epoch 13 starts
/// in ledger epoch 13 and has the cutoff 2820. The least notice is the
/// longest lead of a cutoff, `999 + 100 + 80`.
fn ledger_parameters() -> ParametersDatum {
    ParametersDatum {
        anchor_slot: Slot(2000),
        cutoff_margin: 80,
        min_notice: 1179,
        beacon: BeaconSource::LedgerEpochNonce {
            zero_epoch: 10,
            zero_slot: 0,
            epoch_length: 1000,
            stabilisation_window: 100,
        },
        ..parameters()
    }
}

fn signer(n: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[n; 32])
}

/// The identity key of node `n`, as its 32 bytes.
fn node_id(n: u8) -> [u8; 32] {
    signer(n).public_key_bytes()
}

fn key(n: u8) -> PublicKey {
    PublicKey::new(node_id(n).to_vec())
}

fn keys(nodes: &[u8]) -> BTreeSet<PublicKey> {
    nodes.iter().copied().map(key).collect()
}

fn r(tx: u8, index: u32) -> OutputRef {
    OutputRef {
        tx_id: [tx; 32],
        index,
    }
}

/// The topic the genesis transaction creates: derived from its first
/// input.
fn topic_one() -> [u8; 32] {
    topic_id::derive(&r(0x01, 0))
}

/// A second topic, which the transaction `d1` creates.
fn topic_two() -> [u8; 32] {
    topic_id::derive(&r(0x02, 0))
}

fn endpoint(last: u8, port: u16) -> Endpoint {
    Endpoint {
        host: HostAddr::V4([192, 0, 2, last]),
        port,
    }
}

/// The registration of node `n` under the operator, with its proof and the
/// deposit, listing topic one.
fn registration(n: u8, endpoints: Vec<Endpoint>) -> NodeDatum {
    NodeDatum {
        node_id: node_id(n),
        pq_root: None,
        seq: 0,
        operator: Credential::Key(OPERATOR),
        topics: BTreeSet::from([topic_one()]),
        endpoints,
        deposit: DEPOSIT,
        registered_epoch: EpochIndex::new(3),
        state: NodeEntryState::Active,
        proof: sign_proof(&signer(n), &OPERATOR).expect("an Ed25519 signer"),
    }
}

fn topic_datum(id: [u8; 32], policy: DatumPolicy) -> TopicDatum {
    TopicDatum {
        topic_id: id,
        authority: crate::chain::TopicAuthority::of(Credential::Key(OWNER)),
        quorum: 1,
        pending: None,
        seq: 0,
        policy,
        retention: 3,
        state: TopicEntryState::Live,
    }
}

/// A restricted policy that lists the keys of these nodes.
fn listing(nodes: &[u8]) -> DatumPolicy {
    DatumPolicy::restricted_ed25519(nodes.iter().copied().map(node_id))
}

// ---- transactions ---------------------------------------------------------------

/// A transaction under construction. Its identifier is `id` repeated and
/// its outputs are numbered as they are added.
#[derive(Clone, Debug)]
struct Tx {
    id: u8,
    inputs: Vec<OutputRef>,
    outputs: Vec<MemoryOutput>,
    signers: Vec<Hash28>,
}

fn tx(id: u8) -> Tx {
    Tx {
        id,
        inputs: Vec::new(),
        outputs: Vec::new(),
        signers: Vec::new(),
    }
}

impl Tx {
    fn spends(mut self, tx: u8, index: u32) -> Self {
        self.inputs.push(r(tx, index));
        self
    }

    /// Signed by the operator of the tests' registrations.
    fn signed(mut self) -> Self {
        self.signers.push(OPERATOR);
        self
    }

    fn pays(mut self, payment: Hash28, lovelace: u64, datum: Vec<u8>) -> Self {
        self.outputs.push(MemoryOutput {
            payment,
            lovelace,
            tokens: Vec::new(),
            inline_datum: Some(datum),
        });
        self
    }

    fn parameters(self, datum: &ParametersDatum) -> Self {
        self.pays(PARAMS, 2, encode_parameters(datum))
    }

    fn node(self, datum: &NodeDatum) -> Self {
        self.pays(NODES, DEPOSIT, encode_node(datum))
    }

    fn topic(self, datum: &TopicDatum) -> Self {
        self.pays(TOPICS, 2, encode_topic(datum))
    }

    fn build(self) -> MemoryTx {
        MemoryTx {
            tx_hash: [self.id; 32],
            inputs: self.inputs,
            outputs: self.outputs,
            required_signers: self.signers,
        }
    }
}

/// The transaction `d0` that deploys: output 0 is the parameter output,
/// output 1 topic one, open, output 2 node 1 with one endpoint and output
/// 3 node 2 with none.
fn genesis_with(parameters: &ParametersDatum) -> Tx {
    tx(0xd0)
        .spends(0x01, 0)
        .signed()
        .parameters(parameters)
        .topic(&topic_datum(topic_one(), DatumPolicy::Open))
        .node(&registration(1, vec![endpoint(1, 3001)]))
        .node(&registration(2, Vec::new()))
}

fn genesis() -> Tx {
    genesis_with(&parameters())
}

/// The addresses the genesis transaction leaves at the horizon.
fn genesis_addresses() -> BTreeMap<PublicKey, Vec<Endpoint>> {
    BTreeMap::from([(key(1), vec![endpoint(1, 3001)]), (key(2), Vec::new())])
}

// ---- the source -------------------------------------------------------------------

/// One question the follower asked of its source.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Asked {
    Tip,
    BlockAt(u64),
    Transactions {
        watched: usize,
        after: u64,
        upto: u64,
    },
    BlockAfter(Slot),
    Nonce(u64),
}

/// A kind of question, for a fault to be put on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Question {
    Tip,
    BlockAt,
    Transactions,
    BlockAfter,
    Nonce,
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The source does not answer.
    Away,
    /// The source says that the history it gave is no longer its chain.
    RolledBack(u64),
}

type RewriteTxs = Box<dyn FnMut(usize, Vec<ChainTx>) -> Vec<ChainTx> + Send>;
type RewriteBlock = Box<dyn FnMut(BlockRef) -> BlockRef + Send>;

/// What a test has its source do beside answering from the chain.
#[derive(Default)]
struct Script {
    /// Every question asked, in order.
    asked: Vec<Asked>,
    /// The questions of this kind are answered with the fault.
    fault: Option<(Question, Fault)>,
    /// Changes the transactions of an answer. It is given how many answers
    /// to that question came before.
    rewrite_txs: Option<RewriteTxs>,
    /// Changes the block of an answer.
    rewrite_block: Option<RewriteBlock>,
    answers: usize,
    /// A range of transactions with more than this many is refused as
    /// too large, as the indexer reader refuses one.
    most_txs: Option<usize>,
    /// The ranges refused as too large, `(after, upto)`.
    too_large: Vec<(u64, u64)>,
    /// What the source finds a beacon's descriptor to differ in from its
    /// network.
    mismatch: Option<String>,
    /// Once this many ranges of transactions are answered, the source says
    /// that its history changed from the height given.
    rolled_back_after: Option<(usize, u64)>,
    /// The source names as its tip the block this many below it, as an
    /// indexer that lags behind the chain does.
    lag: u64,
}

const AWAY: &str = "the source is away";

/// A chain in memory behind a handle, so that a test keeps writing to the
/// chain its follower reads, with the questions noted and faults on
/// request. It answers for ledger epoch nonces too.
#[derive(Clone)]
struct Source {
    chain: Arc<Mutex<MemoryChain>>,
    script: Arc<Mutex<Script>>,
}

impl Source {
    fn new(network: NetworkKind) -> Self {
        let anchor = ClockAnchor {
            slot: Slot(0),
            unix_ms: 0,
            slot_length_ms: 1000,
        };
        Self {
            chain: Arc::new(Mutex::new(MemoryChain::new(anchor, network))),
            script: Arc::new(Mutex::new(Script::default())),
        }
    }

    fn chain(&self) -> MutexGuard<'_, MemoryChain> {
        self.chain.lock().expect("no test panics with the chain")
    }

    fn script(&self) -> MutexGuard<'_, Script> {
        self.script.lock().expect("no test panics with the script")
    }

    fn ask(&self, asked: Asked, question: Question) -> Result<(), ChainError> {
        let mut script = self.script();
        script.asked.push(asked);
        match script.fault {
            Some((on, Fault::Away)) if on == question => {
                Err(ChainError::Unavailable(AWAY.to_owned()))
            }
            Some((on, Fault::RolledBack(height))) if on == question => {
                Err(ChainError::DeepRollback { height })
            }
            _ => Ok(()),
        }
    }

    fn fail(&self, question: Question, fault: Fault) {
        self.script().fault = Some((question, fault));
    }

    /// From here on the source names as its tip the block `by` below it.
    fn lag(&self, by: u64) {
        self.script().lag = by;
    }

    fn recover(&self) {
        let mut script = self.script();
        script.fault = None;
        script.rewrite_txs = None;
        script.rewrite_block = None;
    }

    /// The questions asked since the last call.
    fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut self.script().asked)
    }

    /// The questions for transactions asked since the last call.
    fn fetches(&self) -> Vec<Asked> {
        self.asked()
            .into_iter()
            .filter(|asked| matches!(asked, Asked::Transactions { .. }))
            .collect()
    }
}

impl ChainSource for Source {
    fn network(&self) -> NetworkKind {
        self.chain().network()
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        self.chain().clock_anchor()
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.ask(Asked::Tip, Question::Tip)?;
        let lag = self.script().lag;
        let mut chain = self.chain();
        let tip = chain.tip()?;
        match lag {
            0 => Ok(tip),
            lag => chain.block_at(tip.height.saturating_sub(lag)),
        }
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.ask(Asked::BlockAt(height), Question::BlockAt)?;
        let block = self.chain().block_at(height)?;
        Ok(match &mut self.script().rewrite_block {
            Some(rewrite) => rewrite(block),
            None => block,
        })
    }

    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        let asked = Asked::Transactions {
            watched: watched.len(),
            after,
            upto,
        };
        self.ask(asked, Question::Transactions)?;
        let rolled_back = {
            let script = self.script();
            script
                .rolled_back_after
                .filter(|(answers, _)| script.answers >= *answers)
        };
        if let Some((_, height)) = rolled_back {
            return Err(ChainError::DeepRollback { height });
        }
        let txs = self.chain().transactions(watched, after, upto)?;
        let mut script = self.script();
        if script.most_txs.is_some_and(|most| txs.len() > most) {
            script.too_large.push((after, upto));
            return Err(ChainError::RangeTooLarge { after, upto });
        }
        let before = script.answers;
        script.answers += 1;
        Ok(match &mut script.rewrite_txs {
            Some(rewrite) => rewrite(before, txs),
            None => txs,
        })
    }

    fn beacon_mismatch(&mut self, _beacon: &BeaconSource) -> Result<Option<String>, ChainError> {
        Ok(self.script().mismatch.clone())
    }

    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.ask(Asked::BlockAfter(slot), Question::BlockAfter)?;
        self.chain().ensure_block_after(slot)
    }
}

impl LedgerNonceSource for Source {
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError> {
        self.ask(Asked::Nonce(ledger_epoch), Question::Nonce)?;
        self.chain().ledger_epoch_nonce(ledger_epoch)
    }
}

// ---- what a poll gave, in a form that can be compared ---------------------------

#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)] // a test's handful of values, compared and dropped
enum Seen {
    Inputs {
        epoch: u64,
        start: u64,
        end: u64,
        eta: EpochRandomness,
        snapshot: RegistrySnapshot,
        narrowings: Narrowings,
    },
    Tip {
        horizon: BlockRef,
        narrowings: Vec<(u64, Narrowings)>,
    },
    Status(ChainStatus),
    Addresses(BTreeMap<PublicKey, Vec<Endpoint>>),
    Keys(BTreeSet<PublicKey>),
    Refused(String),
}

fn seen(outputs: &[FollowerOutput]) -> Vec<Seen> {
    outputs
        .iter()
        .map(|output| match output {
            FollowerOutput::Inputs(inputs) => Seen::Inputs {
                epoch: inputs.index.get(),
                start: inputs.start_slot.0,
                end: inputs.end_slot.0,
                eta: inputs.eta,
                snapshot: (*inputs.snapshot).clone(),
                narrowings: (*inputs.narrowings).clone(),
            },
            FollowerOutput::Tip(view) => Seen::Tip {
                horizon: view.horizon,
                narrowings: view
                    .narrowings
                    .iter()
                    .map(|(epoch, narrowings)| (epoch.get(), (**narrowings).clone()))
                    .collect(),
            },
            FollowerOutput::Status(status) => Seen::Status(status.clone()),
            FollowerOutput::Addresses(addresses) => Seen::Addresses(addresses.clone()),
            FollowerOutput::SnapshotKeys(keys) => Seen::Keys((**keys).clone()),
            FollowerOutput::Refused(reason) => Seen::Refused(reason.clone()),
        })
        .collect()
}

fn healthy(horizon: BlockRef) -> Seen {
    Seen::Status(ChainStatus::Healthy { horizon })
}

fn unreadable(epoch: u64) -> Seen {
    Seen::Status(ChainStatus::ParameterUnreadable {
        epoch: EpochIndex::new(epoch),
    })
}

fn inconsistent(epoch: u64) -> Seen {
    Seen::Status(ChainStatus::ScheduleInconsistent {
        epoch: EpochIndex::new(epoch),
    })
}

fn diverged(epoch: u64) -> Seen {
    Seen::Status(ChainStatus::SnapshotDiverged {
        epoch: EpochIndex::new(epoch),
    })
}

fn rolled_back(height: u64) -> Seen {
    Seen::Status(ChainStatus::DeepRollback { height })
}

/// The epochs whose inputs are among `seen`, in the order given.
fn epochs_given(seen: &[Seen]) -> Vec<u64> {
    seen.iter()
        .filter_map(|seen| match seen {
            Seen::Inputs { epoch, .. } => Some(*epoch),
            _ => None,
        })
        .collect()
}

fn is_unavailable(seen: &Seen) -> bool {
    matches!(seen, Seen::Status(ChainStatus::Unavailable { reason }) if !reason.is_empty())
}

// ---- what the follower should have read, computed apart from it -----------------

fn deployment() -> DeploymentId {
    DeploymentId::from_script_hash(PARAMS)
}

/// The registries after every transaction of the chain in a block up to
/// `height` and in a slot up to `slot`, read by an index of the test's
/// own.
fn registries(source: &Source, height: u64, slot: Slot) -> RegistryIndex {
    let config = DeploymentConfig {
        parameter_script: PARAMS,
        parameter_token: None,
    };
    let mut index = RegistryIndex::new(config, Arc::new(CipRules));
    let txs = source
        .chain()
        .transactions(&[PARAMS, NODES, TOPICS], 0, height)
        .expect("a height of the chain");
    for tx in txs.iter().filter(|tx| tx.slot <= slot) {
        index.apply(tx).expect("the chain's order");
    }
    index
}

/// The registries at the registration cutoff `cutoff`, on the chain as it
/// stands.
fn registries_at(source: &Source, cutoff: u64) -> RegistryIndex {
    let tip = source.chain().tip().expect("a tip").height;
    registries(source, tip, Slot(cutoff))
}

fn snapshot_at(source: &Source, cutoff: u64) -> RegistrySnapshot {
    let view = registries_at(source, cutoff).view().expect("a view");
    build_snapshot(&view, deployment(), Slot(cutoff)).expect("a snapshot")
}

/// The addresses of the entries of `index`.
fn addresses_of(index: &RegistryIndex) -> BTreeMap<PublicKey, Vec<Endpoint>> {
    index
        .view()
        .expect("a view")
        .nodes
        .iter()
        .map(|(id, datum)| (PublicKey::new(id.to_vec()), datum.endpoints.clone()))
        .collect()
}

fn eta_of(epoch: u64) -> EpochRandomness {
    derive_eta_deterministic(&PARAMS, SEED, EpochIndex::new(epoch))
}

/// The inputs of epoch `epoch` under the parameters of the tests, from the
/// chain as it stands, with these narrowings.
fn inputs_with(source: &Source, epoch: u64, narrowings: Narrowings) -> Seen {
    Seen::Inputs {
        epoch,
        start: start_of(epoch),
        end: start_of(epoch) + 100,
        eta: eta_of(epoch),
        snapshot: snapshot_at(source, cutoff_of(epoch)),
        narrowings,
    }
}

fn inputs(source: &Source, epoch: u64) -> Seen {
    inputs_with(source, epoch, Narrowings::new())
}

fn topic(id: [u8; 32]) -> TopicId {
    TopicId::from_id(id)
}

/// The narrowing that these policy states leave, observed in this order.
fn narrowed(policies: &[PublicationPolicy]) -> TipNarrowing {
    let mut narrowing = TipNarrowing::default();
    for policy in policies {
        narrowing.observe(policy);
    }
    narrowing
}

fn restricted_to(nodes: &[u8]) -> PublicationPolicy {
    PublicationPolicy::Restricted(keys(nodes))
}

// ---- a follower, its chain and its clock -----------------------------------------

struct World {
    source: Source,
    wall: Arc<ManualClock>,
    clock: SlotClock,
    core: FollowerCore,
}

fn config(confirmation_depth: u64, prepare_ahead: u64) -> FollowerConfig {
    FollowerConfig {
        deployment: DeploymentConfig {
            parameter_script: PARAMS,
            parameter_token: None,
        },
        confirmation_depth,
        poll_interval: Duration::from_millis(200),
        prepare_ahead,
    }
}

impl World {
    fn with(source: Source, config: FollowerConfig, rules: Arc<dyn RegistryRules>) -> Self {
        let anchor = source.chain().clock_anchor().expect("an anchor");
        let nonces: Box<dyn LedgerNonceSource> = Box::new(source.clone());
        Self {
            core: FollowerCore::new(config, rules, Some(nonces)),
            clock: SlotClock::new(anchor).expect("slots of a second"),
            wall: Arc::new(ManualClock::new(0)),
            source,
        }
    }

    /// A follower of a devnet chain with no block.
    fn new(confirmation_depth: u64, prepare_ahead: u64) -> Self {
        Self::with(
            Source::new(NetworkKind::Devnet),
            config(confirmation_depth, prepare_ahead),
            Arc::new(CipRules),
        )
    }

    /// A follower that reads to the tip and prepares one epoch ahead, on a
    /// chain whose first block, in slot 900, deploys.
    fn deployed() -> Self {
        let world = Self::new(0, 1);
        world.block(900, vec![genesis()]);
        world
    }

    /// Another follower of the same chain, which has read nothing.
    fn second(&self, confirmation_depth: u64, prepare_ahead: u64) -> Self {
        Self::with(
            self.source.clone(),
            config(confirmation_depth, prepare_ahead),
            Arc::new(CipRules),
        )
    }

    fn block(&self, slot: u64, txs: Vec<Tx>) -> BlockRef {
        let txs = txs.into_iter().map(Tx::build).collect();
        self.source.chain().push_block(Slot(slot), txs)
    }

    /// Moves the wall clock forward to the start of `slot`.
    fn wall_to(&self, slot: u64) {
        let target = self.clock.unix_ms_of(Slot(slot));
        let now = self.wall.now_unix_ms();
        assert!(target >= now, "the clock of the tests only goes forward");
        self.wall.advance(target - now);
    }

    fn wall_slot(&self) -> Slot {
        self.clock.slot_at(self.wall.now_unix_ms())
    }

    fn poll_raw(&mut self) -> Vec<FollowerOutput> {
        let wall_slot = self.wall_slot();
        self.core.step(&mut self.source, wall_slot)
    }

    /// One poll at the wall clock's slot.
    fn poll(&mut self) -> Vec<Seen> {
        seen(&self.poll_raw())
    }

    /// One poll with the wall clock moved forward to `slot`.
    fn poll_at(&mut self, slot: u64) -> Vec<Seen> {
        self.wall_to(slot);
        self.poll()
    }

    /// One poll that is told the wall clock reads `slot`, whatever the
    /// clock of the test reads.
    fn poll_told(&mut self, slot: u64) -> Vec<Seen> {
        seen(&self.core.step(&mut self.source, Slot(slot)))
    }
}

// ---- a deployment the node does not take part in -------------------------------------

/// A follower on `network` of a chain whose first block deploys with
/// `parameters`, polled once in slot 950.
fn first_poll(network: NetworkKind, parameters: &ParametersDatum) -> (World, Vec<Seen>) {
    let mut world = World::with(Source::new(network), config(0, 1), Arc::new(CipRules));
    world.block(900, vec![genesis_with(parameters)]);
    let seen = world.poll_at(950);
    (world, seen)
}

fn refused(seen: &[Seen]) -> Option<&str> {
    match seen.last() {
        Some(Seen::Refused(reason)) => Some(reason),
        _ => None,
    }
}

// The deployments of these tests are taken: the deterministic beacon on
// a devnet, and the ledger's with a margin at its floor's side and a
// least notice equal to the longest lead of a cutoff.
#[test]
fn the_deployments_of_these_tests_are_taken() {
    let cardano = NetworkKind::Cardano { magic: 2 };
    for (network, parameters) in [
        (NetworkKind::Devnet, parameters()),
        (cardano, ledger_parameters()),
        (
            NetworkKind::Devnet,
            ParametersDatum {
                min_notice: 15,
                ..parameters()
            },
        ),
    ] {
        let (_, seen) = first_poll(network, &parameters);
        assert_eq!(refused(&seen), None, "{parameters:?}");
    }
}

// A deployment whose parameters break a rule of the beacon, or whose
// descriptor is not the network's, is refused at the first poll that
// reads them: last, after what came before, and nothing is asked again.
#[test]
fn a_deployment_that_breaks_a_rule_of_its_beacon_is_refused() {
    let cardano = NetworkKind::Cardano { magic: 2 };
    let cases = [
        // The deterministic beacon on a Cardano network.
        (cardano, parameters(), "devnet only"),
        // A margin below ⌈3 · 100 / 4⌉ = 75.
        (
            cardano,
            ParametersDatum {
                cutoff_margin: 74,
                min_notice: 1173,
                ..ledger_parameters()
            },
            "below the least this beacon allows, 75",
        ),
        // A least notice below the longest lead, under either source.
        (
            cardano,
            ParametersDatum {
                min_notice: 1178,
                ..ledger_parameters()
            },
            "1179 slots",
        ),
        (
            NetworkKind::Devnet,
            ParametersDatum {
                min_notice: 14,
                ..parameters()
            },
            "15 slots",
        ),
    ];
    for (network, parameters, says) in cases {
        let (mut world, seen) = first_poll(network, &parameters);
        let reason = refused(&seen).unwrap_or_else(|| panic!("{parameters:?}: {seen:?}"));
        assert!(reason.contains(says), "{reason}");
        assert!(!seen.iter().any(|seen| matches!(seen, Seen::Inputs { .. })));
        world.source.asked();
        assert_eq!(world.poll_at(1_500), Vec::new());
        assert_eq!(world.source.asked(), Vec::new());
    }

    // A descriptor the source finds is not its network's.
    let world = World::with(Source::new(cardano), config(0, 1), Arc::new(CipRules));
    world.source.script().mismatch = Some("a ledger epoch of 1000 slots".to_owned());
    let mut world = world;
    world.block(900, vec![genesis_with(&ledger_parameters())]);
    let seen = world.poll_at(950);
    let reason = refused(&seen).expect("refused");
    assert!(reason.contains("inconsistent with the network"), "{reason}");
    assert!(reason.contains("a ledger epoch of 1000 slots"), "{reason}");
}

// ---- ranges the source refuses as too large -----------------------------------------

/// A deployed chain with a registration in each of the blocks 2 to 9.
fn dense_world() -> World {
    let world = World::deployed();
    for n in 2..10_u8 {
        world.block(
            900 + 10 * u64::from(n),
            vec![tx(0x30 + n)
                .signed()
                .node(&registration(n, vec![endpoint(n, 3000)]))],
        );
    }
    world
}

/// The ranges of transactions asked for since the last call, `(after,
/// upto)`.
fn ranges(source: &Source) -> Vec<(u64, u64)> {
    source
        .fetches()
        .into_iter()
        .filter_map(|asked| match asked {
            Asked::Transactions { after, upto, .. } => Some((after, upto)),
            _ => None,
        })
        .collect()
}

// A source that answers no range with more than two transactions has the
// whole history read in windows that halve at each refusal, from height
// 0: what the follower makes of it is what it makes of the same chain
// read at once. On the next poll the windows go on from the width the
// reader came to, and widen only after a run of answers, so the source
// refuses at most one window in that many.
#[test]
fn a_range_the_source_refuses_as_too_large_is_read_in_halved_windows() {
    let mut reference = dense_world();
    let whole = reference.poll_at(1_000);
    let mut world = reference.second(0, 1);
    world.source.asked();
    world.source.script().most_txs = Some(2);

    assert_eq!(world.poll_told(1_000), whole);
    let asked = ranges(&world.source);
    let refused = world.source.script().too_large.clone();
    assert_eq!(
        refused.first(),
        Some(&(0, 9)),
        "the first range is the whole"
    );
    assert!(refused.iter().all(|range| asked.contains(range)));
    // What was answered covers the history once, in order.
    let answered: Vec<(u64, u64)> = asked
        .iter()
        .filter(|range| !refused.contains(range))
        .copied()
        .collect();
    // A range is asked for twice where its answer named the registries
    // (`the_range_that_names_the_registries_is_fetched_again_with_them`).
    let mut from = 0;
    let mut last = None;
    for range in &answered {
        assert!(range.0 == from || Some(range) == last, "{answered:?}");
        from = range.1;
        last = Some(range);
    }
    assert_eq!(from, 9);
    assert_eq!(
        addresses_of(world.core.registries()),
        addresses_of(reference.core.registries())
    );

    // The next blocks are read in the windows the reader has come to.
    for n in 10..14_u8 {
        world.block(
            900 + 10 * u64::from(n),
            vec![tx(0x30 + n)
                .signed()
                .node(&registration(n, vec![endpoint(n, 3000)]))],
        );
    }
    world.poll_told(1_100);
    let asked = [asked, ranges(&world.source)].concat();
    assert_widened_only_after_a_run(&asked, &world.source.script().too_large);
}

/// Of the ranges `asked` in turn, those the source `refused` come at the
/// first read, before any was answered, or right after another refused,
/// as the window halves, or after a run of answered windows: the reader
/// widens only then. A range asked twice in a row, as the registries are
/// named, is one window.
fn assert_widened_only_after_a_run(asked: &[(u64, u64)], refused: &[(u64, u64)]) {
    let mut answered = None::<u32>;
    let mut last = None;
    for range in asked {
        if last == Some(range) {
            continue;
        }
        last = Some(range);
        if refused.contains(range) {
            if let Some(run) = answered.filter(|run| *run > 0) {
                assert!(
                    run >= super::WIDEN_AFTER,
                    "widened after {run} answers: {asked:?}"
                );
            }
            answered = Some(0);
        } else {
            answered = answered.map(|run| run + 1);
        }
    }
}

// A window cut short by the target is no answer to the width: polls that
// each find a block or two do not widen the window.
#[test]
fn windows_cut_short_by_the_target_do_not_widen_the_window() {
    let mut world = dense_world();
    world.source.script().most_txs = Some(2);
    world.poll_at(1_000);
    let (width, _) = world.core.window.expect("a window");
    assert!(width > 1, "a window of more than one block");
    for n in 0..(4 * u64::from(super::WIDEN_AFTER)) {
        world.block(1_000 + n, Vec::new());
        world.poll_at(1_000 + n + 1);
    }
    assert_eq!(world.core.window.map(|(window, _)| window), Some(width));
}

// A deep rollback met after some windows were read throws the whole read
// away: the addresses it took in are not handed on.
#[test]
fn a_rollback_met_between_windows_hands_on_nothing_of_the_read() {
    let mut world = dense_world();
    world.source.script().most_txs = Some(2);
    // The first window is answered twice, as the parameters name the
    // registries; the second once, and the third meets the rollback.
    world.source.script().rolled_back_after = Some((4, 5));
    let seen = world.poll_at(1_000);
    assert!(world.source.script().answers >= 4, "windows were answered");
    assert_eq!(seen, vec![rolled_back(5)]);
}

// After a stretch dense with registrations has narrowed the windows, a
// sparse stretch is read in windows that widen again.
#[test]
fn after_a_dense_stretch_the_windows_widen_again() {
    let mut world = dense_world();
    world.source.script().most_txs = Some(2);
    world.poll_at(1_000);
    let refused = std::mem::take(&mut world.source.script().too_large);
    let (after, upto) = *refused.last().expect("a refusal");
    let narrowest = (upto - after) / 2;
    world.source.asked();
    for n in 0..64_u64 {
        world.block(1_000 + n, Vec::new());
    }

    world.poll_at(1_100);
    let asked = ranges(&world.source);
    let widest = asked
        .iter()
        .map(|(after, upto)| upto - after)
        .max()
        .expect("ranges asked");
    assert!(widest >= 8 * narrowest, "{asked:?}");
    assert!(world.source.script().too_large.is_empty());
    // Far fewer requests than blocks.
    assert!(asked.len() < 32, "{asked:?}");
}

// After a deep rollback the chain is read again from height 0, in the
// windows the source answers.
#[test]
fn after_a_deep_rollback_the_history_is_read_again_in_windows() {
    let mut world = dense_world();
    world.source.script().most_txs = Some(2);
    world.poll_at(1_000);
    let read = addresses_of(world.core.registries());
    world.source.chain().rollback_to(8);
    let b9 = world.block(995, Vec::new());
    let before = ranges(&world.source);

    let seen = world.poll();
    assert_eq!(seen.first(), Some(&rolled_back(9)));
    assert!(seen.contains(&healthy(b9)));
    let asked = ranges(&world.source);
    assert_eq!(asked.first().map(|(after, _)| *after), Some(0));
    assert_widened_only_after_a_run(&[before, asked].concat(), &world.source.script().too_large);
    let mut without_nine = read;
    without_nine.remove(&key(9));
    assert_eq!(addresses_of(world.core.registries()), without_nine);
}

// ---- the horizon and the confirmation depth ---------------------------------------

#[test]
fn nothing_is_read_above_the_confirmation_depth() {
    let mut world = World::new(2, 1);
    let b1 = world.block(900, vec![genesis()]);
    world.block(910, Vec::new());

    // The tip is at height 2, so nothing is confirmed: the horizon is the
    // chain before any block, and the deployment has not been read.
    let genesis_block = world.source.chain().block_at(0).expect("the chain's start");
    assert_eq!(
        world.poll_at(950),
        vec![healthy(genesis_block), unreadable(0)]
    );
    assert_eq!(
        world.core.registries().view(),
        Err(ViewError::ParameterAbsent)
    );

    // With a third block the first is two below the tip.
    world.block(
        920,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    assert_eq!(
        world.poll(),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );

    // Node 3 registered in block 3. It is read when block 5 is there.
    let b2 = world.source.chain().block_at(2).expect("block 2");
    world.block(930, Vec::new());
    assert_eq!(world.poll(), vec![healthy(b2)]);
    let b3 = world.source.chain().block_at(3).expect("block 3");
    world.block(940, Vec::new());
    let mut with_three = genesis_addresses();
    with_three.insert(key(3), vec![endpoint(3, 3003)]);
    assert_eq!(world.poll(), vec![Seen::Addresses(with_three), healthy(b3)]);
}

#[test]
fn a_poll_that_finds_no_new_block_reads_nothing_again() {
    let mut world = World::deployed();
    let b1 = world.source.chain().tip().expect("a tip");
    assert_eq!(
        world.poll_at(950),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );
    world.source.asked();

    // It asks for the tip, and whether the block it read is still there.
    assert_eq!(world.poll(), vec![healthy(b1)]);
    assert_eq!(world.source.asked(), vec![Asked::Tip, Asked::BlockAt(1)]);
}

#[test]
fn a_rollback_within_the_confirmation_depth_changes_nothing() {
    let mut world = World::new(2, 1);
    let b1 = world.block(900, vec![genesis()]);
    world.block(910, Vec::new());
    world.block(
        920,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    assert_eq!(
        world.poll_at(950),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );

    // The two blocks above the horizon go, and the tip is at the horizon.
    world.source.chain().rollback_to(1);
    assert_eq!(world.poll(), vec![healthy(b1)]);

    // Other blocks take their place, without node 3.
    world.block(911, Vec::new());
    world.block(921, Vec::new());
    assert_eq!(world.poll(), vec![healthy(b1)]);
    let b2 = world.source.chain().block_at(2).expect("block 2");
    world.block(931, Vec::new());
    world.block(941, Vec::new());
    let b3 = world.source.chain().block_at(3).expect("block 3");
    assert_ne!(b2.slot, Slot(910));
    assert_eq!(world.poll(), vec![healthy(b3)]);
    assert_eq!(
        addresses_of(world.core.registries()),
        genesis_addresses(),
        "node 3 was in a block that never was confirmed",
    );
}

// ---- which credentials are watched, and the second fetch --------------------------

#[test]
fn the_range_that_names_the_registries_is_fetched_again_with_them() {
    let mut world = World::new(0, 1);
    world.block(900, vec![genesis()]);
    // A registration that touches the node registry alone, in the range
    // that also holds the parameter output.
    world.block(
        910,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    let b2 = world.source.chain().tip().expect("a tip");

    let mut all = genesis_addresses();
    all.insert(key(3), vec![endpoint(3, 3003)]);
    assert_eq!(
        world.poll_at(950),
        vec![Seen::Addresses(all.clone()), healthy(b2)],
    );
    assert_eq!(
        world.source.fetches(),
        vec![
            Asked::Transactions {
                watched: 1,
                after: 0,
                upto: 2
            },
            Asked::Transactions {
                watched: 3,
                after: 0,
                upto: 2
            },
        ],
    );
    assert_eq!(
        world.core.registries().watched(),
        vec![PARAMS, NODES, TOPICS]
    );

    // From then on a range is fetched once.
    world.block(
        920,
        vec![tx(0x31)
            .signed()
            .node(&registration(4, vec![endpoint(4, 3004)]))],
    );
    all.insert(key(4), vec![endpoint(4, 3004)]);
    let b3 = world.source.chain().tip().expect("a tip");
    assert_eq!(world.poll(), vec![Seen::Addresses(all), healthy(b3)]);
    assert_eq!(
        world.source.fetches(),
        vec![Asked::Transactions {
            watched: 3,
            after: 2,
            upto: 3
        }],
    );
}

#[test]
fn with_one_script_for_all_three_a_range_is_fetched_once() {
    let mut world = World::new(0, 1);
    let one_script = ParametersDatum {
        node_registry: PARAMS,
        topic_registry: PARAMS,
        ..parameters()
    };
    world.block(
        900,
        vec![tx(0xd0)
            .spends(0x01, 0)
            .signed()
            .parameters(&one_script)
            .pays(
                PARAMS,
                DEPOSIT,
                encode_node(&registration(1, vec![endpoint(1, 3001)])),
            )],
    );
    let b1 = world.source.chain().tip().expect("a tip");
    assert_eq!(
        world.poll_at(950),
        vec![
            Seen::Addresses(BTreeMap::from([(key(1), vec![endpoint(1, 3001)])])),
            healthy(b1),
        ],
    );
    assert_eq!(
        world.source.fetches(),
        vec![Asked::Transactions {
            watched: 1,
            after: 0,
            upto: 1
        }],
    );
}

#[test]
fn a_source_whose_two_answers_for_one_range_differ_is_not_followed() {
    let mut world = World::deployed();
    // The second answer for the range has no transaction: the parameter
    // output of the first is gone from it.
    world.source.script().rewrite_txs = Some(Box::new(
        |before, txs| {
            if before == 1 {
                Vec::new()
            } else {
                txs
            }
        },
    ));
    let outputs = world.poll_at(950);
    assert_eq!(outputs.len(), 1);
    assert!(is_unavailable(&outputs[0]), "{outputs:?}");
    assert_eq!(world.source.fetches().len(), 2);
    assert_eq!(
        world.core.registries().view(),
        Err(ViewError::ParameterAbsent)
    );

    // The range is read from its start at the next poll.
    world.source.recover();
    let b1 = world.source.chain().tip().expect("a tip");
    assert_eq!(
        world.poll(),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );
}

// ---- what a source may not answer --------------------------------------------------

/// A world whose follower has read the deployment in block 1 and whose
/// chain has a registration of node 3 in block 2 that it has not read.
fn with_a_block_to_read() -> (World, BlockRef) {
    let mut world = World::deployed();
    let b1 = world.source.chain().tip().expect("a tip");
    assert_eq!(
        world.poll_at(950),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );
    let b2 = world.block(
        910,
        vec![
            tx(0x30)
                .signed()
                .node(&registration(3, vec![endpoint(3, 3003)])),
            tx(0x31)
                .signed()
                .node(&registration(4, vec![endpoint(4, 3004)])),
        ],
    );
    (world, b2)
}

/// After an answer the follower refused, the same range read from a
/// source that answers as the chain is: everything the block holds.
fn reads_the_block_once_the_source_recovers(world: &mut World, b2: BlockRef) {
    world.source.recover();
    let mut all = genesis_addresses();
    all.insert(key(3), vec![endpoint(3, 3003)]);
    all.insert(key(4), vec![endpoint(4, 3004)]);
    assert_eq!(world.poll(), vec![Seen::Addresses(all), healthy(b2)]);
}

/// The follower refuses the answer: it says the source is unavailable and
/// nothing else, and the registries it holds are as they were.
fn refuses_the_answer(world: &mut World) {
    let outputs = world.poll();
    assert_eq!(outputs.len(), 1, "{outputs:?}");
    assert!(is_unavailable(&outputs[0]), "{outputs:?}");
    assert_eq!(addresses_of(world.core.registries()), genesis_addresses());
}

#[test]
fn transactions_out_of_the_chain_s_order_are_not_applied() {
    let (mut world, b2) = with_a_block_to_read();
    world.source.script().rewrite_txs = Some(Box::new(|_, mut txs| {
        txs.reverse();
        txs
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

#[test]
fn a_transaction_of_a_block_above_the_range_is_refused() {
    let (mut world, b2) = with_a_block_to_read();
    world.source.script().rewrite_txs = Some(Box::new(|_, mut txs| {
        txs[1].position.height = 3;
        txs
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

#[test]
fn a_transaction_of_a_block_already_read_is_refused() {
    let (mut world, b2) = with_a_block_to_read();
    // Block 1 was read, and its one transaction has the index 0: a
    // transaction at index 5 of that block follows it in the chain's
    // order, and would be applied as if the block had held it.
    world.source.script().rewrite_txs = Some(Box::new(|_, mut txs| {
        txs[0].position.height = 1;
        txs[0].position.tx_index = 5;
        txs
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

#[test]
fn a_transaction_in_a_slot_before_the_horizon_s_is_refused() {
    let (mut world, b2) = with_a_block_to_read();
    // The horizon is in slot 900. A transaction in slot 899 would have had
    // to be read with it.
    world.source.script().rewrite_txs = Some(Box::new(|_, mut txs| {
        txs[0].slot = Slot(899);
        txs
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

#[test]
fn a_transaction_in_a_slot_after_the_new_horizon_s_is_refused() {
    let (mut world, b2) = with_a_block_to_read();
    world.source.script().rewrite_txs = Some(Box::new(|_, mut txs| {
        txs[1].slot = Slot(911);
        txs
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

#[test]
fn transactions_whose_slots_go_back_are_refused() {
    let (mut world, b2) = with_a_block_to_read();
    world.block(912, Vec::new());
    let b3 = world.source.chain().tip().expect("a tip");
    // Both slots lie between the two horizons, 900 and 912.
    world.source.script().rewrite_txs = Some(Box::new(|_, mut txs| {
        txs[0].slot = Slot(911);
        txs[1].slot = Slot(910);
        txs
    }));
    refuses_the_answer(&mut world);
    assert_ne!(b2, b3);
    reads_the_block_once_the_source_recovers(&mut world, b3);
}

#[test]
fn a_block_of_another_height_than_asked_for_is_refused() {
    let (mut world, b2) = with_a_block_to_read();
    world.source.script().rewrite_block = Some(Box::new(|mut block| {
        block.height += 1;
        block
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

#[test]
fn a_horizon_with_nothing_in_it_in_a_slot_before_the_last_is_refused() {
    let mut world = World::deployed();
    let b1 = world.source.chain().tip().expect("a tip");
    assert_eq!(
        world.poll_at(950),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );
    // No transaction is there to be in the wrong slot: the block is.
    let b2 = world.block(910, Vec::new());
    world.source.script().rewrite_block = Some(Box::new(|mut block| {
        if block.height == 2 {
            block.slot = Slot(899);
        }
        block
    }));
    let outputs = world.poll();
    assert_eq!(outputs.len(), 1, "{outputs:?}");
    assert!(is_unavailable(&outputs[0]), "{outputs:?}");

    world.source.recover();
    assert_eq!(world.poll(), vec![healthy(b2)]);
}

#[test]
fn a_horizon_in_a_slot_before_the_last_is_refused() {
    let (mut world, b2) = with_a_block_to_read();
    world.source.script().rewrite_block = Some(Box::new(|mut block| {
        if block.height == 2 {
            block.slot = Slot(899);
        }
        block
    }));
    refuses_the_answer(&mut world);
    reads_the_block_once_the_source_recovers(&mut world, b2);
}

// ---- addresses ---------------------------------------------------------------------

#[test]
fn addresses_are_given_when_they_change_and_not_otherwise() {
    let mut world = World::deployed();
    let b1 = world.source.chain().tip().expect("a tip");
    assert_eq!(
        world.poll_at(950),
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)],
    );

    // A block with nothing in it, and one that changes a topic's policy.
    let b2 = world.block(951, Vec::new());
    assert_eq!(world.poll(), vec![healthy(b2)]);
    let b3 = world.block(
        952,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    assert_eq!(world.poll(), vec![healthy(b3)]);

    // Node 1 lists other endpoints: its entry is spent and made again.
    let moved = vec![endpoint(9, 4000), endpoint(1, 3001)];
    let b4 = world.block(
        953,
        vec![tx(0x41)
            .spends(0xd0, 2)
            .signed()
            .node(&registration(1, moved.clone()))],
    );
    let after_move = BTreeMap::from([(key(1), moved.clone()), (key(2), Vec::new())]);
    assert_eq!(
        world.poll(),
        vec![Seen::Addresses(after_move.clone()), healthy(b4)],
    );

    // Node 1 retires. A withdrawing entry is an entry until its output is
    // spent, with the endpoints it lists: nothing changes.
    let retired = NodeDatum {
        state: NodeEntryState::Withdrawing {
            claimable_from: EpochIndex::new(9),
        },
        ..registration(1, moved)
    };
    let b5 = world.block(954, vec![tx(0x42).spends(0x41, 0).signed().node(&retired)]);
    assert_eq!(world.poll(), vec![healthy(b5)]);

    // Its deposit is claimed: the output is spent and nothing takes its
    // place.
    let b6 = world.block(955, vec![tx(0x43).spends(0x42, 0).signed()]);
    assert_eq!(
        world.poll(),
        vec![
            Seen::Addresses(BTreeMap::from([(key(2), Vec::new())])),
            healthy(b6),
        ],
    );
}

/// Rules under which every proof holds, so that an entry can have an
/// identity that is no key.
struct AnyProof;

impl RegistryRules for AnyProof {
    fn proof_valid(
        &self,
        _: Option<&Hash28>,
        _: &[u8; 32],
        _: &Credential,
        _: Option<&[u8; 32]>,
        _: &[u8; 64],
    ) -> bool {
        true
    }

    fn topic_id(&self, first_input: &OutputRef, _: &crate::chain::TopicAuthority) -> [u8; 32] {
        topic_id::derive(first_input)
    }
}

#[test]
fn a_deployment_with_no_node_entry_gives_no_addresses() {
    let mut world = World::new(0, 1);
    let b1 = world.block(
        900,
        vec![tx(0xd0)
            .spends(0x01, 0)
            .signed()
            .parameters(&parameters())
            .topic(&topic_datum(topic_one(), DatumPolicy::Open))],
    );
    // Nobody had an address before and nobody has one now.
    assert_eq!(world.poll_at(950), vec![healthy(b1)]);
    assert_eq!(world_view(&world), Ok(()));

    // The first entry is a change.
    let b2 = world.block(
        951,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    assert_eq!(
        world.poll(),
        vec![
            Seen::Addresses(BTreeMap::from([(key(3), vec![endpoint(3, 3003)])])),
            healthy(b2),
        ],
    );
}

#[test]
fn an_entry_whose_identity_is_no_key_has_no_address() {
    let no_key = [0xff; 32];
    assert!(parse_public_key(&no_key).is_err());

    let mut world = World::with(
        Source::new(NetworkKind::Devnet),
        config(0, 1),
        Arc::new(AnyProof),
    );
    let odd = NodeDatum {
        node_id: no_key,
        pq_root: None,
        seq: 0,
        ..registration(1, vec![endpoint(7, 3007)])
    };
    world.block(900, vec![genesis().node(&odd)]);
    let b1 = world.source.chain().tip().expect("a tip");

    let view = world.poll_at(950);
    assert_eq!(
        view,
        vec![Seen::Addresses(genesis_addresses()), healthy(b1)]
    );
    assert!(
        world
            .core
            .registries()
            .view()
            .expect("a view")
            .nodes
            .contains_key(&no_key),
        "the entry is in the registry",
    );
}

#[test]
fn addresses_stay_as_last_read_while_the_parameters_cannot_be_read() {
    let mut world = World::deployed();
    world.poll_at(950);

    // A second parameter output: the parameters are ambiguous. In the same
    // block node 3 registers.
    let b2 = world.block(
        951,
        vec![
            tx(0xd5).parameters(&parameters()),
            tx(0x30)
                .signed()
                .node(&registration(3, vec![endpoint(3, 3003)])),
        ],
    );
    assert_eq!(world.poll(), vec![healthy(b2), unreadable(0)]);
    assert_eq!(
        world.core.registries().view(),
        Err(ViewError::ParameterAmbiguous)
    );

    // The second output is spent, and the registries can be read again.
    let b3 = world.block(952, vec![tx(0xd6).spends(0xd5, 0)]);
    let mut all = genesis_addresses();
    all.insert(key(3), vec![endpoint(3, 3003)]);
    assert_eq!(world.poll(), vec![Seen::Addresses(all), healthy(b3)]);
}

// ---- the inputs of an epoch ---------------------------------------------------------

#[test]
fn inputs_wait_for_a_block_after_the_cutoff() {
    let mut world = World::deployed();
    // A block in the slot of the cutoff itself: another block could still
    // come in that slot.
    let b2 = world.block(985, Vec::new());
    assert_eq!(
        world.poll_at(985),
        vec![Seen::Addresses(genesis_addresses()), healthy(b2)],
    );

    let b3 = world.block(986, Vec::new());
    assert_eq!(
        world.poll(),
        vec![
            healthy(b3),
            Seen::Keys(keys(&[1, 2])),
            inputs(&world.source, 3),
        ],
    );
}

#[test]
fn the_inputs_are_the_epoch_s_slots_randomness_and_snapshot_at_the_cutoff() {
    let mut world = World::deployed();
    // Node 3 registers before the cutoff of epoch 3 and node 4 after it.
    world.block(
        980,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    world.block(
        986,
        vec![tx(0x31)
            .signed()
            .node(&registration(4, vec![endpoint(4, 3004)]))],
    );
    world.wall_to(1000);
    let outputs = world.poll_raw();
    let [FollowerOutput::Addresses(addresses), FollowerOutput::Status(_), FollowerOutput::SnapshotKeys(snapshot_keys), FollowerOutput::Inputs(given)] =
        outputs.as_slice()
    else {
        panic!("{outputs:?}");
    };
    assert_eq!(addresses.len(), 4, "the addresses are the horizon's");
    assert_eq!(**snapshot_keys, keys(&[1, 2, 3]));

    assert_eq!(given.index, EpochIndex::new(3));
    assert_eq!((given.start_slot, given.end_slot), (Slot(1000), Slot(1100)));
    assert_eq!(given.eta, eta_of(3));
    assert!(given.narrowings.is_empty());
    let snapshot = &given.snapshot;
    assert_eq!(snapshot.deployment, deployment());
    assert_eq!(snapshot.cutoff, Slot(985));
    assert_eq!(
        snapshot.nodes.keys().cloned().collect::<BTreeSet<_>>(),
        keys(&[1, 2, 3]),
    );
    assert_eq!(
        snapshot.topics.keys().cloned().collect::<Vec<_>>(),
        vec![topic(topic_one())],
    );
    assert_eq!(**snapshot, snapshot_at(&world.source, 985));

    // Node 4 is in the snapshot of epoch 4.
    world.block(1086, Vec::new());
    let next = world.poll_at(1000);
    assert_eq!(epochs_given(&next), vec![4]);
    assert!(next.contains(&Seen::Keys(keys(&[1, 2, 3, 4]))));
    assert!(next.contains(&inputs(&world.source, 4)));
}

#[test]
fn inputs_are_given_once() {
    let mut world = World::deployed();
    let b2 = world.block(986, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1000)), vec![3]);
    assert_eq!(world.poll(), vec![healthy(b2)]);
    let b3 = world.block(990, Vec::new());
    assert_eq!(world.poll(), vec![healthy(b3)]);
}

#[test]
fn epochs_are_prepared_as_far_ahead_of_the_wall_clock_as_configured() {
    for (ahead, expected) in [(0, vec![3]), (1, vec![3, 4]), (2, vec![3, 4, 5])] {
        let mut world = World::new(0, ahead);
        world.block(900, vec![genesis()]);
        // The chain has confirmed the cutoffs of epochs 3, 4 and 5.
        world.block(1190, Vec::new());
        assert_eq!(
            epochs_given(&world.poll_at(1050)),
            expected,
            "{ahead} ahead"
        );

        // The wall clock enters epoch 4.
        let later: Vec<u64> = expected.iter().map(|epoch| epoch + 1).collect();
        let new: Vec<u64> = later
            .iter()
            .copied()
            .filter(|epoch| !expected.contains(epoch) && *epoch <= 5)
            .collect();
        assert_eq!(epochs_given(&world.poll_at(1100)), new, "{ahead} ahead");
    }
}

#[test]
fn one_poll_gives_the_inputs_of_every_epoch_that_is_ready_in_their_order() {
    let mut world = World::deployed();
    let b2 = world.block(1090, Vec::new());
    assert_eq!(
        world.poll_at(1050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            Seen::Keys(keys(&[1, 2])),
            inputs(&world.source, 3),
            inputs(&world.source, 4),
        ],
    );
}

#[test]
fn before_the_first_epoch_starts_it_is_prepared() {
    // The chain is ahead of this node's clock, which reads a slot before
    // epoch 3, the first of the schedule, starts.
    for (ahead, expected) in [(0, vec![]), (1, vec![3]), (2, vec![3, 4])] {
        let mut world = World::new(0, ahead);
        world.block(900, vec![genesis()]);
        world.block(1190, Vec::new());
        assert_eq!(epochs_given(&world.poll_at(999)), expected, "{ahead} ahead");
    }
}

#[test]
fn the_chain_is_asked_for_a_block_once_the_wall_clock_is_past_the_cutoff() {
    let mut world = World::deployed();
    let b2 = world.block(980, Vec::new());

    // The wall clock is at the cutoff: a block may yet come by itself.
    assert_eq!(
        world.poll_at(985),
        vec![Seen::Addresses(genesis_addresses()), healthy(b2)],
    );
    assert_eq!(world.source.chain().block_requests(), &[] as &[Slot]);

    // It is past the cutoff, and the chain has no block after it.
    assert_eq!(world.poll_at(986), vec![healthy(b2)]);
    assert_eq!(world.source.chain().block_requests(), &[Slot(985)]);
    assert_eq!(world.poll(), vec![healthy(b2)]);
    assert_eq!(
        world.source.chain().block_requests(),
        &[Slot(985), Slot(985)]
    );

    // The block comes. The cutoff of epoch 4 is ahead of the wall clock,
    // and no block is asked for.
    world.block(990, Vec::new());
    assert_eq!(epochs_given(&world.poll()), vec![3]);
    world.poll();
    assert_eq!(world.source.chain().block_requests().len(), 2);
}

// ---- the beacon ----------------------------------------------------------------------

/// A follower on a Cardano network whose deployment takes its randomness
/// from the ledger epoch nonce, with the cutoff of epochs 3 to 12 final.
fn on_a_ledger() -> World {
    let world = World::with(
        Source::new(NetworkKind::Cardano { magic: 2 }),
        config(0, 1),
        Arc::new(CipRules),
    );
    world.block(900, vec![genesis_with(&ledger_parameters())]);
    world.block(1821, Vec::new());
    world
}

#[test]
fn inputs_wait_for_the_randomness() {
    let mut world = on_a_ledger();
    let b2 = world.source.chain().tip().expect("a tip");

    // Ledger epoch 12, in which epochs 3 and 4 start, has not begun.
    assert_eq!(
        world.poll_at(2050),
        vec![Seen::Addresses(genesis_addresses()), healthy(b2)],
    );
    assert!(world.source.asked().contains(&Asked::Nonce(12)));
    assert_eq!(world.poll(), vec![healthy(b2)]);

    let nonce = [0x77; 32];
    world.source.chain().set_ledger_nonce(12, nonce);
    let outputs = world.poll();
    assert_eq!(epochs_given(&outputs), vec![3, 4]);
    for (output, epoch) in outputs[2..].iter().zip(3_u64..) {
        let Seen::Inputs {
            eta, start, end, ..
        } = output
        else {
            panic!("{output:?}");
        };
        assert_eq!(
            *eta,
            derive_eta_ledger(&PARAMS, &nonce, EpochIndex::new(epoch))
        );
        assert_eq!(
            (*start, *end),
            (2000 + (epoch - 3) * 100, 2100 + (epoch - 3) * 100)
        );
    }
}

#[test]
fn the_randomness_is_that_of_the_slot_the_epoch_starts_at() {
    // Epoch 12 starts at slot 2900, in ledger epoch 12, and ends at slot
    // 3000, where ledger epoch 13 starts. Its randomness is derived from
    // the nonce of the ledger epoch it starts in, and the nonce of the
    // next, which the chain does not have, is not asked for.
    let mut world = World::with(
        Source::new(NetworkKind::Cardano { magic: 2 }),
        config(0, 0),
        Arc::new(CipRules),
    );
    world.block(900, vec![genesis_with(&ledger_parameters())]);
    world.block(1821, Vec::new());
    let nonce = [0x77; 32];
    world.source.chain().set_ledger_nonce(12, nonce);

    let outputs = world.poll_at(2900);
    assert_eq!(epochs_given(&outputs), vec![12]);
    let Some(Seen::Inputs {
        start, end, eta, ..
    }) = outputs.last()
    else {
        panic!("{outputs:?}");
    };
    assert_eq!((*start, *end), (2900, 3000));
    assert_eq!(
        *eta,
        derive_eta_ledger(&PARAMS, &nonce, EpochIndex::new(12))
    );
    let asked = world.source.asked();
    assert!(asked.contains(&Asked::Nonce(12)), "{asked:?}");
    assert!(!asked.contains(&Asked::Nonce(13)), "{asked:?}");
}

#[test]
fn the_beacon_keeps_the_nonces_it_has_read_also_when_the_chain_is_read_again() {
    let mut world = on_a_ledger();
    world.source.chain().set_ledger_nonce(12, [0x77; 32]);
    assert_eq!(epochs_given(&world.poll_at(2050)), vec![3, 4]);
    assert!(world.source.asked().contains(&Asked::Nonce(12)));

    // Epoch 5 starts in the same ledger epoch, whose nonce the beacon has.
    assert_eq!(epochs_given(&world.poll_at(2100)), vec![5]);
    assert!(!world.source.asked().contains(&Asked::Nonce(12)));

    // A ledger epoch's nonce does not change with the blocks after it was
    // determined: the chain is read again, and the nonce is not.
    world.source.chain().rollback_to(1);
    world.block(1822, Vec::new());
    assert_eq!(epochs_given(&world.poll()), vec![3, 4, 5]);
    assert!(!world.source.asked().contains(&Asked::Nonce(12)));
}

#[test]
fn a_beacon_whose_ledger_epochs_have_no_number_for_the_epoch_makes_it_inconsistent() {
    // The descriptor's first ledger epoch has the last number but one that
    // 64 bits hold. Epoch 3 starts two ledger epochs later, in one that
    // has no number: the cutoff can be computed, and the beacon has no
    // randomness to give.
    let numbered_out = ParametersDatum {
        beacon: BeaconSource::LedgerEpochNonce {
            zero_epoch: u64::MAX - 1,
            zero_slot: 0,
            epoch_length: 1000,
            stabilisation_window: 100,
        },
        ..ledger_parameters()
    };
    let mut world = World::with(
        Source::new(NetworkKind::Cardano { magic: 2 }),
        config(0, 1),
        Arc::new(CipRules),
    );
    world.block(900, vec![genesis_with(&numbered_out)]);
    let b2 = world.block(1821, Vec::new());
    assert_eq!(
        world.poll_at(2050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            inconsistent(3)
        ],
    );
    assert_eq!(world.poll(), vec![healthy(b2), inconsistent(3)]);
    // No nonce was asked for.
    assert!(!world
        .source
        .asked()
        .iter()
        .any(|asked| matches!(asked, Asked::Nonce(_))));
}

#[test]
fn epochs_that_share_a_cutoff_share_one_snapshot() {
    let mut world = on_a_ledger();
    world.source.chain().set_ledger_nonce(12, [0x77; 32]);
    world.wall_to(2050);
    let outputs = world.poll_raw();
    let given: Vec<_> = outputs
        .iter()
        .filter_map(|output| match output {
            FollowerOutput::Inputs(inputs) => Some(inputs),
            _ => None,
        })
        .collect();
    assert_eq!(given.len(), 2, "{outputs:?}");
    assert_eq!(given[0].snapshot.cutoff, Slot(1820));
    assert_eq!(given[1].snapshot.cutoff, Slot(1820));
    assert!(Arc::ptr_eq(&given[0].snapshot, &given[1].snapshot));
    assert_ne!(given[0].eta, given[1].eta);

    // Epoch 5 comes in a later poll, with the same snapshot still.
    world.wall_to(2100);
    let later = world.poll_raw();
    let [FollowerOutput::Status(_), FollowerOutput::Inputs(fifth)] = later.as_slice() else {
        panic!("{later:?}");
    };
    assert_eq!(fifth.index, EpochIndex::new(5));
    assert!(Arc::ptr_eq(&given[0].snapshot, &fifth.snapshot));
}

#[test]
fn epochs_with_cutoffs_of_their_own_have_snapshots_of_their_own() {
    let mut world = World::deployed();
    world.block(1090, Vec::new());
    world.wall_to(1050);
    let outputs = world.poll_raw();
    let given: Vec<_> = outputs
        .iter()
        .filter_map(|output| match output {
            FollowerOutput::Inputs(inputs) => Some(inputs),
            _ => None,
        })
        .collect();
    assert_eq!(given.len(), 2, "{outputs:?}");
    assert!(!Arc::ptr_eq(&given[0].snapshot, &given[1].snapshot));
    assert_eq!(
        (given[0].snapshot.cutoff, given[1].snapshot.cutoff),
        (Slot(985), Slot(1085)),
    );
    assert_ne!(given[0].snapshot.digest, given[1].snapshot.digest);
}

#[test]
fn a_nonce_source_that_does_not_answer_is_the_chain_being_unavailable() {
    let mut world = on_a_ledger();
    let b2 = world.source.chain().tip().expect("a tip");
    world.source.chain().set_ledger_nonce(12, [0x77; 32]);
    world.source.fail(Question::Nonce, Fault::Away);
    let reason = BeaconError::Unavailable(ChainError::Unavailable(AWAY.to_owned()).to_string());
    assert_eq!(
        world.poll_at(2050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            Seen::Status(ChainStatus::Unavailable {
                reason: reason.to_string()
            }),
        ],
    );

    world.source.recover();
    assert_eq!(epochs_given(&world.poll()), vec![3, 4]);
}

// Since WP38 the deployment is refused, where it had no epoch before
// (`deviations.md`, W38-3): the follower says why, last, and asks
// nothing more.
#[test]
fn a_deployment_with_the_test_beacon_off_a_devnet_is_refused() {
    let mut world = World::with(
        Source::new(NetworkKind::Cardano { magic: 2 }),
        config(0, 1),
        Arc::new(CipRules),
    );
    world.block(900, vec![genesis()]);
    world.block(986, Vec::new());
    assert_eq!(
        world.poll_at(1050),
        vec![
            Seen::Addresses(genesis_addresses()),
            Seen::Refused(BeaconError::TestBeaconOffDevnet.to_string()),
        ],
    );
    assert_eq!(world.poll(), Vec::new());
}

#[test]
fn the_ledger_nonce_beacon_without_a_nonce_source_has_no_epoch() {
    let source = Source::new(NetworkKind::Cardano { magic: 2 });
    let mut core = FollowerCore::new(config(0, 1), Arc::new(CipRules), None);
    let mut reader = source.clone();
    source
        .chain()
        .push_block(Slot(900), vec![genesis_with(&ledger_parameters()).build()]);
    let b2 = source.chain().push_block(Slot(1821), Vec::new());
    assert_eq!(
        seen(&core.step(&mut reader, Slot(2050))),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            unreadable(3)
        ],
    );
}

#[test]
fn what_a_beacon_refuses_an_epoch_for_decides_what_the_follower_says() {
    let epoch = EpochIndex::new(7);
    let unreadable = Ok(ChainStatus::ParameterUnreadable { epoch });

    // The source of the nonces is the chain source: asking again may
    // succeed, and nothing is said of the epoch.
    let away = BeaconError::Unavailable("no answer".to_owned());
    assert_eq!(
        without_randomness(epoch, &away),
        Err(Interrupted::Unavailable(away.to_string())),
    );
    // The descriptor does not place the epoch.
    assert_eq!(
        without_randomness(
            epoch,
            &BeaconError::Schedule(ScheduleError::BeforeLedgerZero)
        ),
        Ok(ChainStatus::ScheduleInconsistent { epoch }),
    );
    // The parameters name a beacon this node cannot take randomness from.
    for refused in [
        BeaconError::TestBeaconOffDevnet,
        BeaconError::NonceSourceMissing,
        BeaconError::DescriptorMismatch("another network".to_owned()),
        BeaconError::MarginBelowFloor {
            margin: 1,
            floor: 75,
        },
    ] {
        assert_eq!(without_randomness(epoch, &refused), unreadable);
    }
}

// ---- a cutoff at which no snapshot can be read ---------------------------------------

/// Four chains, each with the registries readable at the horizon and not
/// at the cutoff of epoch 3, slot 985, and the reason why not.
fn unreadable_at_the_cutoff() -> Vec<(ViewError, World)> {
    // No parameter output yet: the deployment was made after the cutoff.
    let absent = World::new(0, 1);
    absent.block(990, vec![genesis()]);

    // Two parameter outputs, of which one is spent after the cutoff.
    let ambiguous = World::deployed();
    ambiguous.block(950, vec![tx(0xd5).parameters(&parameters())]);
    ambiguous.block(990, vec![tx(0xd6).spends(0xd5, 0)]);

    // A parameter output that names other registries, put right after the
    // cutoff.
    let registries = World::deployed();
    let elsewhere = ParametersDatum {
        node_registry: [0xee; 28],
        ..parameters()
    };
    registries.block(950, vec![tx(0xd5).spends(0xd0, 0).parameters(&elsewhere)]);
    registries.block(
        990,
        vec![tx(0xd6).spends(0xd5, 0).parameters(&parameters())],
    );

    // A parameter output that states another deposit, put right after the
    // cutoff.
    let immutable = World::deployed();
    let cheaper = ParametersDatum {
        deposit: DEPOSIT - 1,
        ..parameters()
    };
    immutable.block(950, vec![tx(0xd5).spends(0xd0, 0).parameters(&cheaper)]);
    immutable.block(
        990,
        vec![tx(0xd6).spends(0xd5, 0).parameters(&parameters())],
    );

    vec![
        (ViewError::ParameterAbsent, absent),
        (ViewError::ParameterAmbiguous, ambiguous),
        (ViewError::RegistriesChanged, registries),
        (ViewError::ImmutableFieldChanged, immutable),
    ]
}

#[test]
fn an_epoch_whose_cutoff_has_no_readable_parameters_is_unreadable() {
    for (error, mut world) in unreadable_at_the_cutoff() {
        // The test's own reading: this error at the cutoff, none at the
        // horizon.
        assert_eq!(
            registries_at(&world.source, 985).view().map(|_| ()),
            Err(error),
        );
        assert!(world_view(&world).is_ok(), "{error:?}");

        let outputs = world.poll_at(1050);
        assert_eq!(outputs.last(), Some(&unreadable(3)), "{error:?}");
        assert_eq!(epochs_given(&outputs), Vec::<u64>::new(), "{error:?}");
        assert!(
            !outputs.iter().any(|seen| matches!(seen, Seen::Keys(_))),
            "{error:?}"
        );

        // Said at every poll, and the epochs after it wait: epoch 4, whose
        // cutoff is final and readable, is not prepared ahead.
        let b = world.block(1090, Vec::new());
        assert_eq!(world.poll(), vec![healthy(b), unreadable(3)], "{error:?}");

        // Once the wall clock is in epoch 4 that epoch is prepared.
        let outputs = world.poll_at(1100);
        assert_eq!(epochs_given(&outputs), vec![4], "{error:?}");
        assert!(outputs.contains(&inputs(&world.source, 4)), "{error:?}");
    }
}

fn world_view(world: &World) -> Result<(), ViewError> {
    let tip = world.source.chain().tip().expect("a tip");
    registries(&world.source, tip.height, tip.slot)
        .view()
        .map(|_| ())
}

#[test]
fn a_horizon_without_readable_parameters_makes_the_next_epoch_unreadable() {
    // Four ways in which the parameter output stops being readable, in
    // slot 1090, with epochs 3 and 4 given before.
    let elsewhere = ParametersDatum {
        topic_registry: [0xee; 28],
        ..parameters()
    };
    let noticed = ParametersDatum {
        min_notice: 21,
        ..parameters()
    };
    let breaks = [
        (ViewError::ParameterAbsent, tx(0xd5).spends(0xd0, 0)),
        (
            ViewError::ParameterAmbiguous,
            tx(0xd5).parameters(&parameters()),
        ),
        (
            ViewError::RegistriesChanged,
            tx(0xd5).spends(0xd0, 0).parameters(&elsewhere),
        ),
        (
            ViewError::ImmutableFieldChanged,
            tx(0xd5).spends(0xd0, 0).parameters(&noticed),
        ),
    ];
    for (error, breaking) in breaks {
        let mut world = World::deployed();
        world.block(1086, Vec::new());
        assert_eq!(epochs_given(&world.poll_at(1050)), vec![3, 4]);

        let b = world.block(1090, vec![breaking]);
        // The wall clock enters epoch 4, and epoch 5 would be next.
        assert_eq!(
            world.poll_at(1100),
            vec![healthy(b), unreadable(5)],
            "{error:?}"
        );
        assert_eq!(world.core.registries().view().map(|_| ()), Err(error));
        let b = world.block(1190, Vec::new());
        assert_eq!(world.poll(), vec![healthy(b), unreadable(5)], "{error:?}");
    }
}

#[test]
fn before_any_epoch_was_given_an_unreadable_horizon_names_epoch_zero() {
    let mut world = World::new(0, 1);
    let b1 = world.block(900, Vec::new());
    assert_eq!(world.poll_at(1050), vec![healthy(b1), unreadable(0)]);
}

#[test]
fn registries_that_make_no_snapshot_make_the_epoch_unreadable() {
    // No chain of a test has registries that make no snapshot, so the
    // follower is given another function to make one with.
    let refusals: [(&str, BuildSnapshot); 2] = [
        ("no schedule", |_, _, _| {
            Err(SnapshotError::Schedule(ScheduleError::ZeroLength))
        }),
        ("no digest", |_, _, _| Err(SnapshotError::NoDigest)),
    ];
    for (which, refuse) in refusals {
        let mut world = World::deployed();
        // The cutoffs of epochs 3 and 4 are final, and both can be read.
        let b2 = world.block(1090, Vec::new());
        world.core.build_snapshot = refuse;
        assert_eq!(
            world.poll_at(1050),
            vec![
                Seen::Addresses(genesis_addresses()),
                healthy(b2),
                unreadable(3)
            ],
            "{which}"
        );
        // Said at every poll. No keys and no inputs are given, and the
        // pass ends at the epoch: nothing is said of epoch 4.
        assert_eq!(world.poll(), vec![healthy(b2), unreadable(3)], "{which}");

        // The registries at the cutoff are read again at every poll: once
        // they make a snapshot, the epoch is given.
        world.core.build_snapshot = build_snapshot;
        assert_eq!(
            world.poll(),
            vec![
                healthy(b2),
                Seen::Keys(keys(&[1, 2])),
                inputs(&world.source, 3),
                inputs(&world.source, 4),
            ],
            "{which}"
        );
    }
}

#[test]
fn an_epoch_given_before_whose_registries_make_no_snapshot_any_more_has_diverged() {
    let (mut world, given) = given_epoch_three();
    world.source.chain().rollback_to(1);
    let b2 = world.block(987, Vec::new());
    world.core.build_snapshot = |_, _, _| Err(SnapshotError::NoDigest);
    assert_eq!(
        world.poll(),
        vec![rolled_back(2), healthy(b2), unreadable(3), diverged(3)],
    );
    assert_eq!(world.poll(), vec![healthy(b2), unreadable(3), diverged(3)]);

    world.core.build_snapshot = build_snapshot;
    assert_eq!(world.poll(), vec![healthy(b2), given]);
}

// ---- a schedule that does not place an epoch -----------------------------------------

#[test]
fn parameters_at_the_cutoff_that_place_the_epoch_elsewhere_are_inconsistent() {
    let mut world = World::deployed();
    // In slot 996 the schedule is anchored ten slots later. Under it epoch
    // 3 starts at 1010 and has its cutoff at 995, where the parameters
    // still said 985.
    let later = ParametersDatum {
        anchor_slot: Slot(1010),
        ..parameters()
    };
    world.block(996, vec![tx(0xd5).spends(0xd0, 0).parameters(&later)]);
    let b3 = world.block(997, Vec::new());
    assert_eq!(
        world.poll_at(1050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b3),
            inconsistent(3)
        ],
    );
    assert_eq!(world.poll(), vec![healthy(b3), inconsistent(3)]);

    // Epoch 4 has its cutoff at 1095 under the new schedule, and the
    // parameters there are the new ones.
    world.block(1096, Vec::new());
    let outputs = world.poll_at(1110);
    assert_eq!(epochs_given(&outputs), vec![4]);
    let Some(Seen::Inputs {
        start,
        end,
        snapshot,
        ..
    }) = outputs.last()
    else {
        panic!("{outputs:?}");
    };
    assert_eq!((*start, *end), (1110, 1210));
    assert_eq!(snapshot.cutoff, Slot(1095));
}

#[test]
fn an_epoch_the_schedule_gives_no_cutoff_is_inconsistent() {
    let mut world = World::new(0, 1);
    // Epoch 3 starts at slot 10, and its cutoff would lie 15 slots before.
    let early = ParametersDatum {
        anchor_slot: Slot(10),
        ..parameters()
    };
    world.block(5, vec![genesis_with(&early)]);
    let b2 = world.block(96, Vec::new());
    assert_eq!(
        world.poll_at(50),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            inconsistent(3)
        ],
    );

    // Epoch 4 starts at 110 and has its cutoff at 95.
    let outputs = world.poll_at(110);
    assert_eq!(epochs_given(&outputs), vec![4]);
    assert_eq!(outputs[0], healthy(b2));
}

#[test]
fn a_cutoff_before_one_already_read_is_inconsistent() {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1040)), vec![3]);

    // The schedule is anchored 110 slots earlier: epoch 4 now starts at
    // 990 and has its cutoff at 975, before the snapshot of epoch 3 was
    // read.
    let earlier = ParametersDatum {
        anchor_slot: Slot(890),
        ..parameters()
    };
    let b3 = world.block(1041, vec![tx(0xd5).spends(0xd0, 0).parameters(&earlier)]);
    assert_eq!(world.poll_at(1050), vec![healthy(b3), inconsistent(4)]);
    assert_eq!(world.poll(), vec![healthy(b3), inconsistent(4)]);
}

#[test]
fn an_epoch_behind_those_already_read_is_passed_over() {
    let mut world = World::deployed();
    let b2 = world.block(1290, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1250)), vec![5, 6]);

    // The node's clock is put back into epoch 4. The snapshots of later
    // epochs were read, and the registries at the cutoff of epoch 4 are no
    // longer held.
    assert_eq!(world.poll_told(1150), vec![healthy(b2)]);
    assert_eq!(world.poll_told(1050), vec![healthy(b2)]);
    assert_eq!(world.poll(), vec![healthy(b2)]);
}

#[test]
fn an_epoch_behind_one_that_was_read_and_not_given_is_passed_over() {
    let mut world = World::deployed();
    // At the cutoff of epoch 5 there are two parameter outputs; one is
    // spent right after it.
    world.block(1150, vec![tx(0xd5).parameters(&parameters())]);
    let b3 = world.block(1190, vec![tx(0xd6).spends(0xd5, 0)]);
    assert_eq!(
        world.poll_at(1250),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b3),
            unreadable(5)
        ],
    );

    // The node's clock is put back into epoch 4. The registries were read
    // at the cutoff of epoch 5 and those at the cutoff of epoch 4 are no
    // longer held: nothing is said of epoch 4.
    assert_eq!(world.poll_told(1150), vec![healthy(b3), unreadable(5)]);
}

#[test]
fn a_cutoff_that_moved_back_is_not_read_from_the_registries_of_a_later_slot() {
    let mut world = World::deployed();
    // Node 3 registers in slot 990, after the cutoff of epoch 3.
    world.block(
        990,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    // The schedule is anchored ten slots later, which puts the cutoff of
    // epoch 3 at 995. The parameters at 995 are still the first.
    let later = ParametersDatum {
        anchor_slot: Slot(1010),
        ..parameters()
    };
    world.block(996, vec![tx(0xd5).spends(0xd0, 0).parameters(&later)]);
    assert_eq!(world.poll_at(1050).last(), Some(&inconsistent(3)));

    // The schedule is put back: the cutoff of epoch 3 is 985 again, and
    // the registries the follower holds are those of slot 995, with node
    // 3 in them. It gives no snapshot of them for 985.
    let b4 = world.block(
        1020,
        vec![tx(0xd6).spends(0xd5, 0).parameters(&parameters())],
    );
    assert_eq!(world.poll(), vec![healthy(b4), inconsistent(3)]);

    // A follower that never read at 995 gives the epoch, without node 3.
    let mut fresh = world.second(0, 1);
    let given = inputs(&world.source, 3);
    let Seen::Inputs { snapshot, .. } = &given else {
        panic!("{given:?}");
    };
    assert_eq!(
        snapshot.node_keys().cloned().collect::<BTreeSet<_>>(),
        keys(&[1, 2])
    );
    assert_eq!(fresh.poll_told(1050).last(), Some(&given));

    // The epoch after it is prepared by both.
    world.block(1090, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1100)), vec![4]);
    assert_eq!(epochs_given(&fresh.poll_told(1100)), vec![4]);
}

// ---- the snapshot keys ------------------------------------------------------------------

#[test]
fn the_snapshot_keys_are_those_of_the_snapshots_given_and_go_with_them() {
    let mut world = World::new(0, 0);
    world.block(900, vec![genesis()]);
    // Node 2 leaves after the cutoff of epoch 3: its entry is spent and
    // nothing takes its place. Node 3 registers.
    world.block(
        990,
        vec![
            tx(0x30).spends(0xd0, 3).signed(),
            tx(0x31)
                .signed()
                .node(&registration(3, vec![endpoint(3, 3003)])),
        ],
    );
    let after = BTreeMap::from([
        (key(1), vec![endpoint(1, 3001)]),
        (key(3), vec![endpoint(3, 3003)]),
    ]);

    // Epoch 3: nodes 1 and 2. The keys come before the inputs.
    let b = world.block(1000, Vec::new());
    assert_eq!(
        world.poll_at(1000),
        vec![
            Seen::Addresses(after),
            healthy(b),
            Seen::Keys(keys(&[1, 2])),
            inputs(&world.source, 3),
        ],
    );

    // Epoch 4: nodes 1 and 3. Node 2 is still a key of a snapshot in use.
    let b = world.block(1100, Vec::new());
    assert_eq!(
        world.poll_at(1100),
        vec![
            healthy(b),
            Seen::Keys(keys(&[1, 2, 3])),
            inputs(&world.source, 4),
        ],
    );

    // Epochs 5 to 7 add no key, and no keys are given.
    for epoch in 5..=7 {
        let b = world.block(start_of(epoch), Vec::new());
        assert_eq!(
            world.poll_at(start_of(epoch)),
            vec![healthy(b), inputs(&world.source, epoch)],
        );
    }

    // With epoch 8 the follower lets go of epoch 3, the only one whose
    // snapshot had node 2.
    let b = world.block(start_of(8), Vec::new());
    assert_eq!(
        world.poll_at(start_of(8)),
        vec![
            healthy(b),
            Seen::Keys(keys(&[1, 3])),
            inputs(&world.source, 8),
        ],
    );

    // A policy confirmed now narrows the epochs still followed: 4 to 8.
    let b = world.block(
        start_of(8) + 1,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    let narrowing = Narrowings::from([(topic(topic_one()), narrowed(&[restricted_to(&[1])]))]);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b),
            Seen::Tip {
                horizon: b,
                narrowings: (4..=8).map(|epoch| (epoch, narrowing.clone())).collect(),
            },
        ],
    );
}

// ---- narrowings --------------------------------------------------------------------------

#[test]
fn a_policy_confirmed_after_the_cutoff_narrows_the_epoch() {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1050)), vec![3]);
    let t = topic(topic_one());

    // The topic becomes restricted to node 1.
    let b = world.block(
        1020,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    let to_one = narrowed(&[restricted_to(&[1])]);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b),
            Seen::Tip {
                horizon: b,
                narrowings: vec![(3, Narrowings::from([(t.clone(), to_one.clone())]))],
            },
        ],
    );

    // A registration is no policy, and the same policy confirmed again
    // narrows nothing further: no view of the tip is given.
    let b = world.block(
        1030,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    let mut all = genesis_addresses();
    all.insert(key(3), vec![endpoint(3, 3003)]);
    assert_eq!(world.poll(), vec![Seen::Addresses(all), healthy(b)]);
    let b = world.block(
        1040,
        vec![tx(0x41)
            .spends(0x40, 0)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    assert_eq!(world.poll(), vec![healthy(b)]);

    // The topic is opened again, after the cutoff of epoch 4. For epoch 3
    // node 1 alone stays permitted. Epoch 4 is given in the same poll,
    // with what was confirmed after its own cutoff: the open policy.
    let b = world.block(
        1090,
        vec![tx(0x42)
            .spends(0x41, 0)
            .topic(&topic_datum(topic_one(), DatumPolicy::Open))],
    );
    let reopened = narrowed(&[restricted_to(&[1]), PublicationPolicy::Open]);
    let open = narrowed(&[PublicationPolicy::Open]);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b),
            Seen::Tip {
                horizon: b,
                narrowings: vec![(3, Narrowings::from([(t.clone(), reopened.clone())]))],
            },
            Seen::Keys(keys(&[1, 2, 3])),
            inputs_with(
                &world.source,
                4,
                Narrowings::from([(t.clone(), open.clone())])
            ),
        ],
    );
    let node_keys = keys(&[1, 2, 3]);
    assert!(reopened.permits(&key(1), &node_keys));
    assert!(!reopened.permits(&key(2), &node_keys));

    // A second follower that reads the same chain in one poll gives the
    // same narrowings, in the inputs.
    let mut late = world.second(0, 1);
    let outputs = late.poll_told(1050);
    assert_eq!(
        outputs[2..],
        [
            Seen::Keys(keys(&[1, 2])),
            inputs_with(&world.source, 3, Narrowings::from([(t.clone(), reopened)])),
            Seen::Keys(keys(&[1, 2, 3])),
            inputs_with(&world.source, 4, Narrowings::from([(t, open)])),
        ],
    );
}

// A key listed again under another scheme after the cutoff is narrowed
// away for the epoch, under either scheme.
#[test]
fn a_change_of_scheme_after_the_cutoff_narrows_the_key_away() {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1050)), vec![3]);
    let t = topic(topic_one());
    let slh_dsa_one = DatumPolicy::Restricted(vec![
        PublisherEntry::new(SignatureScheme::SlhDsaSha2_128s, node_id(1)),
        PublisherEntry::ed25519(node_id(2)),
    ]);
    let b = world.block(
        1020,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), slh_dsa_one))],
    );
    let mut expected = TipNarrowing::default();
    expected.observe_stated(
        &restricted_to(&[1, 2]),
        &BTreeMap::from([(key(1), SignatureScheme::SlhDsaSha2_128s)]),
    );
    assert_eq!(
        world.poll(),
        vec![
            healthy(b),
            Seen::Tip {
                horizon: b,
                narrowings: vec![(3, Narrowings::from([(t.clone(), expected.clone())]))],
            },
        ],
    );
    let node_keys = keys(&[1, 2]);
    // The snapshot listed node 1 as an Ed25519 key.
    assert!(!expected.permits_under(&key(1), &node_keys, SignatureScheme::Ed25519));
    assert!(expected.permits_under(&key(1), &node_keys, SignatureScheme::SlhDsaSha2_128s));
    assert!(expected.permits_under(&key(2), &node_keys, SignatureScheme::Ed25519));
    // By key bytes alone, node 1 is still listed.
    assert!(expected.permits(&key(1), &node_keys));

    // After the cutoff of epoch 4, whose snapshot lists node 1 under
    // SLH-DSA and node 2 as an Ed25519 key, both are listed under SLH-DSA.
    // Epoch 4 is given in this poll, its narrowings made from what was
    // confirmed after its cutoff.
    let both_slh_dsa = DatumPolicy::Restricted(vec![
        PublisherEntry::new(SignatureScheme::SlhDsaSha2_128s, node_id(1)),
        PublisherEntry::new(SignatureScheme::SlhDsaSha2_128s, node_id(2)),
    ]);
    world.block(
        1090,
        vec![tx(0x41)
            .spends(0x40, 0)
            .topic(&topic_datum(topic_one(), both_slh_dsa))],
    );
    let outputs = world.poll();
    let given: Vec<&Narrowings> = outputs
        .iter()
        .filter_map(|seen| match seen {
            Seen::Inputs {
                epoch: 4,
                narrowings,
                ..
            } => Some(narrowings),
            _ => None,
        })
        .collect();
    let [given] = given[..] else {
        panic!("epoch 4 is given once: {outputs:?}");
    };
    let mut both = TipNarrowing::default();
    both.observe_stated(
        &restricted_to(&[1, 2]),
        &BTreeMap::from([
            (key(1), SignatureScheme::SlhDsaSha2_128s),
            (key(2), SignatureScheme::SlhDsaSha2_128s),
        ]),
    );
    assert_eq!(given.get(&t), Some(&both));
    let slh_dsa = SignatureScheme::SlhDsaSha2_128s;
    assert!(both.permits_under(&key(1), &node_keys, slh_dsa));
    assert!(!both.permits_under(&key(2), &node_keys, SignatureScheme::Ed25519));
}

#[test]
fn a_policy_confirmed_up_to_the_cutoff_is_the_snapshot_s_and_narrows_nothing() {
    let mut world = World::deployed();
    // In the slot of the cutoff itself.
    world.block(
        985,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    world.block(986, Vec::new());
    let outputs = world.poll_at(1050);
    let Some(Seen::Inputs {
        snapshot,
        narrowings,
        ..
    }) = outputs.last()
    else {
        panic!("{outputs:?}");
    };
    assert_eq!(narrowings, &Narrowings::new());
    assert_eq!(
        snapshot.topics[&topic(topic_one())].policy,
        restricted_to(&[1])
    );
}

#[test]
fn a_topic_left_without_an_entry_is_narrowed_to_nobody() {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1050)), vec![3]);

    // The entry of the topic is spent and nothing takes its place.
    let b = world.block(1020, vec![tx(0x40).spends(0xd0, 1)]);
    let outputs = world.poll();
    let nobody = TipNarrowing {
        node_keys_only: false,
        listed_only: Some(BTreeSet::new()),
        stated: BTreeMap::new(),
    };
    assert_eq!(
        outputs,
        vec![
            healthy(b),
            Seen::Tip {
                horizon: b,
                narrowings: vec![(3, Narrowings::from([(topic(topic_one()), nobody.clone())]))],
            },
        ],
    );
    // The snapshot of epoch 3 has the topic open to nodes 1 and 2. Neither
    // is permitted now.
    let node_keys = keys(&[1, 2]);
    assert!(!nobody.permits(&key(1), &node_keys));
    assert!(!nobody.permits(&key(2), &node_keys));
}

// The last epoch given is followed for as long as no later one can be
// given, however long that is: a node that keeps it past its end is told
// what the chain revokes, by every poll that reads the chain.
// `EPOCHS_KEPT_BEHIND` counts the epochs before the last one given, and
// does not bound this.
#[test]
fn the_last_epoch_given_is_narrowed_for_as_long_as_no_later_one_is_given() {
    // Epochs 3 to 12 start in ledger epoch 12, whose nonce the chain has.
    // Epoch 13 starts at slot 3000, in ledger epoch 13, whose nonce it
    // does not have: its registries can be read and its randomness cannot.
    let mut world = on_a_ledger();
    world.source.chain().set_ledger_nonce(12, [0x77; 32]);
    world.block(2821, Vec::new());
    let mut given = Vec::new();
    for epoch in 3..=12 {
        given.extend(epochs_given(&world.poll_at(2000 + (epoch - 3) * 100 + 50)));
    }
    assert_eq!(given, (3..=12).collect::<Vec<_>>());

    // The wall clock is in epoch 19: epoch 12 ended at slot 3000, more
    // than `EPOCHS_KEPT_BEHIND` epoch lengths ago, and nothing was given
    // since.
    let now = 3650;
    assert!(now > 3000 + (EPOCHS_KEPT_BEHIND + 1) * 100);
    let before = world.poll_at(now);
    assert_eq!(epochs_given(&before), Vec::<u64>::new());
    assert!(world.source.asked().contains(&Asked::Nonce(13)));

    // The topic becomes restricted to node 1.
    let b = world.block(
        now,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    let to_one = Narrowings::from([(topic(topic_one()), narrowed(&[restricted_to(&[1])]))]);
    let outputs = world.poll();
    let Some(Seen::Tip {
        horizon,
        narrowings,
    }) = outputs.iter().find(|seen| matches!(seen, Seen::Tip { .. }))
    else {
        panic!("no view of the tip: {outputs:?}");
    };
    assert_eq!(*horizon, b);
    assert_eq!(narrowings.last(), Some(&(12, to_one)));
    assert_eq!(epochs_given(&outputs), Vec::<u64>::new());
}

/// One change of a topic's entry in a generated history.
#[derive(Clone, Debug)]
struct Change {
    /// How many slots after the block before.
    gap: u64,
    /// Topic one or topic two.
    second: bool,
    /// The policy the entry states afterwards, or `None` if the entry is
    /// spent with nothing in its place.
    policy: Option<DatumPolicy>,
    /// Whether the first follower polls after this block.
    poll: bool,
}

fn any_policy() -> impl Strategy<Value = Option<DatumPolicy>> {
    prop_oneof![
        1 => Just(None),
        3 => Just(Some(DatumPolicy::Open)),
        6 => proptest::collection::btree_set(1_u8..4, 0..3)
            .prop_map(|nodes| Some(listing(&nodes.into_iter().collect::<Vec<_>>()))),
    ]
}

fn any_changes() -> impl Strategy<Value = Vec<Change>> {
    proptest::collection::vec(
        (0_u64..40, any::<bool>(), any_policy(), any::<bool>()).prop_map(
            |(gap, second, policy, poll)| Change {
                gap,
                second,
                policy,
                poll,
            },
        ),
        0..12,
    )
}

/// The latest narrowings a follower gave for each epoch: in the epoch's
/// inputs, or in a view of the tip after them.
fn latest_narrowings(latest: &mut BTreeMap<u64, Narrowings>, outputs: &[Seen]) {
    for output in outputs {
        match output {
            Seen::Inputs {
                epoch, narrowings, ..
            } => {
                latest.insert(*epoch, narrowings.clone());
            }
            Seen::Tip { narrowings, .. } => {
                for (epoch, narrowings) in narrowings {
                    assert!(
                        latest.contains_key(epoch),
                        "a view of the tip names an epoch whose inputs were not given",
                    );
                    latest.insert(*epoch, narrowings.clone());
                }
            }
            _ => {}
        }
    }
}

proptest! {
    // Each case runs two followers over a history of its own.
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// The narrowings of an epoch are those of the policy states confirmed
    /// after its cutoff, whatever the polls in which the follower read
    /// them: one follower polls where the history says, a second once at
    /// the end, and both give what the test folds from the history.
    #[test]
    fn narrowings_do_not_depend_on_where_the_polls_fall(changes in any_changes()) {
        let mut world = World::deployed();
        world.block(900, vec![tx(0xd1)
            .spends(0x02, 0)
            .topic(&topic_datum(topic_two(), DatumPolicy::Open))]);
        world.wall_to(1050);

        // Where each topic's entry is, while it has one.
        let mut entries = [Some((0xd0_u8, 1_u32)), Some((0xd1_u8, 0_u32))];
        let ids = [topic_one(), topic_two()];
        let mut expected = BTreeMap::from([(3_u64, Narrowings::new()), (4, Narrowings::new())]);
        let mut latest = BTreeMap::new();
        let mut slot = 950;
        for (change, id) in changes.iter().zip(0x60_u8..) {
            slot += change.gap;
            let which = usize::from(change.second);
            let Some((spent, index)) = entries[which] else {
                continue;
            };
            let mut next = tx(id).spends(spent, index);
            if let Some(policy) = &change.policy {
                next = next.topic(&topic_datum(ids[which], policy.clone()));
            }
            entries[which] = change.policy.as_ref().map(|_| (id, 0));
            world.block(slot, vec![next]);

            let observed = match &change.policy {
                Some(policy) => crate::chain::publication_policy(policy),
                None => PublicationPolicy::Restricted(BTreeSet::new()),
            };
            for (epoch, narrowings) in &mut expected {
                if slot > cutoff_of(*epoch) {
                    narrowings.entry(topic(ids[which])).or_default().observe(&observed);
                }
            }
            if change.poll {
                latest_narrowings(&mut latest, &world.poll());
            }
        }
        // A last block makes both cutoffs final.
        world.block(slot.max(1085) + 1, Vec::new());
        latest_narrowings(&mut latest, &world.poll());
        prop_assert_eq!(&latest, &expected);

        let mut once = world.second(0, 1);
        let mut at_once = BTreeMap::new();
        latest_narrowings(&mut at_once, &once.poll_told(1050));
        prop_assert_eq!(&at_once, &expected);
    }
}

// ---- inputs, the horizon and the depth, over generated chains ----------------------------

#[derive(Clone, Debug)]
enum Move {
    /// A block this many slots after the last. If `update`, it holds a
    /// transaction that makes node 1's entry again, with other topics and
    /// another endpoint.
    Block { gap: u64, update: bool },
    /// The blocks above the tip less this many go. The count is taken
    /// modulo the confirmation depth plus one, and no block at or below
    /// the follower's horizon goes, so that the rollback stays within the
    /// depth.
    Rollback { blocks: u64 },
}

fn any_moves() -> impl Strategy<Value = Vec<Move>> {
    proptest::collection::vec(
        prop_oneof![
            5 => (0_u64..30, any::<bool>()).prop_map(|(gap, update)| Move::Block { gap, update }),
            1 => (0_u64..4).prop_map(|blocks| Move::Rollback { blocks }),
        ],
        0..30,
    )
}

proptest! {
    // Each case reads its chain again, from the start, after every move.
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Over a chain that grows and rolls back within the confirmation
    /// depth, with a poll after every move:
    ///
    /// - the horizon is the block at the confirmation depth below the tip,
    ///   or the one read before if the tip went back;
    /// - the addresses last given are those of the registries at the
    ///   horizon, as an index of the test's own reads them;
    /// - the inputs of an epoch are given once, only when the horizon's
    ///   slot is after the epoch's cutoff, and their snapshot is the one
    ///   the test's index gives at that cutoff;
    /// - a poll after a rollback gives the horizon it had and nothing else;
    /// - the follower never reports a deep rollback or a source that is
    ///   unavailable.
    #[test]
    fn a_follower_reads_the_confirmed_chain_and_nothing_else(
        depth in 0_u64..4,
        moves in any_moves(),
    ) {
        let mut world = World::new(depth, 1);
        world.block(900, vec![genesis()]);
        // The output of node 1's entry after each block, by height.
        let mut entry = vec![(1_u64, (0xd0_u8, 2_u32))];
        let mut book = BTreeMap::new();
        let mut given = BTreeSet::new();
        let mut horizon = None;
        let mut slot = 950;
        let mut next_id = 0x10_u8;

        for step in moves {
            let rolled_back = matches!(step, Move::Rollback { .. });
            match step {
                Move::Block { gap, update } => {
                    slot += gap;
                    let mut txs = Vec::new();
                    if update {
                        let (_, (spent, index)) = *entry.last().expect("the genesis entry");
                        let mut datum = registration(1, vec![endpoint(1, 3000 + u16::from(next_id))]);
                        if next_id % 2 == 0 {
                            datum.topics.insert(topic_two());
                        }
                        txs.push(tx(next_id).spends(spent, index).signed().node(&datum));
                    }
                    let block = world.block(slot, txs);
                    if update {
                        entry.push((block.height, (next_id, 0)));
                        next_id += 1;
                    }
                }
                Move::Rollback { blocks } => {
                    let tip = world.source.chain().tip().expect("a tip");
                    let floor = horizon.map_or(1, |read: BlockRef| read.height.max(1));
                    let to = tip.height.saturating_sub(blocks % (depth + 1)).max(floor);
                    world.source.chain().rollback_to(to);
                    entry.retain(|(height, _)| *height <= to);
                    slot = world.source.chain().tip().expect("a tip").slot.0;
                }
            }

            let tip = world.source.chain().tip().expect("a tip");
            let outputs = world.poll_at(slot.max(world.wall_slot().0));
            let confirmed = tip.height.saturating_sub(depth);
            let expected = match horizon {
                Some(before) if confirmed <= before.height => before,
                _ => world.source.chain().block_at(confirmed).expect("a confirmed block"),
            };
            if rolled_back && horizon == Some(expected) && expected.height > 0 {
                // What a poll gives when nothing was confirmed since the
                // last.
                prop_assert_eq!(&outputs, &vec![healthy(expected)]);
            }
            horizon = Some(expected);

            let mut said_healthy = false;
            for output in &outputs {
                match output {
                    Seen::Status(ChainStatus::Healthy { horizon }) => {
                        prop_assert_eq!(*horizon, expected);
                        said_healthy = true;
                    }
                    Seen::Status(ChainStatus::ParameterUnreadable { epoch }) => {
                        // Only while the deployment is above the horizon.
                        prop_assert_eq!(expected.height, 0);
                        prop_assert_eq!(epoch.get(), 0);
                    }
                    Seen::Status(other) => prop_assert!(false, "{other:?}"),
                    Seen::Refused(reason) => prop_assert!(false, "{reason}"),
                    Seen::Addresses(addresses) => book = addresses.clone(),
                    Seen::Inputs { epoch, snapshot, eta, .. } => {
                        prop_assert!(given.insert(*epoch), "epoch {} given twice", epoch);
                        prop_assert!(expected.slot.0 > cutoff_of(*epoch));
                        prop_assert_eq!(snapshot.cutoff, Slot(cutoff_of(*epoch)));
                        let index = registries(&world.source, expected.height, snapshot.cutoff);
                        let view = index.view().expect("a view at the cutoff");
                        let built = build_snapshot(&view, deployment(), snapshot.cutoff);
                        prop_assert_eq!(Ok(snapshot), built.as_ref());
                        prop_assert_eq!(*eta, eta_of(*epoch));
                    }
                    Seen::Tip { .. } | Seen::Keys(_) => {}
                }
            }
            prop_assert!(said_healthy);
            if expected.height > 0 {
                let index = registries(&world.source, expected.height, expected.slot);
                prop_assert_eq!(&book, &addresses_of(&index));
                prop_assert_eq!(
                    world.core.registries().view(),
                    index.view(),
                );
            }
        }
    }
}

// ---- a source that cannot be reached ---------------------------------------------------

#[test]
fn an_unavailable_source_withdraws_nothing() {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1050)), vec![3]);
    let b3 = world.block(
        1000,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );

    let away = Seen::Status(ChainStatus::Unavailable {
        reason: ChainError::Unavailable(AWAY.to_owned()).to_string(),
    });
    for question in [Question::Tip, Question::BlockAt, Question::Transactions] {
        world.source.fail(question, Fault::Away);
        // The one thing said: no addresses, no keys and no narrowing are
        // taken back, and nothing is given a second time.
        assert_eq!(world.poll(), vec![away.clone()], "{question:?}");
        assert_eq!(world.poll(), vec![away.clone()], "{question:?}");
    }

    // The source answers again, and the follower goes on from where it
    // was: the block it could not read, and nothing it gave before.
    world.source.recover();
    let mut all = genesis_addresses();
    all.insert(key(3), vec![endpoint(3, 3003)]);
    assert_eq!(world.poll(), vec![Seen::Addresses(all), healthy(b3)]);
}

#[test]
fn a_source_that_cannot_be_asked_for_a_block_is_unavailable() {
    let mut world = World::deployed();
    let b1 = world.source.chain().tip().expect("a tip");
    world.source.fail(Question::BlockAfter, Fault::Away);
    assert_eq!(
        world.poll_at(986),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b1),
            Seen::Status(ChainStatus::Unavailable {
                reason: ChainError::Unavailable(AWAY.to_owned()).to_string(),
            }),
        ],
    );
}

// ---- confirmed history that changes ------------------------------------------------------

/// A follower that was given epoch 3 from a chain of two blocks: the
/// deployment in slot 900 and a block with nothing in it in slot 986.
fn given_epoch_three() -> (World, Seen) {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    let outputs = world.poll_at(1050);
    assert_eq!(epochs_given(&outputs), vec![3]);
    let given = outputs.last().expect("the inputs").clone();
    assert_eq!(given, inputs(&world.source, 3));
    (world, given)
}

#[test]
fn after_a_deep_rollback_that_changes_nothing_the_inputs_are_given_again() {
    let (mut world, given) = given_epoch_three();

    // Block 2 is replaced by another with nothing in it.
    world.source.chain().rollback_to(1);
    let b2 = world.block(987, Vec::new());
    assert_eq!(world.poll(), vec![rolled_back(2), healthy(b2), given]);

    // Once: the epoch has been looked at again.
    assert_eq!(world.poll(), vec![healthy(b2)]);
}

#[test]
fn a_chain_shorter_than_what_was_read_is_not_read_until_it_is_as_long() {
    let (mut world, given) = given_epoch_three();
    world.block(990, Vec::new());
    assert_eq!(world.poll().len(), 1);

    // Blocks 2 and 3 go and nothing has taken their place yet: a source
    // that lags behind says as much. Nothing read is let go, and nothing
    // is said of the epoch.
    world.source.chain().rollback_to(1);
    let behind = world.poll();
    assert!(
        matches!(behind.as_slice(), [one] if is_unavailable(one)),
        "{behind:?}"
    );
    assert_eq!(world.poll(), behind);

    // Once the chain is as long again, what took the place of the blocks
    // read is a deep rollback.
    world.block(986, Vec::new());
    let b3 = world.block(991, Vec::new());
    assert_eq!(world.poll(), vec![rolled_back(3), healthy(b3), given]);
}

#[test]
fn a_shorter_chain_that_replaced_a_block_read_before_is_a_deep_rollback_at_once() {
    let (mut world, given) = given_epoch_three();
    world.block(990, Vec::new());
    assert_eq!(world.poll().len(), 1);
    world.block(995, Vec::new());
    assert_eq!(world.poll().len(), 1);

    // Blocks 3 and 4 go, and another block takes the place of block 3:
    // the source has not reached what was read, but at the horizon of an
    // earlier poll its history is not the one read.
    world.source.chain().rollback_to(2);
    let b3 = world.block(991, Vec::new());
    assert_eq!(world.poll(), vec![rolled_back(4), healthy(b3), given]);
}

#[test]
fn a_source_that_lags_behind_and_catches_up_lets_nothing_go() {
    let (mut world, _) = given_epoch_three();
    let b3 = world.block(990, Vec::new());
    assert_eq!(world.poll(), vec![healthy(b3)]);

    // The same blocks, given again once the source has caught up: the
    // follower goes on from where it was, and gives the epoch no more.
    world.source.lag(2);
    let behind = world.poll();
    assert!(
        matches!(behind.as_slice(), [one] if is_unavailable(one)),
        "{behind:?}"
    );
    world.source.lag(0);
    assert_eq!(world.poll(), vec![healthy(b3)]);
}

#[test]
fn after_a_deep_rollback_that_changes_the_snapshot_the_follower_says_so() {
    let (mut world, given) = given_epoch_three();

    // In the chain that takes the place of the one read, node 3 registered
    // where node 2 had.
    world.source.chain().rollback_to(0);
    world.block(
        900,
        vec![tx(0xd0)
            .spends(0x01, 0)
            .signed()
            .parameters(&parameters())
            .topic(&topic_datum(topic_one(), DatumPolicy::Open))
            .node(&registration(1, vec![endpoint(1, 3001)]))
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    let b2 = world.block(986, Vec::new());
    let rebuilt = inputs(&world.source, 3);
    assert_ne!(rebuilt, given);
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(2),
            Seen::Addresses(BTreeMap::from([
                (key(1), vec![endpoint(1, 3001)]),
                (key(3), vec![endpoint(3, 3003)]),
            ])),
            healthy(b2),
            diverged(3),
            Seen::Keys(keys(&[1, 3])),
            rebuilt,
        ],
    );

    // Said once: what was given last is the measure from here on.
    assert_eq!(world.poll(), vec![healthy(b2)]);
}

#[test]
fn a_rollback_that_changes_only_the_randomness_has_diverged() {
    let (mut world, given) = given_epoch_three();
    let reseeded = ParametersDatum {
        beacon: BeaconSource::Deterministic {
            seed: b"another seed".to_vec(),
            lead: 10,
        },
        ..parameters()
    };
    world.source.chain().rollback_to(0);
    world.block(900, vec![genesis_with(&reseeded)]);
    let b2 = world.block(986, Vec::new());

    let Seen::Inputs { snapshot, eta, .. } = &given else {
        panic!("{given:?}");
    };
    let rebuilt_eta = derive_eta_deterministic(&PARAMS, b"another seed", EpochIndex::new(3));
    assert_ne!(*eta, rebuilt_eta);
    let rebuilt = Seen::Inputs {
        epoch: 3,
        start: 1000,
        end: 1100,
        eta: rebuilt_eta,
        snapshot: snapshot.clone(),
        narrowings: Narrowings::new(),
    };
    assert_eq!(
        world.poll(),
        vec![rolled_back(2), healthy(b2), diverged(3), rebuilt],
    );
}

#[test]
fn an_epoch_given_before_a_rollback_that_cannot_be_read_any_more_has_diverged() {
    let (mut world, _) = given_epoch_three();

    // In the chain that takes the place of the one read, the deployment is
    // made after the cutoff of epoch 3.
    world.source.chain().rollback_to(0);
    world.block(990, vec![genesis()]);
    let b2 = world.block(995, Vec::new());
    assert_eq!(
        world.poll(),
        vec![rolled_back(2), healthy(b2), unreadable(3), diverged(3)],
    );
    // For as long as it is so.
    assert_eq!(world.poll(), vec![healthy(b2), unreadable(3), diverged(3)]);

    // An epoch that was never given is unreadable and has not diverged.
    let mut fresh = world.second(0, 1);
    assert_eq!(
        fresh.poll_told(1050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            unreadable(3)
        ],
    );
}

#[test]
fn after_a_rollback_an_epoch_the_wall_clock_has_left_is_looked_at_again() {
    let (mut world, given) = given_epoch_three();
    // The wall clock goes on into epoch 4, which cannot be prepared yet.
    // A node may still be in epoch 3.
    let b2 = world.source.chain().tip().expect("a tip");
    assert_eq!(world.poll_at(1150), vec![healthy(b2)]);

    world.source.chain().rollback_to(1);
    let b2 = world.block(987, Vec::new());
    assert_eq!(world.poll(), vec![rolled_back(2), healthy(b2), given]);
    assert_eq!(world.poll(), vec![healthy(b2)]);

    // And it is narrowed again by what the chain confirms.
    let b3 = world.block(
        1020,
        vec![tx(0x40)
            .spends(0xd0, 1)
            .topic(&topic_datum(topic_one(), listing(&[1])))],
    );
    assert_eq!(
        world.poll(),
        vec![
            healthy(b3),
            Seen::Tip {
                horizon: b3,
                narrowings: vec![(
                    3,
                    Narrowings::from([(topic(topic_one()), narrowed(&[restricted_to(&[1])]))]),
                )],
            },
        ],
    );
}

#[test]
fn an_epoch_the_wall_clock_has_left_that_has_diverged_is_said_to_have() {
    let (mut world, given) = given_epoch_three();
    let b2 = world.source.chain().tip().expect("a tip");
    assert_eq!(world.poll_at(1150), vec![healthy(b2)]);

    // In the chain that takes the place of the one read, node 2 never
    // registered.
    world.source.chain().rollback_to(0);
    world.block(
        900,
        vec![tx(0xd0)
            .spends(0x01, 0)
            .signed()
            .parameters(&parameters())
            .topic(&topic_datum(topic_one(), DatumPolicy::Open))
            .node(&registration(1, vec![endpoint(1, 3001)]))],
    );
    let b2 = world.block(986, Vec::new());
    let rebuilt = inputs(&world.source, 3);
    assert_ne!(rebuilt, given);
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(2),
            Seen::Addresses(BTreeMap::from([(key(1), vec![endpoint(1, 3001)])])),
            healthy(b2),
            diverged(3),
            Seen::Keys(keys(&[1])),
            rebuilt,
        ],
    );
    assert_eq!(world.poll(), vec![healthy(b2)]);
}

#[test]
fn an_epoch_the_wall_clock_has_left_that_cannot_be_read_any_more_is_let_go() {
    let (mut world, _) = given_epoch_three();
    let b2 = world.source.chain().tip().expect("a tip");
    assert_eq!(world.poll_at(1150), vec![healthy(b2)]);

    // In the chain that takes the place of the one read, the deployment is
    // made after the cutoff of epoch 3. Epoch 3 is over: that it has
    // diverged is said once, with no status that asks for it to be
    // prepared, and its snapshot's keys go with it.
    world.source.chain().rollback_to(0);
    world.block(990, vec![genesis()]);
    let b2 = world.block(995, Vec::new());
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(2),
            healthy(b2),
            diverged(3),
            Seen::Keys(BTreeSet::new()),
        ],
    );
    assert_eq!(world.poll(), vec![healthy(b2)]);

    // The epochs after it are read as by a follower that never gave it.
    let b3 = world.block(1090, Vec::new());
    let mut fresh = world.second(0, 1);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b3),
            Seen::Keys(keys(&[1, 2])),
            inputs(&world.source, 4)
        ],
    );
    assert_eq!(
        fresh.poll_told(1150),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b3),
            Seen::Keys(keys(&[1, 2])),
            inputs(&world.source, 4),
        ],
    );
}

/// The parameters of the tests with a change announced: from epoch 4 on
/// an epoch lasts 50 slots.
fn announced() -> ParametersDatum {
    ParametersDatum {
        pending: Some(PendingChange {
            t_epoch: 50,
            effective_from: EpochIndex::new(4),
        }),
        ..parameters()
    }
}

/// The parameters of [`announced`] once the change is in force: the
/// schedule is anchored at epoch 4, which starts at slot 1100, and says
/// nothing of epoch 3.
fn promoted() -> ParametersDatum {
    ParametersDatum {
        anchor_epoch: EpochIndex::new(4),
        anchor_slot: Slot(1100),
        t_epoch: 50,
        ..parameters()
    }
}

/// A follower that was given epochs 3 and 4 under [`announced`], and then
/// read, in block 3, the parameters of [`promoted`]. Returns the inputs of
/// the two epochs with it.
fn given_before_the_schedule_was_anchored_anew() -> (World, Seen, Seen) {
    let mut world = World::new(0, 1);
    world.block(900, vec![genesis_with(&announced())]);
    world.block(986, Vec::new());
    let outputs = world.poll_at(1050);
    assert_eq!(epochs_given(&outputs), vec![3]);
    let third = outputs.last().expect("the inputs").clone();

    world.block(1101, vec![tx(0xd2).spends(0xd0, 0).parameters(&promoted())]);
    let outputs = world.poll_at(1102);
    assert_eq!(epochs_given(&outputs), vec![4]);
    let fourth = outputs.last().expect("the inputs").clone();
    assert!(
        matches!(
            fourth,
            Seen::Inputs {
                start: 1100,
                end: 1150,
                ..
            }
        ),
        "{fourth:?}"
    );
    (world, third, fourth)
}

#[test]
fn an_epoch_the_schedule_no_longer_places_is_measured_at_the_cutoff_it_was_read_at() {
    let (mut world, third, fourth) = given_before_the_schedule_was_anchored_anew();

    // Block 3 is replaced by one with the same transaction, a slot later.
    // The parameters at the horizon place no epoch before the fourth, and
    // the registries at slot 985, where the snapshot of epoch 3 was read,
    // are what they were: nothing a node in epoch 3 derived has changed,
    // and the follower does not say that it has.
    world.source.chain().rollback_to(2);
    let b3 = world.block(1102, vec![tx(0xd2).spends(0xd0, 0).parameters(&promoted())]);
    assert_eq!(
        world.poll(),
        vec![rolled_back(3), healthy(b3), third, fourth],
    );
    assert_eq!(world.poll(), vec![healthy(b3)]);

    // Epoch 3 is narrowed again by what the chain confirms.
    let b4 = world.block(1110, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    let to_one = topic_one_narrowed(&[restricted_to(&[1])]);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b4),
            Seen::Tip {
                horizon: b4,
                narrowings: vec![(3, to_one.clone()), (4, to_one)],
            },
        ],
    );
}

#[test]
fn an_epoch_the_schedule_no_longer_places_has_diverged_if_its_cutoff_reads_otherwise() {
    // The registries at slot 985 are other ones: node 3 registered before
    // the cutoff of epoch 3.
    let (mut world, third, _) = given_before_the_schedule_was_anchored_anew();
    world.source.chain().rollback_to(1);
    world.block(
        950,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    world.block(986, Vec::new());
    world.block(1102, vec![tx(0xd2).spends(0xd0, 0).parameters(&promoted())]);
    let outputs = world.poll();
    let Seen::Inputs { snapshot, .. } = &third else {
        panic!("{third:?}");
    };
    let rebuilt = Seen::Inputs {
        epoch: 3,
        start: 1000,
        end: 1100,
        eta: eta_of(3),
        snapshot: snapshot_at(&world.source, 985),
        narrowings: Narrowings::new(),
    };
    assert_ne!(*snapshot, snapshot_at(&world.source, 985));
    let from_third = outputs
        .iter()
        .position(|seen| *seen == diverged(3))
        .expect("epoch 3 has diverged");
    assert_eq!(
        outputs[from_third..from_third + 3],
        [diverged(3), Seen::Keys(keys(&[1, 2, 3])), rebuilt],
    );

    // The registries at slot 985 cannot be read: the deployment is made
    // after it, with the schedule anchored at epoch 4 from the start. That
    // epoch 3 has diverged is said once, and the epoch is let go.
    let (mut world, _, _) = given_before_the_schedule_was_anchored_anew();
    world.source.chain().rollback_to(0);
    world.block(990, vec![genesis_with(&promoted())]);
    world.block(1090, Vec::new());
    let b3 = world.block(1091, Vec::new());
    let outputs = world.poll();
    assert_eq!(outputs[..3], [rolled_back(3), healthy(b3), diverged(3)]);
    assert_eq!(epochs_given(&outputs), vec![4]);
    assert!(!world.poll().contains(&diverged(3)));
}

#[test]
fn an_epoch_given_before_that_the_schedule_knows_and_gives_no_cutoff_has_diverged() {
    let (mut world, _) = given_epoch_three();

    // In the block that takes the place of the second, after the cutoff of
    // epoch 3, the schedule is changed: epoch 3 starts at slot 10 and
    // lasts 2000 slots, and its cutoff would lie before slot 0. The
    // registries at slot 985 are what they were. The schedule at the
    // horizon is not silent on the epoch, though: it places it elsewhere
    // than the inputs given did, and no follower that reads this chain
    // gives the epoch.
    let stretched = ParametersDatum {
        anchor_slot: Slot(10),
        t_epoch: 2000,
        ..parameters()
    };
    world.source.chain().rollback_to(1);
    let b2 = world.block(987, vec![tx(0xd5).spends(0xd0, 0).parameters(&stretched)]);
    assert_eq!(
        world.poll(),
        vec![rolled_back(2), healthy(b2), inconsistent(3), diverged(3)],
    );
    assert_eq!(
        world.poll(),
        vec![healthy(b2), inconsistent(3), diverged(3)]
    );

    let mut fresh = world.second(0, 1);
    assert_eq!(
        fresh.poll_told(1050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b2),
            inconsistent(3)
        ],
    );
}

/// The narrowing of topic one after these policy states, as the map of an
/// epoch.
fn topic_one_narrowed(policies: &[PublicationPolicy]) -> Narrowings {
    Narrowings::from([(topic(topic_one()), narrowed(policies))])
}

/// The transaction `id` that spends the output `spent` of topic one's
/// entry and puts the entry again with `policy`.
fn policy_change(id: u8, spent: (u8, u32), policy: DatumPolicy) -> Tx {
    tx(id)
        .spends(spent.0, spent.1)
        .topic(&topic_datum(topic_one(), policy))
}

/// The inputs `given` with other narrowings.
fn renarrowed(given: &Seen, narrowings: Narrowings) -> Seen {
    let Seen::Inputs {
        epoch,
        start,
        end,
        eta,
        snapshot,
        ..
    } = given.clone()
    else {
        panic!("{given:?}");
    };
    Seen::Inputs {
        epoch,
        start,
        end,
        eta,
        snapshot,
        narrowings,
    }
}

#[test]
fn after_a_rollback_the_narrowings_are_those_of_the_chain_as_it_is() {
    let (mut world, given) = given_epoch_three();
    world.block(1020, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    assert!(matches!(world.poll().last(), Some(Seen::Tip { .. })));

    // The block with the change of policy is replaced by one that opens
    // the topic anew. The inputs are given again with the narrowings of
    // the chain as it is. A node that is in the epoch does not take inputs
    // for it a second time, so the narrowings are given in a view of the
    // tip as well: that is where such a node takes them from.
    world.source.chain().rollback_to(2);
    let b3 = world.block(
        1021,
        vec![policy_change(0x41, (0xd0, 1), DatumPolicy::Open)],
    );
    let open = topic_one_narrowed(&[PublicationPolicy::Open]);
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(3),
            healthy(b3),
            renarrowed(&given, open.clone()),
            Seen::Tip {
                horizon: b3,
                narrowings: vec![(3, open)],
            },
        ],
    );
    // Once.
    assert_eq!(world.poll(), vec![healthy(b3)]);
}

#[test]
fn a_revocation_confirmed_by_the_chain_that_took_the_place_reaches_an_epoch_given_before() {
    // Epoch 3 was given with no narrowing, and the wall clock is in it.
    let (mut world, given) = given_epoch_three();

    // Block 2 is replaced by one that restricts topic one to node 1, after
    // the cutoff of epoch 3: the snapshot is the one given, and node 2 is
    // revoked.
    world.source.chain().rollback_to(1);
    let b2 = world.block(987, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    let to_one = topic_one_narrowed(&[restricted_to(&[1])]);
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(2),
            healthy(b2),
            renarrowed(&given, to_one.clone()),
            Seen::Tip {
                horizon: b2,
                narrowings: vec![(3, to_one.clone())],
            },
        ],
    );
    assert!(!to_one[&topic(topic_one())].permits(&key(2), &keys(&[1, 2])));

    // Said once, and the epoch is narrowed from there as any other.
    assert_eq!(world.poll(), vec![healthy(b2)]);
    let b3 = world.block(990, vec![policy_change(0x41, (0x40, 0), listing(&[]))]);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b3),
            Seen::Tip {
                horizon: b3,
                narrowings: vec![(
                    3,
                    topic_one_narrowed(&[restricted_to(&[1]), restricted_to(&[])]),
                )],
            },
        ],
    );
}

#[test]
fn a_narrowing_the_chain_no_longer_confirms_is_taken_back_from_an_epoch_given_before() {
    let (mut world, given) = given_epoch_three();
    let b3 = world.block(1020, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    let to_one = topic_one_narrowed(&[restricted_to(&[1])]);
    assert_eq!(
        world.poll(),
        vec![
            healthy(b3),
            Seen::Tip {
                horizon: b3,
                narrowings: vec![(3, to_one)],
            },
        ],
    );

    // The block with the restriction is replaced by one with nothing in
    // it: on the chain as it is, nothing narrows the epoch.
    world.source.chain().rollback_to(2);
    let b3 = world.block(1021, Vec::new());
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(3),
            healthy(b3),
            given,
            Seen::Tip {
                horizon: b3,
                narrowings: vec![(3, Narrowings::new())],
            },
        ],
    );
    assert_eq!(world.poll(), vec![healthy(b3)]);
}

#[test]
fn narrowings_that_a_rollback_leaves_as_last_given_are_in_no_view_of_the_tip() {
    let (mut world, given) = given_epoch_three();
    world.block(1020, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    assert!(matches!(world.poll().last(), Some(Seen::Tip { .. })));

    // The same change of policy is in the block that takes the place, one
    // slot later. What was last given for the epoch, in a view of the tip,
    // is what the chain confirms now.
    world.source.chain().rollback_to(2);
    let b3 = world.block(1021, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    let to_one = topic_one_narrowed(&[restricted_to(&[1])]);
    assert_eq!(
        world.poll(),
        vec![rolled_back(3), healthy(b3), renarrowed(&given, to_one)],
    );
    assert_eq!(world.poll(), vec![healthy(b3)]);
}

#[test]
fn one_view_of_the_tip_follows_the_inputs_given_again_and_names_every_epoch() {
    let mut world = World::deployed();
    world.block(1090, Vec::new());
    let outputs = world.poll_at(1050);
    assert_eq!(epochs_given(&outputs), vec![3, 4]);
    let [.., third, fourth] = outputs.as_slice() else {
        panic!("{outputs:?}");
    };

    // The chain that takes the place confirms a restriction after the
    // cutoffs of both epochs.
    world.source.chain().rollback_to(1);
    world.block(1089, Vec::new());
    let b3 = world.block(1091, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    let to_one = topic_one_narrowed(&[restricted_to(&[1])]);
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(2),
            healthy(b3),
            renarrowed(third, to_one.clone()),
            renarrowed(fourth, to_one.clone()),
            Seen::Tip {
                horizon: b3,
                narrowings: vec![(3, to_one.clone()), (4, to_one)],
            },
        ],
    );
}

#[test]
fn an_epoch_given_again_is_in_a_view_of_the_tip_though_a_later_one_ends_the_poll() {
    let mut world = on_a_ledger();
    world.source.chain().set_ledger_nonce(12, [0x77; 32]);
    assert_eq!(epochs_given(&world.poll_at(2050)), vec![3, 4]);

    // The chain that takes the place restricts topic one after the cutoff
    // of both epochs. The beacon has the nonce of ledger epoch 12, and
    // the block the follower asks for after a cutoff cannot be asked for.
    world.source.chain().rollback_to(1);
    let b2 = world.block(1822, vec![policy_change(0x40, (0xd0, 1), listing(&[1]))]);
    // The wall clock goes on into epoch 13, whose cutoff, slot 2820, the
    // chain has not passed: epoch 13 is of the window and the follower
    // asks for a block, after it has looked at epochs 3 and 4 again.
    world.source.fail(Question::BlockAfter, Fault::Away);
    let outputs = world.poll_at(3000);
    let to_one = topic_one_narrowed(&[restricted_to(&[1])]);
    assert_eq!(epochs_given(&outputs), vec![3, 4]);
    let [.., Seen::Tip {
        horizon,
        narrowings,
    }, unavailable] = outputs.as_slice()
    else {
        panic!("{outputs:?}");
    };
    assert_eq!(*horizon, b2);
    assert_eq!(narrowings, &vec![(3, to_one.clone()), (4, to_one)]);
    assert!(is_unavailable(unavailable));
}

/// One turn of a history in which confirmed blocks are replaced.
#[derive(Clone, Debug)]
enum Turn {
    /// A block with one change of a topic's entry.
    Change(Change),
    /// The blocks above the tip less this many go, and none of the first
    /// three: the snapshot of epoch 3 stays as it is.
    Replace { blocks: u64 },
}

fn any_turns() -> impl Strategy<Value = Vec<Turn>> {
    let change = (0_u64..40, any::<bool>(), any_policy(), any::<bool>()).prop_map(
        |(gap, second, policy, poll)| {
            Turn::Change(Change {
                gap,
                second,
                policy,
                poll,
            })
        },
    );
    proptest::collection::vec(
        prop_oneof![
            4 => change,
            1 => (1_u64..4).prop_map(|blocks| Turn::Replace { blocks }),
        ],
        0..16,
    )
}

/// The chain of a generated history as it stands after one of its blocks.
#[derive(Clone, Debug)]
struct Standing {
    slot: u64,
    /// Where each topic's entry is, while it has one.
    entries: [Option<(u8, u32)>; 2],
    /// The policy state the block confirmed, and for which topic.
    confirmed: Option<(usize, PublicationPolicy)>,
}

proptest! {
    // Each case reads its chain again from the start after every block
    // that is replaced.
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// A node that is in epoch 3 takes the inputs of that epoch once and
    /// its narrowings from the views of the tip from then on. Over a
    /// history in which confirmed blocks after the epoch's cutoff are
    /// replaced, what such a node holds at the end is what the chain as it
    /// is confirms after the cutoff, and what a follower that reads that
    /// chain for the first time gives with the inputs.
    #[test]
    fn a_node_in_an_epoch_holds_the_narrowings_of_the_chain_as_it_is(turns in any_turns()) {
        let mut world = World::new(0, 0);
        world.block(900, vec![genesis()]);
        world.block(900, vec![tx(0xd1)
            .spends(0x02, 0)
            .topic(&topic_datum(topic_two(), DatumPolicy::Open))]);
        world.block(986, Vec::new());
        let ids = [topic_one(), topic_two()];

        // What the node holds for epoch 3.
        let mut held = None;
        let mut take = |outputs: Vec<Seen>| -> Result<(), TestCaseError> {
            for output in outputs {
                match output {
                    Seen::Inputs { epoch, narrowings, .. } => {
                        prop_assert_eq!(epoch, 3);
                        // Inputs for the epoch the node is in are dropped.
                        held.get_or_insert(narrowings);
                    }
                    Seen::Tip { narrowings, .. } => {
                        for (epoch, narrowings) in narrowings {
                            prop_assert_eq!(epoch, 3);
                            prop_assert!(held.is_some(), "a view of the tip before the inputs");
                            held = Some(narrowings);
                        }
                    }
                    Seen::Status(ChainStatus::Healthy { .. } | ChainStatus::DeepRollback { .. })
                    | Seen::Addresses(_)
                    | Seen::Keys(_) => {}
                    // A poll while the chain is shorter than what was read.
                    Seen::Status(ChainStatus::Unavailable { reason })
                        if reason.contains("behind") => {}
                    Seen::Status(other) => prop_assert!(false, "{other:?}"),
                    Seen::Refused(reason) => prop_assert!(false, "{reason}"),
                }
            }
            Ok(())
        };
        take(world.poll_told(1050))?;

        // The chain after each block above the third.
        let mut chain = vec![Standing {
            slot: 986,
            entries: [Some((0xd0, 1)), Some((0xd1, 0))],
            confirmed: None,
        }];
        // The latest slot and the greatest height any block had.
        let (mut highest_slot, mut highest_height) = (986, 0);
        for (turn, id) in turns.iter().zip(0x60_u8..) {
            match turn {
                Turn::Change(change) => {
                    let last = chain.last().expect("the third block").clone();
                    let slot = last.slot + change.gap;
                    let which = usize::from(change.second);
                    let mut entries = last.entries;
                    let (txs, confirmed) = match entries[which] {
                        Some((spent, index)) => {
                            let mut next = tx(id).spends(spent, index);
                            if let Some(policy) = &change.policy {
                                next = next.topic(&topic_datum(ids[which], policy.clone()));
                            }
                            entries[which] = change.policy.as_ref().map(|_| (id, 0));
                            let observed = match &change.policy {
                                Some(policy) => crate::chain::publication_policy(policy),
                                None => PublicationPolicy::Restricted(BTreeSet::new()),
                            };
                            (vec![next], Some((which, observed)))
                        }
                        None => (Vec::new(), None),
                    };
                    let block = world.block(slot, txs);
                    highest_slot = highest_slot.max(slot);
                    highest_height = highest_height.max(block.height);
                    chain.push(Standing { slot, entries, confirmed });
                    if change.poll {
                        take(world.poll_told(1050))?;
                    }
                }
                Turn::Replace { blocks } => {
                    let keep = chain.len().saturating_sub(usize::try_from(*blocks).expect("a few")).max(1);
                    chain.truncate(keep);
                    world.source.chain().rollback_to(2 + u64::try_from(keep).expect("a few"));
                }
            }
        }
        // Last blocks, in slots of their own so that they are no blocks
        // that were there before, as many as make the chain longer than
        // any it was: a chain that takes the place of another is longer.
        let mut slot = highest_slot;
        loop {
            slot += 1;
            let block = world.block(slot, Vec::new());
            if block.height > highest_height {
                break;
            }
        }
        take(world.poll_told(1050))?;

        let mut expected = Narrowings::new();
        for (which, observed) in chain.iter().filter_map(|standing| standing.confirmed.as_ref()) {
            expected.entry(topic(ids[*which])).or_default().observe(observed);
        }
        prop_assert_eq!(held.as_ref(), Some(&expected));

        let mut fresh = world.second(0, 0);
        let mut at_once = BTreeMap::new();
        latest_narrowings(&mut at_once, &fresh.poll_told(1050));
        prop_assert_eq!(at_once, BTreeMap::from([(3, expected)]));
    }
}

#[test]
fn after_a_rollback_to_a_chain_with_no_deployment_an_epoch_given_is_measured_where_it_was_read() {
    let (mut world, _) = given_epoch_three();

    // The chain that takes the place has no deployment. A node may be in
    // epoch 3, which the chain as it is does not hold: the epoch is read
    // again at the cutoff its snapshot was read at, and has diverged.
    world.source.chain().rollback_to(0);
    world.block(901, Vec::new());
    let b2 = world.block(987, Vec::new());
    assert_eq!(
        world.poll(),
        vec![rolled_back(2), healthy(b2), unreadable(3), diverged(3)]
    );
    // For as long as it is so.
    assert_eq!(world.poll(), vec![healthy(b2), unreadable(3), diverged(3)]);

    // Once the wall clock has left epoch 3 it is let go, with its keys.
    // The parameters read from the chain before are not those of this
    // one: no cutoff is computed for epoch 4, no block is asked for at
    // it, and the status names the epoch after the last given.
    world.source.asked();
    assert_eq!(
        world.poll_at(1150),
        vec![
            healthy(b2),
            diverged(3),
            unreadable(4),
            Seen::Keys(BTreeSet::new()),
        ],
    );
    let asked = world.source.asked();
    assert!(
        !asked
            .iter()
            .any(|asked| matches!(asked, Asked::BlockAfter(_))),
        "{asked:?}"
    );
    // The epoch named stays the one after the last given, though no
    // epoch is followed any more.
    assert_eq!(world.poll(), vec![healthy(b2), unreadable(4)]);
}

#[test]
fn an_epoch_given_before_that_reads_as_it_did_is_given_again_though_the_horizon_cannot_be_read() {
    let (mut world, given) = given_epoch_three();

    // In the chain that takes the place of the one read, the parameter
    // output is spent after the cutoff of epoch 3. The registries at the
    // cutoff are what they were: the epoch is given again, and the status
    // names the epoch after it.
    world.source.chain().rollback_to(1);
    let b2 = world.block(987, vec![tx(0xd5).spends(0xd0, 0)]);
    assert_eq!(
        world.poll(),
        vec![rolled_back(2), healthy(b2), given, unreadable(4)]
    );
    assert_eq!(world.poll(), vec![healthy(b2), unreadable(4)]);
}

#[test]
fn after_a_rollback_to_a_chain_with_no_deployment_the_running_epoch_has_diverged_first() {
    // Epoch 3 is given and the wall clock is in it; epoch 4 is given too.
    let (mut world, _) = given_epoch_three();
    world.block(1086, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1060)), vec![4]);

    // The chain that takes the place has no deployment. The pass ends at
    // the first epoch that has diverged, as at any epoch that cannot be
    // prepared.
    world.source.chain().rollback_to(0);
    world.block(900, Vec::new());
    world.block(986, Vec::new());
    let b3 = world.block(1087, Vec::new());
    assert_eq!(
        world.poll(),
        vec![rolled_back(3), healthy(b3), unreadable(3), diverged(3)]
    );

    // Once the wall clock is in epoch 4, epoch 3 is let go and epoch 4
    // has diverged. The keys stay: epoch 4 holds them still.
    assert_eq!(
        world.poll_at(1150),
        vec![healthy(b3), diverged(3), unreadable(4), diverged(4)]
    );
    assert_eq!(world.poll(), vec![healthy(b3), unreadable(4), diverged(4)]);
}

#[test]
fn after_an_epoch_that_is_over_is_let_go_the_poll_goes_on_to_those_ahead() {
    let (mut world, _) = given_epoch_three();
    let b2 = world.source.chain().tip().expect("a tip");
    assert_eq!(world.poll_at(1150), vec![healthy(b2)]);

    // The deployment is made after the cutoff of epoch 3 and before that
    // of epoch 4, which is final. Epoch 3 is let go, and in the same poll
    // epoch 4 is given.
    world.source.chain().rollback_to(0);
    world.block(990, vec![genesis()]);
    let b2 = world.block(1090, Vec::new());
    assert_eq!(
        world.poll(),
        vec![
            rolled_back(2),
            healthy(b2),
            diverged(3),
            inputs(&world.source, 4),
        ],
    );
}

#[test]
fn the_keys_of_an_epoch_let_go_are_taken_back_though_the_source_ends_the_poll() {
    let (mut world, _) = given_epoch_three();
    let b2 = world.source.chain().tip().expect("a tip");
    assert_eq!(world.poll_at(1150), vec![healthy(b2)]);

    // Epoch 3 cannot be read any more. The cutoff of epoch 4 is not final
    // and the wall clock is past it, so the follower asks for a block,
    // and the source does not answer.
    world.source.chain().rollback_to(0);
    world.block(990, vec![genesis()]);
    let b2 = world.block(995, Vec::new());
    world.source.fail(Question::BlockAfter, Fault::Away);
    let outputs = world.poll();
    assert_eq!(
        outputs[..4],
        [
            rolled_back(2),
            healthy(b2),
            diverged(3),
            Seen::Keys(BTreeSet::new()),
        ],
    );
    assert!(is_unavailable(&outputs[4]));
    assert_eq!(outputs.len(), 5);
}

#[test]
fn after_a_rollback_an_epoch_behind_those_given_before_is_passed_over() {
    let mut world = World::deployed();
    world.block(1290, Vec::new());
    assert_eq!(epochs_given(&world.poll_at(1250)), vec![5, 6]);

    // The chain is read again, and the clock the follower is told is in
    // epoch 4. The follower gave later epochs before: the node is past
    // epoch 4, which is not given now for the first time. Epoch 5 is given
    // again.
    world.source.chain().rollback_to(1);
    world.block(1291, Vec::new());
    assert_eq!(epochs_given(&world.poll_told(1150)), vec![5]);
}

#[test]
fn a_source_that_reports_a_rollback_is_believed() {
    let (mut world, given) = given_epoch_three();
    let b3 = world.block(990, Vec::new());
    world
        .source
        .fail(Question::Transactions, Fault::RolledBack(7));
    assert_eq!(world.poll(), vec![rolled_back(7)]);

    // Everything is read again from the start of the chain.
    world.source.recover();
    world.source.asked();
    assert_eq!(world.poll(), vec![healthy(b3), given]);
    assert_eq!(
        world.source.fetches().first(),
        Some(&Asked::Transactions {
            watched: 1,
            after: 0,
            upto: 3
        }),
    );
}

// ---- what the follower holds ---------------------------------------------------------------

#[test]
fn node_outputs_that_are_no_entries_are_held_and_do_not_stop_the_reader() {
    let mut world = World::deployed();
    // Three hundred registrations of node 9's key that the operator did
    // not sign: each is an output at the node registry and none an entry.
    let unsigned = registration(9, vec![endpoint(9, 3009)]);
    let mut flood = tx(0x30);
    for _ in 0..300 {
        flood = flood.node(&unsigned);
    }
    world.block(950, vec![flood]);
    let b3 = world.block(986, Vec::new());

    assert_eq!(
        world.poll_at(1050),
        vec![
            Seen::Addresses(genesis_addresses()),
            healthy(b3),
            Seen::Keys(keys(&[1, 2])),
            inputs(&world.source, 3),
        ],
    );
    assert_eq!(world.core.registries().node_outputs(), 302);
}

#[test]
fn a_follower_goes_to_another_thread() {
    let world = World::deployed();
    world.block(986, Vec::new());
    world.wall_to(1050);
    let wall_slot = world.wall_slot();
    let World {
        mut core,
        mut source,
        ..
    } = world;
    let outputs = std::thread::spawn(move || core.step(&mut source, wall_slot))
        .join()
        .expect("the poll ends");
    assert_eq!(epochs_given(&seen(&outputs)), vec![3]);
}

mod driven;
