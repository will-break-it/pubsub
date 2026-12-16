//! The chain follower and a fork switch that lands between its check of
//! the horizon and its read of the next range: the read is not taken for
//! the chain's, and the follower reads the chain again.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pubsub_node::chain::{
    encode_node, encode_parameters, encode_topic, Authority, BeaconSource, BlockRef, ChainError,
    ChainSource, ChainTx, CipRules, ClockAnchor, Credential, DatumPolicy, DeploymentConfig,
    FollowerConfig, FollowerCore, FollowerOutput, Hash28, MemoryChain, MemoryOutput, MemoryTx,
    NetworkKind, NodeDatum, NodeEntryState, OutputRef, ParametersDatum, Slot, TopicDatum,
    TopicEntryState,
};
use pubsub_node::cip::registration::sign_proof;
use pubsub_node::cip::topic_id;
use pubsub_node::epoch::{ChainStatus, EpochIndex};
use pubsub_node::Ed25519Signer;

const PARAMS: Hash28 = [0x50; 28];
const NODES: Hash28 = [0x4e; 28];
const TOPICS: Hash28 = [0x54; 28];
const OPERATOR: Hash28 = [0xa1; 28];
const DEPOSIT: u64 = 100;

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
            seed: b"seed".to_vec(),
            lead: 10,
        },
    }
}

fn out(payment: Hash28, lovelace: u64, datum: Vec<u8>) -> MemoryOutput {
    MemoryOutput {
        payment,
        lovelace,
        tokens: Vec::new(),
        inline_datum: Some(datum),
    }
}

fn registration(n: u8, topic: [u8; 32]) -> NodeDatum {
    let signer = Ed25519Signer::from_seed(&[n; 32]);
    NodeDatum {
        node_id: signer.public_key_bytes(),
        pq_root: None,
        seq: 0,
        operator: Credential::Key(OPERATOR),
        topics: BTreeSet::from([topic]),
        endpoints: Vec::new(),
        deposit: DEPOSIT,
        registered_epoch: EpochIndex::new(3),
        state: NodeEntryState::Active,
        proof: sign_proof(&signer, &OPERATOR).expect("an Ed25519 signer"),
    }
}

fn genesis() -> MemoryTx {
    let first = OutputRef {
        tx_id: [0x01; 32],
        index: 0,
    };
    let topic = topic_id::derive(&first);
    MemoryTx {
        tx_hash: [0xd0; 32],
        inputs: vec![first],
        outputs: vec![
            out(PARAMS, 2, encode_parameters(&parameters())),
            out(
                TOPICS,
                2,
                encode_topic(&TopicDatum {
                    topic_id: topic,
                    authority: pubsub_node::chain::TopicAuthority::of(Credential::Key([0x0e; 28])),
                    quorum: 1,
                    pending: None,
                    seq: 0,
                    policy: DatumPolicy::Open,
                    retention: 3,
                    state: TopicEntryState::Live,
                }),
            ),
            out(NODES, DEPOSIT, encode_node(&registration(1, topic))),
            out(NODES, DEPOSIT, encode_node(&registration(2, topic))),
        ],
        required_signers: vec![OPERATOR],
    }
}

fn node_three() -> MemoryTx {
    let topic = topic_id::derive(&OutputRef {
        tx_id: [0x01; 32],
        index: 0,
    });
    MemoryTx {
        tx_hash: [0x33; 32],
        inputs: vec![OutputRef {
            tx_id: [0x02; 32],
            index: 0,
        }],
        outputs: vec![out(NODES, DEPOSIT, encode_node(&registration(3, topic)))],
        required_signers: vec![OPERATOR],
    }
}

type Reorg = Box<dyn FnOnce(&mut MemoryChain) + Send>;

/// A chain in memory whose history is replaced right after it answered one
/// `block_at`: what an indexer does that switches fork between two
/// requests.
struct Racing {
    chain: Arc<Mutex<MemoryChain>>,
    after_next_block_at: Option<Reorg>,
    asked: Vec<String>,
}

impl ChainSource for Racing {
    fn network(&self) -> NetworkKind {
        self.chain.lock().unwrap().network()
    }
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        self.chain.lock().unwrap().clock_anchor()
    }
    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.asked.push("tip".to_owned());
        self.chain.lock().unwrap().tip()
    }
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.asked.push(format!("block_at({height})"));
        let mut chain = self.chain.lock().unwrap();
        let answer = chain.block_at(height);
        if let Some(reorg) = self.after_next_block_at.take() {
            reorg(&mut chain);
            self.asked.push("<<reorg>>".to_owned());
        }
        answer
    }
    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        self.asked.push(format!("transactions({after},{upto}]"));
        self.chain
            .lock()
            .unwrap()
            .transactions(watched, after, upto)
    }
}

fn config() -> FollowerConfig {
    FollowerConfig {
        deployment: DeploymentConfig {
            parameter_script: PARAMS,
            parameter_token: None,
            creation_guard: false,
        },
        confirmation_depth: 2,
        poll_interval: Duration::from_millis(1),
        prepare_ahead: 1,
    }
}

fn follower() -> FollowerCore {
    FollowerCore::new(config(), Arc::new(CipRules), None)
}

fn chain_a() -> MemoryChain {
    let anchor = ClockAnchor {
        slot: Slot(0),
        unix_ms: 0,
        slot_length_ms: 1000,
    };
    let mut chain = MemoryChain::new(anchor, NetworkKind::Devnet);
    chain.push_block(Slot(900), vec![genesis()]);
    chain.push_block(Slot(910), Vec::new());
    chain.push_block(Slot(920), vec![node_three()]);
    chain.push_block(Slot(930), Vec::new());
    chain.push_block(Slot(940), Vec::new());
    chain
}

/// The fork that takes the place of blocks 3 and up: node 3 never
/// registered on it.
fn switch_to_b(chain: &mut MemoryChain) {
    chain.rollback_to(2);
    for slot in [921, 931, 941, 951, 961, 971] {
        chain.push_block(Slot(slot), Vec::new());
    }
}

fn summary(outputs: &[FollowerOutput]) -> Vec<String> {
    outputs
        .iter()
        .map(|output| match output {
            FollowerOutput::Inputs(inputs) => format!(
                "Inputs(epoch {}, {} nodes, digest {})",
                inputs.index.get(),
                inputs.snapshot.nodes.len(),
                hex(&inputs.snapshot.digest[..6])
            ),
            FollowerOutput::Status(status) => format!("Status({status:?})"),
            FollowerOutput::Tip(_) => "Tip".to_owned(),
            FollowerOutput::Addresses(addresses) => format!("Addresses({})", addresses.len()),
            FollowerOutput::SnapshotKeys(keys) => format!("SnapshotKeys({})", keys.len()),
            FollowerOutput::Refused(reason) => format!("Refused({reason})"),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The digest of a snapshot and how many nodes it holds.
type Snapshot = ([u8; 32], usize);

/// What a run of the scenario saw: whether a deep rollback was said, the
/// snapshot of epoch 3 given, and what was asked and given, poll by poll.
struct Run {
    rolled_back: bool,
    epoch_three: Option<Snapshot>,
    log: Vec<String>,
}

fn digest_of_epoch_three(outputs: &[FollowerOutput]) -> Option<Snapshot> {
    outputs.iter().find_map(|output| match output {
        FollowerOutput::Inputs(inputs) if inputs.index.get() == 3 => {
            Some((inputs.snapshot.digest, inputs.snapshot.nodes.len()))
        }
        _ => None,
    })
}

fn rolled_back(outputs: &[FollowerOutput]) -> bool {
    outputs.iter().any(|output| {
        matches!(
            output,
            FollowerOutput::Status(ChainStatus::DeepRollback { .. })
        )
    })
}

/// Runs the scenario; `in_the_window` puts the reorg between the horizon
/// check and the read of the next range, otherwise before the poll.
fn run(in_the_window: bool) -> Run {
    let chain = Arc::new(Mutex::new(chain_a()));
    let mut source = Racing {
        chain: Arc::clone(&chain),
        after_next_block_at: None,
        asked: Vec::new(),
    };
    let mut core = follower();
    let mut log = Vec::new();

    // Poll 1: tip 5, horizon block 3 of fork A, which registers node 3.
    log.push(format!(
        "poll1 {:?}",
        summary(&core.step(&mut source, Slot(950)))
    ));
    {
        let mut chain = chain.lock().unwrap();
        chain.push_block(Slot(950), Vec::new());
        chain.push_block(Slot(960), Vec::new());
    }
    let mut seen_rollback = false;
    if in_the_window {
        source.after_next_block_at = Some(Box::new(switch_to_b));
    } else {
        switch_to_b(&mut chain.lock().unwrap());
    }
    source.asked.clear();
    let poll2 = core.step(&mut source, Slot(965));
    seen_rollback |= rolled_back(&poll2);
    log.push(format!("poll2 asked {:?}", source.asked));
    log.push(format!("poll2 {:?}", summary(&poll2)));

    // The fork goes on past the cutoff of epoch 3 (slot 985).
    {
        let mut chain = chain.lock().unwrap();
        for slot in [990, 995, 999] {
            chain.push_block(Slot(slot), Vec::new());
        }
    }
    let mut digest = None;
    for poll in 3..6 {
        let outputs = core.step(&mut source, Slot(1001));
        seen_rollback |= rolled_back(&outputs);
        digest = digest.or(digest_of_epoch_three(&outputs));
        log.push(format!("poll{poll} {:?}", summary(&outputs)));
    }
    Run {
        rolled_back: seen_rollback,
        epoch_three: digest,
        log,
    }
}

/// What a follower that reads the final chain for the first time gives
/// of epoch 3.
fn fresh() -> Snapshot {
    let mut fresh_chain = chain_a();
    fresh_chain.push_block(Slot(950), Vec::new());
    fresh_chain.push_block(Slot(960), Vec::new());
    switch_to_b(&mut fresh_chain);
    for slot in [990, 995, 999] {
        fresh_chain.push_block(Slot(slot), Vec::new());
    }
    let mut fresh_source = Racing {
        chain: Arc::new(Mutex::new(fresh_chain)),
        after_next_block_at: None,
        asked: Vec::new(),
    };
    digest_of_epoch_three(&follower().step(&mut fresh_source, Slot(1001)))
        .expect("a fresh follower gives epoch 3")
}

// A fork switch before the poll is met at the horizon check.
#[test]
fn a_fork_switch_before_the_poll_is_a_deep_rollback() {
    let run = run(false);
    assert!(run.rolled_back, "{:#?}", run.log);
    assert_eq!(run.epoch_three, Some(fresh()), "{:#?}", run.log);
}

// A fork switch between the check of the horizon and the read of the next
// range is met when the range's ends are looked at again: what was read
// is thrown away, and the follower gives the chain's snapshot.
#[test]
fn a_fork_switch_between_the_check_and_the_read_is_a_deep_rollback() {
    let run = run(true);
    assert!(run.rolled_back, "{:#?}", run.log);
    assert_eq!(run.epoch_three, Some(fresh()), "{:#?}", run.log);
}
