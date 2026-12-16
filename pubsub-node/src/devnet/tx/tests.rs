use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use proptest::prelude::*;

use super::{
    announce_end, cancel_end, claim_node, claimable_from, create_topic, key_hash, register_node,
    retire_node, set_policy, update_node, Registries, TxError,
};
use crate::chain::{
    encode_node, ChainSource, CipRules, Credential, DatumPolicy, DevnetChain, DevnetOutput,
    DevnetTx, Durability, Endpoint, HostAddr, NodeDatum, NodeEntryState, PublisherEntry,
    RegistryIndex, Slot,
};
use crate::cip::registration;
use crate::devnet::{fuel, init, DevnetLedger, DevnetSpec, Manifest};
use crate::epoch::{EpochIndex, EpochSchedule, ManualClock};
use crate::{Ed25519Signer, SignatureScheme};

const START_MS: u64 = 1_700_000_000_000;
const SLOT_MS: u64 = 1_000;
const EPOCH_SLOTS: u64 = 10;

/// A devnet of two nodes, an open topic and a restricted one, written
/// through a clock the test moves.
struct World {
    _root: tempfile::TempDir,
    manifest: Manifest,
    registries: Registries,
    clock: Arc<ManualClock>,
    chain: DevnetChain,
}

impl World {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("a directory");
        let clock = Arc::new(ManualClock::new(START_MS));
        let spec = DevnetSpec {
            seed: Some(1),
            epoch_slots: EPOCH_SLOTS,
            topics: vec![
                "t0".parse().expect("a topic"),
                "news:restricted".parse().expect("a topic"),
            ],
            ..DevnetSpec::new(2)
        };
        let manifest = init(
            root.path(),
            &spec,
            &(clock.clone() as Arc<dyn crate::epoch::WallClock>),
        )
        .expect("a devnet");
        let chain = DevnetChain::open(
            &root.path().join("chain"),
            clock.clone(),
            Durability::NoSync,
        )
        .expect("the chain");
        let registries = manifest.registries().expect("the registries");
        Self {
            _root: root,
            manifest,
            registries,
            clock,
            chain,
        }
    }

    fn ledger(&mut self) -> DevnetLedger {
        DevnetLedger::scan(&mut self.chain, &self.manifest).expect("the ledger")
    }

    fn fuel(&mut self) -> crate::chain::OutputRef {
        fuel(
            &self.manifest.devnet_id().expect("an id"),
            self.chain.tip().expect("a tip").height,
        )
    }

    fn submit(&mut self, tx: DevnetTx) {
        let height = self.chain.submit(tx).expect("written");
        assert!(self.chain.took_effect(height).expect("a height"));
    }

    fn slot(&self) -> Slot {
        Slot((crate::epoch::WallClock::now_unix_ms(&*self.clock) - START_MS) / SLOT_MS)
    }

    fn advance(&self, slots: u64) {
        self.clock.advance(slots * SLOT_MS);
    }

    fn epoch(&self) -> EpochIndex {
        // The first epoch starts at slot 4.
        EpochIndex::new(self.slot().0.saturating_sub(4) / EPOCH_SLOTS)
    }

    fn topic(&self, alias: &str) -> [u8; 32] {
        self.manifest.topic_id(alias).expect("a topic")
    }

    fn node(&self, index: &str) -> [u8; 32] {
        self.manifest.node_id(index).expect("a node")
    }

    /// Registers `signer` on the open topic.
    fn register(&mut self, signer: &Ed25519Signer) {
        let ledger = self.ledger();
        let fuel = self.fuel();
        let topics = BTreeSet::from([self.topic("t0")]);
        let tx = register_node(
            &self.registries,
            &ledger,
            signer,
            topics,
            Vec::new(),
            self.epoch(),
            fuel,
        )
        .expect("a registration");
        self.submit(tx);
    }
}

fn signer(n: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[n; 32])
}

fn endpoint(port: u16) -> Endpoint {
    Endpoint {
        host: HostAddr::V4([127, 0, 0, 1]),
        port,
    }
}

// ---- the refusals of each builder ------------------------------------------------------

#[test]
fn a_registration_lists_live_topics_and_registers_a_key_once() {
    let mut world = World::new();
    let ledger = world.ledger();
    let fuel = world.fuel();
    let epoch = world.epoch();
    let registries = world.registries;
    let new = signer(9);
    assert_eq!(
        register_node(
            &registries,
            &ledger,
            &new,
            BTreeSet::new(),
            Vec::new(),
            epoch,
            fuel
        ),
        Err(TxError::EmptyTopics)
    );
    assert_eq!(
        register_node(
            &registries,
            &ledger,
            &new,
            BTreeSet::from([[0xee; 32]]),
            Vec::new(),
            epoch,
            fuel
        ),
        Err(TxError::UnknownTopic(hex::encode([0xee; 32])))
    );
    let many: Vec<Endpoint> = (1..=9).map(endpoint).collect();
    assert_eq!(
        register_node(
            &registries,
            &ledger,
            &new,
            BTreeSet::from([world.topic("t0")]),
            many,
            epoch,
            fuel
        ),
        Err(TxError::TooMany {
            what: "endpoints",
            got: 9,
            limit: 8
        })
    );
    // A key of the genesis is registered already.
    let genesis = crate::devnet::key(Some(1), "node", 0);
    assert_eq!(
        register_node(
            &registries,
            &ledger,
            &genesis,
            BTreeSet::from([world.topic("t0")]),
            Vec::new(),
            epoch,
            fuel
        ),
        Err(TxError::AlreadyRegistered)
    );
    world.register(&new);
    let entry = world
        .ledger()
        .node(&new.public_key_bytes())
        .cloned()
        .expect("registered");
    assert_eq!(entry.1, crate::devnet::DEPOSIT);
    assert_eq!(entry.2.state, NodeEntryState::Active);
}

#[test]
fn an_update_keeps_the_identity_and_the_state() {
    let mut world = World::new();
    let node = world.node("0");
    let registries = world.registries;
    let ledger = world.ledger();
    let epoch = world.epoch();
    assert_eq!(
        update_node(&registries, &ledger, &[0x11; 32], None, None, epoch),
        Err(TxError::NoSuchEntry)
    );
    assert_eq!(
        update_node(
            &registries,
            &ledger,
            &node,
            Some(BTreeSet::new()),
            None,
            epoch
        ),
        Err(TxError::EmptyTopics)
    );
    assert_eq!(
        update_node(
            &registries,
            &ledger,
            &node,
            Some(BTreeSet::from([[0xee; 32]])),
            None,
            epoch
        ),
        Err(TxError::UnknownTopic(hex::encode([0xee; 32])))
    );
    let before = ledger.node(&node).cloned().expect("an entry");
    let tx = update_node(
        &registries,
        &ledger,
        &node,
        None,
        Some(vec![endpoint(5000)]),
        epoch,
    )
    .expect("an update");
    world.submit(tx);
    let after = world.ledger().node(&node).cloned().expect("an entry");
    assert_eq!(after.2.endpoints, vec![endpoint(5000)]);
    assert_eq!(after.1, before.1);
    assert_eq!(
        (
            after.2.node_id,
            after.2.proof,
            after.2.deposit,
            after.2.state,
            after.2.operator
        ),
        (
            before.2.node_id,
            before.2.proof,
            before.2.deposit,
            before.2.state,
            before.2.operator
        )
    );
}

// An entry another operator registered, which no validator would let the
// devnet's operator spend, is refused by every builder that would.
#[test]
fn an_operator_missing_from_the_signers_is_refused() {
    let mut world = World::new();
    let stranger = signer(42);
    let other = [0x77; 28];
    let datum = NodeDatum {
        node_id: stranger.public_key_bytes(),
        pq_root: None,
        seq: 0,
        operator: Credential::Key(other),
        topics: BTreeSet::from([world.topic("t0")]),
        endpoints: Vec::new(),
        deposit: crate::devnet::DEPOSIT,
        registered_epoch: EpochIndex::ZERO,
        state: NodeEntryState::Active,
        proof: registration::sign_proof(&stranger, &other).expect("a proof"),
    };
    let fuel = world.fuel();
    world.submit(DevnetTx {
        inputs: vec![fuel],
        outputs: vec![DevnetOutput {
            payment: world.registries.node_registry,
            lovelace: crate::devnet::DEPOSIT,
            tokens: Vec::new(),
            inline_datum: Some(encode_node(&datum)),
        }],
        signers: vec![other],
    });
    let id = stranger.public_key_bytes();
    let registries = world.registries;
    let ledger = world.ledger();
    let (epoch, slot) = (world.epoch(), world.slot());
    assert_eq!(
        update_node(&registries, &ledger, &id, None, Some(Vec::new()), epoch),
        Err(TxError::NotOperator)
    );
    assert_eq!(
        retire_node(&registries, &ledger, &id, slot),
        Err(TxError::NotOperator)
    );
    assert_eq!(
        claim_node(&registries, &ledger, &id, slot),
        Err(TxError::NotOperator)
    );
}

// A retirement sets the claim after the next epoch to start, and after
// every epoch whose snapshot may already hold the node active; the deposit
// is not claimed before, and is claimed then.
#[test]
fn a_claim_before_claimable_from_is_refused() {
    let mut world = World::new();
    let node = world.node("1");
    let registries = world.registries;
    world.advance(5); // slot 5: epoch 0
    let ledger = world.ledger();
    assert_eq!(
        claim_node(&registries, &ledger, &node, world.slot()),
        Err(TxError::NotWithdrawing)
    );
    let tx = retire_node(&registries, &ledger, &node, world.slot()).expect("a retirement");
    world.submit(tx);
    let ledger = world.ledger();
    assert_eq!(
        ledger.node(&node).map(|entry| entry.2.state),
        Some(NodeEntryState::Withdrawing {
            claimable_from: EpochIndex::new(2)
        })
    );
    assert_eq!(
        retire_node(&registries, &ledger, &node, world.slot()),
        Err(TxError::Withdrawing)
    );
    world.advance(9); // slot 14: epoch 1, which may hold the node
    assert_eq!(
        claim_node(&registries, &ledger, &node, world.slot()),
        Err(TxError::ClaimTooEarly {
            claimable_from: 2,
            now: 1
        })
    );
    world.advance(10); // slot 24: epoch 2
    let tx = claim_node(&registries, &ledger, &node, world.slot()).expect("a claim");
    world.submit(tx);
    assert!(world.ledger().node(&node).is_none());
}

// max(e_wait + delay, e_last + 1): the first epoch to start at or after the
// retirement, plus the delay, and the epoch after the last one whose start
// is closer than the notice to it.
#[test]
fn claimable_from_follows_the_next_epoch_and_the_notice() {
    // Epochs of 10 slots from slot 4; a notice of 3 slots; a delay of 1.
    let schedule = EpochSchedule::new(EpochIndex::ZERO, Slot(4), 10, None).expect("a schedule");
    for (now, expected) in [
        (0, 1),  // before the first epoch, which is the next to start
        (4, 1),  // at the first epoch's start
        (5, 2),  // inside epoch 0: epoch 1 is the next to start
        (11, 2), // epoch 1 starts in 3 slots, not closer than the notice
        (12, 2), // epoch 1 starts in 2 slots: its snapshot may hold the node
        (14, 2), // at epoch 1's start
        (15, 3),
        (21, 3), // epoch 2 is the next to start
    ] {
        assert_eq!(
            claimable_from(&schedule, 3, 1, Slot(now)),
            EpochIndex::new(expected),
            "retired at slot {now}"
        );
    }
    // The last epoch closer than the notice: at slot 4 with a notice of 10
    // slots it is epoch 0 (epoch 1 starts 10 slots later), with 11 it is
    // epoch 1.
    assert_eq!(
        claimable_from(&schedule, 10, 1, Slot(4)),
        EpochIndex::new(1)
    );
    assert_eq!(
        claimable_from(&schedule, 11, 1, Slot(4)),
        EpochIndex::new(2)
    );
    // A notice longer than an epoch: at slot 4, the epochs that start at
    // 4, 6 and 8 are closer than 5 slots, and the last is epoch 2.
    let short = EpochSchedule::new(EpochIndex::ZERO, Slot(4), 2, None).expect("a schedule");
    assert_eq!(claimable_from(&short, 5, 1, Slot(4)), EpochIndex::new(3));
    assert_eq!(claimable_from(&short, 5, 4, Slot(4)), EpochIndex::new(4));
}

// An update of a withdrawing entry keeps its claim.
#[test]
fn an_update_keeps_a_withdrawal() {
    let mut world = World::new();
    let node = world.node("1");
    let registries = world.registries;
    world.advance(5);
    let ledger = world.ledger();
    world.submit(retire_node(&registries, &ledger, &node, world.slot()).expect("a retirement"));
    let ledger = world.ledger();
    let state = ledger.node(&node).map(|entry| entry.2.state);
    let tx = update_node(
        &registries,
        &ledger,
        &node,
        None,
        Some(vec![endpoint(5001)]),
        world.epoch(),
    )
    .expect("an update");
    world.submit(tx);
    let after = world.ledger().node(&node).cloned().expect("an entry");
    assert_eq!(after.2.endpoints, vec![endpoint(5001)]);
    assert_eq!(Some(after.2.state), state);
}

// An end is announced with notice when its epoch starts exactly the notice
// after now, and not a slot later.
#[test]
fn the_notice_is_met_at_its_last_slot() {
    let mut world = World::new();
    let registries = world.registries;
    let topic = world.topic("t0");
    let ledger = world.ledger();
    // Epoch 1 starts at slot 14; the notice is 3 slots.
    assert!(announce_end(&registries, &ledger, &topic, EpochIndex::new(1), Slot(11)).is_ok());
    assert_eq!(
        announce_end(&registries, &ledger, &topic, EpochIndex::new(1), Slot(12)),
        Err(TxError::InsideNotice)
    );
}

#[test]
fn a_topic_keeps_its_rules() {
    let mut world = World::new();
    let registries = world.registries;
    let fuel = world.fuel();
    assert_eq!(
        create_topic(&registries, DatumPolicy::Open, 0, fuel).map(|_| ()),
        Err(TxError::RetentionTooSmall)
    );
    let (tx, id) = create_topic(&registries, DatumPolicy::Open, 3, fuel).expect("a topic");
    assert_eq!(id, crate::cip::topic_id::derive(&fuel));
    world.submit(tx);
    assert_eq!(
        world.ledger().topic(&id).map(|entry| entry.2.retention),
        Some(3)
    );

    // A policy that lists a key whose hash is the owner's is refused.
    let ledger = world.ledger();
    let news = world.topic("news");
    assert_eq!(
        set_policy(&registries, &ledger, &[0xee; 32], DatumPolicy::Open),
        Err(TxError::NoSuchEntry)
    );
    let mut owner_key = registries;
    let key = [0x42; 32];
    owner_key.operator = key_hash(&key);
    assert_eq!(
        create_topic(&owner_key, DatumPolicy::restricted_ed25519([key]), 1, fuel).map(|_| ()),
        Err(TxError::OwnerIsPublisher)
    );
    let tx = set_policy(
        &registries,
        &ledger,
        &news,
        DatumPolicy::restricted_ed25519([key]),
    )
    .expect("a policy");
    world.submit(tx);
    assert_eq!(
        world
            .ledger()
            .topic(&news)
            .map(|entry| entry.2.policy.clone()),
        Some(DatumPolicy::restricted_ed25519([key]))
    );
}

// A publisher list with a key of each scheme is written in its tagged form,
// and the ledger and the reader give it back entry for entry. The owner may
// not be a publisher under either scheme.
#[test]
fn a_publisher_list_of_both_schemes_is_written_and_read_back() {
    let mut world = World::new();
    let registries = world.registries;
    let news = world.topic("news");
    let (ed25519, slh_dsa) = ([0x42; 32], [0x43; 32]);
    let policy = DatumPolicy::Restricted(vec![
        PublisherEntry::ed25519(ed25519),
        PublisherEntry::new(SignatureScheme::SlhDsaSha2_128s, slh_dsa),
    ]);
    let ledger = world.ledger();
    let tx = set_policy(&registries, &ledger, &news, policy.clone()).expect("a policy");
    world.submit(tx);
    assert_eq!(
        world
            .ledger()
            .topic(&news)
            .map(|entry| entry.2.policy.clone()),
        Some(policy.clone())
    );
    let view = world.view();
    assert_eq!(view.topics[&news].policy, policy);
    assert_eq!(
        view.topics[&news].policy.publishers(),
        Some(BTreeMap::from([
            (ed25519, SignatureScheme::Ed25519),
            (slh_dsa, SignatureScheme::SlhDsaSha2_128s),
        ]))
    );

    let mut owner_key = registries;
    owner_key.operator = key_hash(&slh_dsa);
    let fuel = world.fuel();
    assert_eq!(
        create_topic(&owner_key, policy, 1, fuel).map(|_| ()),
        Err(TxError::OwnerIsPublisher)
    );
}

// An end is announced with notice, moved only later and with notice, and
// cancelled with notice. With the devnet's notice of 3 slots and epochs of
// 10 from slot 4: at slot 5 epoch 1 (slot 14) is with notice; at slot 12
// it is not.
#[test]
fn an_end_is_announced_moved_and_cancelled_with_notice() {
    let mut world = World::new();
    let registries = world.registries;
    let topic = world.topic("t0");
    world.advance(5);
    let ledger = world.ledger();
    assert_eq!(
        cancel_end(&registries, &ledger, &topic, world.slot()),
        Err(TxError::NotEnding)
    );
    assert_eq!(
        announce_end(&registries, &ledger, &topic, EpochIndex::ZERO, world.slot()),
        Err(TxError::InsideNotice)
    );
    let tx = announce_end(
        &registries,
        &ledger,
        &topic,
        EpochIndex::new(2),
        world.slot(),
    )
    .expect("an end");
    world.submit(tx);
    let ledger = world.ledger();
    assert_eq!(
        announce_end(
            &registries,
            &ledger,
            &topic,
            EpochIndex::new(1),
            world.slot()
        ),
        Err(TxError::EndBroughtForward)
    );
    let tx = announce_end(
        &registries,
        &ledger,
        &topic,
        EpochIndex::new(3),
        world.slot(),
    )
    .expect("moved later");
    world.submit(tx);
    world.advance(30); // slot 35: epoch 3 starts at 34
    let ledger = world.ledger();
    assert_eq!(
        cancel_end(&registries, &ledger, &topic, world.slot()),
        Err(TxError::InsideNotice)
    );
    assert_eq!(
        announce_end(
            &registries,
            &ledger,
            &topic,
            EpochIndex::new(5),
            world.slot()
        ),
        Err(TxError::InsideNotice),
        "the end it moves is inside the notice"
    );
    // A topic that has ended takes no new member.
    let fuel = world.fuel();
    assert_eq!(
        register_node(
            &registries,
            &ledger,
            &signer(3),
            BTreeSet::from([topic]),
            Vec::new(),
            EpochIndex::new(3),
            fuel
        ),
        Err(TxError::UnknownTopic(hex::encode(topic)))
    );
}

// ---- the ledger scan is the reader's view ----------------------------------------------

#[derive(Clone, Debug)]
enum Step {
    Register(u8, bool),
    Update(u8, Option<bool>, Option<u16>),
    Retire(u8),
    Claim(u8),
    CreateTopic(bool),
    SetPolicy(bool, u8),
    AnnounceEnd(bool, u64),
    CancelEnd(bool),
    Advance(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0_u8..6, any::<bool>()).prop_map(|(n, both)| Step::Register(n, both)),
        (
            0_u8..8,
            proptest::option::of(any::<bool>()),
            proptest::option::of(1_u16..100)
        )
            .prop_map(|(n, topics, port)| Step::Update(n, topics, port)),
        (0_u8..8).prop_map(Step::Retire),
        (0_u8..8).prop_map(Step::Claim),
        any::<bool>().prop_map(Step::CreateTopic),
        (any::<bool>(), 0_u8..4).prop_map(|(news, keys)| Step::SetPolicy(news, keys)),
        (any::<bool>(), 0_u64..4).prop_map(|(news, ahead)| Step::AnnounceEnd(news, ahead)),
        any::<bool>().prop_map(Step::CancelEnd),
        (1_u64..15).prop_map(Step::Advance),
    ]
}

/// The node keys the steps act on: the two of the genesis, then six more.
fn key_of(n: u8) -> Ed25519Signer {
    if n < 2 {
        crate::devnet::key(Some(1), "node", u32::from(n))
    } else {
        signer(100 + n)
    }
}

impl World {
    fn apply(&mut self, step: &Step) -> Result<(), TxError> {
        let registries = self.registries;
        let ledger = self.ledger();
        let (slot, epoch) = (self.slot(), self.epoch());
        let (t0, news) = (self.topic("t0"), self.topic("news"));
        let topics = |both: bool| {
            let mut topics = BTreeSet::from([t0]);
            if both {
                topics.insert(news);
            }
            topics
        };
        let fuel = self.fuel();
        let tx = match *step {
            Step::Register(n, both) => {
                let key = key_of(n + 2);
                register_node(
                    &registries,
                    &ledger,
                    &key,
                    topics(both),
                    Vec::new(),
                    epoch,
                    fuel,
                )?
            }
            Step::Update(n, both, port) => {
                let id = key_of(n).public_key_bytes();
                update_node(
                    &registries,
                    &ledger,
                    &id,
                    both.map(topics),
                    port.map(|port| vec![endpoint(port)]),
                    epoch,
                )?
            }
            Step::Retire(n) => {
                retire_node(&registries, &ledger, &key_of(n).public_key_bytes(), slot)?
            }
            Step::Claim(n) => {
                claim_node(&registries, &ledger, &key_of(n).public_key_bytes(), slot)?
            }
            Step::CreateTopic(open) => {
                let policy = if open {
                    DatumPolicy::Open
                } else {
                    DatumPolicy::Restricted(Vec::new())
                };
                create_topic(&registries, policy, 2, fuel)?.0
            }
            Step::SetPolicy(news, keys) => {
                let topic = self.topic(if news { "news" } else { "t0" });
                let keys = (0..keys).map(|k| [k + 1; 32]);
                set_policy(
                    &registries,
                    &ledger,
                    &topic,
                    DatumPolicy::restricted_ed25519(keys),
                )?
            }
            Step::AnnounceEnd(news, ahead) => {
                let topic = self.topic(if news { "news" } else { "t0" });
                let at = EpochIndex::new(epoch.get() + ahead);
                announce_end(&registries, &ledger, &topic, at, slot)?
            }
            Step::CancelEnd(news) => {
                let topic = self.topic(if news { "news" } else { "t0" });
                cancel_end(&registries, &ledger, &topic, slot)?
            }
            Step::Advance(slots) => {
                self.advance(slots);
                return Ok(());
            }
        };
        self.submit(tx);
        Ok(())
    }

    /// What the reader makes of the chain.
    fn view(&mut self) -> crate::chain::RegistryView {
        let mut index = RegistryIndex::new(
            self.manifest.deployment().expect("a deployment"),
            Arc::new(CipRules),
        );
        let tip = self.chain.tip().expect("a tip");
        let watched = [
            self.registries.parameter,
            self.registries.node_registry,
            self.registries.topic_registry,
        ];
        for tx in self
            .chain
            .transactions(&watched, 0, tip.height)
            .expect("the chain")
        {
            index.apply(&tx).expect("in order");
        }
        index.view().expect("a view")
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // After any sequence of what the builders let through, the devnet's
    // ledger and the reader's index see the same registries.
    #[test]
    fn the_ledger_scan_is_the_readers_view(steps in proptest::collection::vec(step(), 1..24)) {
        let mut world = World::new();
        for step in &steps {
            let _ = world.apply(step);
        }
        let ledger = world.ledger();
        let view = world.view();
        prop_assert_eq!(&ledger.parameters().expect("parameters").1, &view.parameters);
        let nodes: BTreeMap<[u8; 32], NodeDatum> = ledger
            .nodes()
            .iter()
            .map(|(id, (_, _, datum))| (*id, datum.clone()))
            .collect();
        prop_assert_eq!(&nodes, &view.nodes);
        let topics: BTreeMap<_, _> = ledger
            .topics()
            .iter()
            .map(|(id, (_, _, datum))| (*id, datum.clone()))
            .collect();
        prop_assert_eq!(&topics, &view.topics);
    }
}
