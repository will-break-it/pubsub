//! A topic that is flooded does not hold up another (ADR 0074): whole
//! nodes over the pipes, on a paused clock.
//!
//! The run is the one of the readiness review, smaller: 64 registered
//! identities send four megabytes a second on an open topic, through a
//! few nodes that pace nothing, while one node sends small alerts on a
//! restricted topic. No identity goes beyond what one publisher may have
//! accepted, so each of them alone is a publisher like any other.

use std::ops::RangeInclusive;

use super::*;
use crate::chain::Slot;
use crate::crypto::PublicKey;
use crate::epoch::inputs::{EpochInputs, NodeRecord, RegistrySnapshot, TopicRecord};
use crate::epoch::EpochRandomness;
use crate::epoch::EpochSchedule;
use crate::event::Event;
use crate::node::{Node as WholeNode, NodeParts};
use crate::recovery::{AppNotification, NotificationSink, RecoveryConfig};
use crate::state::{CoreStatus, PopulationRange};
use crate::strategies::config::{CipStrategyParams, NodeStrategies};
use crate::strategies::fanout::ForwardToAll;
use crate::topic_registry::PublicationPolicy;

/// The nodes that take part in both topics.
const HONEST: RangeInclusive<u8> = 1..=6;
/// The nodes the flood comes through. They are members of the open topic
/// only.
const HOSTILE: RangeInclusive<u8> = 11..=14;
/// The identities the flood is published under, 16 for each hostile node.
const IDENTITIES: RangeInclusive<u8> = 101..=164;
/// The node that sends the alerts.
const ALERTER: u8 = 1;

/// How long the flood lasts, in seconds.
const SECONDS: u64 = 20;
/// The payload of a flooding message: with one a second each, the 64
/// identities send 4 MB a second.
const FLOOD_PAYLOAD: usize = 62_500;
/// How many alerts are sent a second.
const ALERTS_PER_SECOND: u64 = 4;

fn open_topic() -> TopicId {
    TopicId::from_id([0x0f; 32])
}

fn alert_topic() -> TopicId {
    TopicId::from_id([0xa1; 32])
}

/// When a node was told of each alert, by sequence number.
#[derive(Default)]
struct Alerts(Mutex<BTreeMap<u64, Instant>>);

impl NotificationSink for Alerts {
    fn notify(&self, notification: AppNotification) {
        let AppNotification::Delivered(delivery) = notification else {
            return;
        };
        let plain = &delivery.message.plain;
        if plain.topic == alert_topic() {
            let mut told = self.0.lock().expect("not poisoned");
            told.entry(plain.sequence).or_insert_with(Instant::now);
        }
    }
}

fn message(by: u8, topic: TopicId, sequence: u64, payload: Vec<u8>) -> crate::SignedMessage {
    let plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic,
        publisher_id: PublisherId::new(signer(by).public_key()),
        parent_hash: None,
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    };
    let profile = Profile::Cip(CipProfile {
        deployment: deployment(),
    });
    profile
        .sign_message(signer(by).as_ref(), plain)
        .expect("a message with a CIP form")
}

/// The epoch the run is in: every node and every identity is registered,
/// and the alerts' topic lists the node that sends them.
fn epoch() -> Event {
    let public = |n: u8| -> PublicKey { signer(n).public_key() };
    let record = |topics: &[TopicId]| NodeRecord {
        active: true,
        topics: topics.iter().cloned().collect(),
    };
    let both = [open_topic(), alert_topic()];
    let topic_record = |policy| TopicRecord {
        policy,
        retention: 3,
        ends_at: None,
        schemes: BTreeMap::new(),
    };
    let restricted = PublicationPolicy::Restricted(BTreeSet::from([public(ALERTER)]));
    let nodes = HONEST
        .map(|n| (public(n), record(&both)))
        .chain(HOSTILE.map(|n| (public(n), record(&both[..1]))))
        .chain(IDENTITIES.map(|n| (public(n), record(&[]))));
    let mut snapshot = RegistrySnapshot {
        deployment: deployment(),
        cutoff: Slot(0),
        schedule: EpochSchedule::new(EpochIndex::ZERO, Slot(0), 1_000, None).expect("a schedule"),
        nodes: nodes.collect(),
        topics: BTreeMap::from([
            (open_topic(), topic_record(PublicationPolicy::Open)),
            (alert_topic(), topic_record(restricted)),
        ]),
        digest: [0; 32],
    };
    snapshot.digest = crate::chain::snapshot_digest(&snapshot).expect("a digest");
    Event::EpochInputs(Box::new(EpochInputs {
        index: EpochIndex::new(0),
        start_slot: Slot(0),
        end_slot: Slot(1_000),
        eta: EpochRandomness::from_bytes(&[0xe7; 32]).expect("32 bytes"),
        snapshot: Arc::new(snapshot),
        narrowings: Arc::default(),
    }))
}

/// Node `n`, whole, on the pipes of `world`.
async fn whole_node(world: &World, n: u8, recovery: RecoveryConfig) -> (WholeNode, Arc<Alerts>) {
    world.registry.set(n, vec![endpoint(addr(n))]);
    let told = Arc::new(Alerts::default());
    let strategies = NodeStrategies::cip(CipStrategyParams {
        self_id: identity(n),
        pick_count: 3,
        admission_budget: 4,
        selection_secret: signer(n).selection_secret(),
    })
    .expect("a pick count");
    let mut node = WholeNode::from_parts(NodeParts {
        profile: CipProfile {
            deployment: deployment(),
        },
        self_id: identity(n),
        network: Arc::new(world.transport(n, |_| {})),
        signer: signer(n),
        verifier: Arc::new(Ed25519Verifier),
        strategies,
        fanout_strategy: Arc::new(ForwardToAll),
        epoch: crate::EpochConfig::default(),
        recovery,
        notifications: told.clone(),
        population: PopulationRange::ANY,
        local_signers: Vec::new(),
        scheme_verifiers: Vec::new(),
        persistence: Box::new(crate::recovery::NoPersistence),
        restored: crate::recovery::RestoredRecovery::default(),
    })
    .await
    .expect("a node of the CIP profile");
    node.events().push(Event::SlotTick { slot: Slot(0) });
    node.events().push(epoch());
    let started = Instant::now();
    node.spawn_producer(move |queue| async move {
        for slot in 1.. {
            tokio::time::sleep_until(started + Duration::from_secs(slot)).await;
            queue.push(Event::SlotTick { slot: Slot(slot) });
        }
    });
    (node, told)
}

/// What a run gave.
struct Outcome {
    /// The alerts, each once for every node that was to be told.
    expected: usize,
    /// Those told within a second.
    in_time: usize,
    /// How the honest nodes stood at the end.
    honest: Vec<CoreStatus>,
}

/// Sends the alerts for as long as the flood lasts, and the flood beside
/// them if `flooded`.
async fn run(flooded: bool) -> Outcome {
    let settings = RecoveryConfig {
        delivery_record: crate::recovery::DeliveryRecord::NotificationsOnly,
        ..RecoveryConfig::default()
    };
    // A hostile node holds nothing back: its writer is as good as not
    // paced.
    let unpaced = RecoveryConfig {
        topic_rate_bytes: crate::recovery::config::MAX_TOPIC_RATE_BYTES,
        topic_burst_bytes: crate::recovery::config::MAX_TOPIC_BURST_BYTES,
        ..settings.clone()
    };
    let world = World::new();
    let mut honest = Vec::new();
    for n in HONEST {
        honest.push(whole_node(&world, n, settings.clone()).await);
    }
    let mut hostile = Vec::new();
    for n in HOSTILE {
        hostile.push(whole_node(&world, n, unpaced.clone()).await.0);
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    for (node, _) in &honest {
        for topic in node.status().topics {
            assert!(topic.links.len() >= 2, "linked on every topic: {topic:?}");
        }
    }

    let start = Instant::now();
    let mut sent = Vec::new();
    let steps = SECONDS * 16;
    for step in 0..steps {
        tokio::time::sleep_until(start + Duration::from_millis(step * 1_000 / 16)).await;
        if flooded {
            // One identity of each hostile node, in turn.
            let turn = u8::try_from(step % 16).expect("of sixteen");
            for (node, first) in hostile.iter().zip(IDENTITIES.step_by(16)) {
                let payload = vec![turn; FLOOD_PAYLOAD];
                node.publish(message(first + turn, open_topic(), step / 16, payload));
            }
        }
        if step % (16 / ALERTS_PER_SECOND) == 0 {
            let sequence = u64::try_from(sent.len()).expect("few");
            sent.push(Instant::now());
            let alert = message(ALERTER, alert_topic(), sequence, vec![0xa1; 300]);
            honest[0].0.publish(alert);
        }
    }
    tokio::time::sleep(Duration::from_secs(2)).await;

    let listeners = &honest[1..];
    let in_time = listeners
        .iter()
        .map(|(_, alerts)| {
            let told = alerts.0.lock().expect("not poisoned");
            let within = |(sequence, sent): &(u64, &Instant)| {
                told.get(sequence)
                    .is_some_and(|at| *at - **sent <= Duration::from_secs(1))
            };
            (0..).zip(&sent).filter(within).count()
        })
        .sum();
    Outcome {
        expected: sent.len() * listeners.len(),
        in_time,
        honest: honest.iter().map(|(node, _)| node.status()).collect(),
    }
}

// Without the flood every alert is there at once: what the run with the
// flood loses, it loses to the flood.
#[tokio::test(start_paused = true)]
async fn without_a_flood_every_alert_arrives_within_a_second() {
    let outcome = run(false).await;
    assert_eq!(outcome.in_time, outcome.expected);
}

#[tokio::test(start_paused = true)]
async fn alerts_arrive_within_a_second_while_another_topic_is_flooded() {
    let outcome = run(true).await;
    let Outcome {
        expected, in_time, ..
    } = outcome;
    assert!(
        in_time * 100 >= expected * 95,
        "{in_time} of {expected} alerts arrived within a second"
    );
    // The flood was there, and ended at the nodes that hold a budget.
    for status in &outcome.honest {
        for topic in &status.topics {
            let flooded = topic.topic == open_topic();
            assert_eq!(topic.refused_messages > 0, flooded, "{topic:?}");
        }
    }
}
