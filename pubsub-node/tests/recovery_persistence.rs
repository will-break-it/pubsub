//! A node of the CIP profile stopped and started again on what its
//! recovery persistence kept (appendix D 5.4): in memory and in files, it
//! takes no message twice and continues its own stream where it stood. A
//! node that cannot write where its stream stands stops before anything
//! of the publication goes out; one that cannot write anything else goes
//! on and says so.
//!
//! The nodes run in one process over the in-memory network, reading one
//! chain in memory (`common::cip`). The runtime's clock is paused.

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use common::cip::{start_of, ChainKind, NodeOptions, World};
use pubsub_node::chain::{DatumPolicy, Durability};
use pubsub_node::recovery::{
    FilePersistence, MemoryPersistence, PersistError, PersistOp, RecoveryPersistence,
    RestoredRecovery,
};
use pubsub_node::{
    DeploymentId, MessageHash, PersistenceMode, PublishOutcome, PublishRejection, RecoveryConfig,
};

/// The nodes of these tests; node 2 is the one stopped and started again.
const NODES: [u8; 3] = [0, 1, 2];
const RESTARTED: u8 = 2;

/// How many slots a wait is given.
const SOON: u64 = 8;

fn settings(persistence: PersistenceMode) -> RecoveryConfig {
    RecoveryConfig {
        persistence,
        ..RecoveryConfig::default()
    }
}

/// A world of the three nodes, node 2 started with `options`, in the full
/// mesh of epoch 0.
async fn meshed(options: NodeOptions) -> World {
    let mut world = World::new(ChainKind::Memory);
    world.advance_to(1).await;
    world.deploy(DatumPolicy::Open, &NODES);
    world.start_node(0).await;
    world.start_node(1).await;
    world.start_node_with(RESTARTED, options).await;
    world.advance_to(start_of(0) - 1).await;
    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &NODES)
        })
        .await;
    world
}

/// Lets slots pass until the numbered node has asked its peers what they
/// hold of its streams, and may number its first publication.
async fn caught_up(world: &mut World, n: u8) {
    let topic = world.topic();
    for _ in 0..SOON {
        if world.member(n).told.caught_up(&topic) {
            return;
        }
        let next = world.slot() + 1;
        world.advance_to(next).await;
    }
    panic!("node {n} never caught up");
}

/// Publishes `payload` at the numbered node, and returns the hash and the
/// sequence number it was published under once every node has it.
async fn publish(world: &mut World, n: u8, payload: &[u8]) -> (MessageHash, u64) {
    let outcome = world
        .member(n)
        .node
        .publish_local(world.topic(), None, Arc::from(payload))
        .await;
    let PublishOutcome::Accepted { sequence, hash, .. } = outcome else {
        panic!("node {n} published nothing: {outcome:?}");
    };
    world
        .until("the publication reaches every node", SOON, |world| {
            world.all_told(&NODES, &hash)
        })
        .await;
    (hash, sequence)
}

/// Node 2 publishes twice and node 0 once, node 2 is stopped and started
/// again with what `reopen` gives; it publishes once more. Returns the
/// world and the three hashes it had.
async fn restart_scenario(
    persistence: PersistenceMode,
    first: Box<dyn RecoveryPersistence>,
    reopen: impl FnOnce() -> (Box<dyn RecoveryPersistence>, RestoredRecovery),
) {
    let mut world = meshed(NodeOptions {
        recovery: settings(persistence),
        persistence: first,
        restored: RestoredRecovery::default(),
        ..NodeOptions::default()
    })
    .await;
    caught_up(&mut world, RESTARTED).await;
    caught_up(&mut world, 0).await;
    let (own0, sequence0) = publish(&mut world, RESTARTED, b"own 0").await;
    let (own1, sequence1) = publish(&mut world, RESTARTED, b"own 1").await;
    let (peer, _) = publish(&mut world, 0, b"of node 0").await;
    assert_eq!((sequence0, sequence1), (0, 1));

    world.stop_node(RESTARTED).await;
    let (persistence_again, restored) = reopen();
    assert_eq!(restored.cursors.len(), 1, "{persistence:?}");
    world
        .start_node_with(
            RESTARTED,
            NodeOptions {
                recovery: settings(persistence),
                persistence: persistence_again,
                restored,
                ..NodeOptions::default()
            },
        )
        .await;
    world
        .until("node 2 is back in the mesh", SOON * 4, |world| {
            world.full_mesh(0, &NODES)
        })
        .await;
    // Rounds of catch-up and range requests have had their time.
    let later = world.slot() + 6;
    world.advance_to(later).await;

    // The node continues its stream after its last publication, at once,
    // naming it as the parent.
    let (own2, sequence2) = publish(&mut world, RESTARTED, b"own 2").await;
    assert_eq!(sequence2, 2, "{persistence:?}");
    let delivery = world
        .member(0)
        .told
        .deliveries()
        .into_iter()
        .find(|delivery| delivery.hash == own2)
        .expect("node 0 has it");
    assert_eq!(delivery.message.plain.parent_hash, Some(own1.clone()));

    // Nothing it took before it stopped is taken again: of the messages
    // before, its application is told nothing after the restart.
    let told = world.member(RESTARTED).told.delivered_hashes();
    for before in [&own0, &own1, &peer] {
        assert!(
            !told.contains(before),
            "{persistence:?}: told again of {before}"
        );
    }
    assert_eq!(told, vec![own2], "{persistence:?}");
}

#[tokio::test(start_paused = true)]
async fn a_node_restarted_on_memory_takes_nothing_twice_and_continues_its_stream() {
    for persistence in [
        PersistenceMode::TrackerOnly,
        PersistenceMode::TrackerAndBodies,
    ] {
        let kept = MemoryPersistence::new();
        let again = kept.clone();
        restart_scenario(persistence, Box::new(kept.clone()), move || {
            (Box::new(again.clone()), again.restored())
        })
        .await;
    }
}

fn deployment() -> DeploymentId {
    DeploymentId::from_script_hash(common::cip::PARAMS)
}

fn open(dir: &Path) -> (FilePersistence, RestoredRecovery) {
    FilePersistence::open(dir, deployment(), Durability::NoSync).expect("opens")
}

#[tokio::test(start_paused = true)]
async fn a_node_restarted_on_its_files_takes_nothing_twice_and_continues_its_stream() {
    for persistence in [
        PersistenceMode::TrackerOnly,
        PersistenceMode::TrackerAndBodies,
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let (files, restored) = open(dir.path());
        assert_eq!(restored, RestoredRecovery::default());
        let path = dir.path().to_path_buf();
        restart_scenario(persistence, Box::new(files), move || {
            let (files, restored) = open(&path);
            (Box::new(files), restored)
        })
        .await;
    }
}

/// A persistence that refuses what `refuses` says, and keeps the rest in
/// memory.
struct Refusing {
    kept: MemoryPersistence,
    refuses: fn(&PersistOp) -> bool,
    refused: Arc<AtomicBool>,
}

impl RecoveryPersistence for Refusing {
    fn apply(&mut self, op: PersistOp) -> Result<(), PersistError> {
        if (self.refuses)(&op) {
            self.refused.store(true, Ordering::SeqCst);
            return Err(PersistError::Io(std::io::Error::other("the disk is full")));
        }
        self.kept.apply(op)
    }
}

// A node that cannot write where its stream stands stops: the request is
// answered that it stopped, nobody receives the publication, and whoever
// waits for the node to stop by itself is told.
#[tokio::test(start_paused = true)]
async fn a_node_that_cannot_write_its_cursor_stops_and_sends_nothing() {
    let refused = Arc::new(AtomicBool::new(false));
    let mut world = meshed(NodeOptions {
        recovery: settings(PersistenceMode::TrackerOnly),
        persistence: Box::new(Refusing {
            kept: MemoryPersistence::new(),
            refuses: |op| matches!(op, PersistOp::PublisherCursor { .. }),
            refused: Arc::clone(&refused),
        }),
        restored: RestoredRecovery::default(),
        ..NodeOptions::default()
    })
    .await;
    caught_up(&mut world, RESTARTED).await;
    let stopped = world.member(RESTARTED).node.stopped();
    let outcome = world
        .member(RESTARTED)
        .node
        .publish_local(world.topic(), None, Arc::from(b"lost".as_slice()))
        .await;
    assert_eq!(
        outcome,
        PublishOutcome::Rejected(PublishRejection::NodeStopped)
    );
    assert!(refused.load(Ordering::SeqCst));
    tokio::time::timeout(std::time::Duration::from_secs(5), stopped)
        .await
        .expect("the node stopped by itself");
    let later = world.slot() + 3;
    world.advance_to(later).await;
    for n in [0, 1, RESTARTED] {
        assert!(
            world.member(n).told.deliveries().is_empty(),
            "node {n} was told of the publication"
        );
    }
}

// A node that cannot write its snapshot goes on, and says so.
#[tokio::test(start_paused = true)]
async fn a_node_that_cannot_write_its_snapshot_goes_on_degraded() {
    let refused = Arc::new(AtomicBool::new(false));
    let mut world = meshed(NodeOptions {
        recovery: settings(PersistenceMode::TrackerOnly),
        persistence: Box::new(Refusing {
            kept: MemoryPersistence::new(),
            refuses: |op| matches!(op, PersistOp::Tracker(_)),
            refused: Arc::clone(&refused),
        }),
        restored: RestoredRecovery::default(),
        ..NodeOptions::default()
    })
    .await;
    // The install of epoch 0 asked for a snapshot.
    assert!(refused.load(Ordering::SeqCst));
    assert!(world.member(RESTARTED).node.persistence_degraded());
    assert!(!world.member(0).node.persistence_degraded());
    caught_up(&mut world, RESTARTED).await;
    let (hash, sequence) = publish(&mut world, RESTARTED, b"still here").await;
    assert_eq!(sequence, 0);
    assert!(world.all_told(&NODES, &hash));
}
