//! A devnet that `devnet init` made, run by nodes in this process: a node
//! on the chain-log clock takes its time from the log alone.

use std::sync::Arc;
use std::time::Duration;

use pubsub_node::config::{self, DevnetClockKind};
use pubsub_node::devnet::{self, DevnetSpec};
use pubsub_node::epoch::{SystemClock, WallClock};
use pubsub_node::runtime;
use pubsub_node::EpochPhase;

const PATIENCE: Duration = Duration::from_secs(60);

// A node on the chain-log clock of a devnet stays before the first epoch,
// however long it runs, until the log is ticked past its start; then it
// runs the epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_the_chain_log_clock_moves_when_the_log_is_ticked() {
    let root = tempfile::tempdir().expect("a directory");
    let spec = DevnetSpec {
        clock: DevnetClockKind::ChainLog,
        base_port: 0,
        seed: Some(3),
        ..DevnetSpec::new(1)
    };
    let wall: Arc<dyn WallClock> = Arc::new(SystemClock);
    let manifest = devnet::init(root.path(), &spec, &wall).expect("a devnet");
    let path = root.path().join(&manifest.nodes[0].config);
    let config = config::parse(
        &std::fs::read_to_string(&path).expect("the configuration"),
        path.parent().expect("its directory"),
    )
    .expect("valid");
    let node = runtime::start(config).await.expect("the node starts");

    // The chain has been read, and the node waits at slot 0.
    let mut status = node.node().watch_status();
    let read = tokio::time::timeout(PATIENCE, async {
        loop {
            if status.borrow_and_update().chain.is_some() {
                return;
            }
            status.changed().await.expect("the node runs");
        }
    })
    .await;
    assert!(read.is_ok(), "the node reads the chain");
    assert_eq!(node.node().watch_status().borrow().now_slot.0, 0);
    assert_ne!(
        node.node().watch_status().borrow().phase,
        EpochPhase::Running
    );

    // The first epoch starts at slot 4.
    let chain = devnet::chain_dir(root.path(), &manifest);
    assert_eq!(devnet::tick(&chain, 5).expect("a tick").0, 5);
    let running = tokio::time::timeout(PATIENCE, async {
        loop {
            if status.borrow_and_update().phase == EpochPhase::Running {
                return;
            }
            status.changed().await.expect("the node runs");
        }
    })
    .await;
    assert!(
        running.is_ok(),
        "the node runs the first epoch: {:#?}",
        node.node().watch_status().borrow()
    );
    assert_eq!(node.node().watch_status().borrow().now_slot.0, 5);
    node.shutdown().await;
}
