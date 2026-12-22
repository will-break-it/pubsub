//! The runtime (`runtime::start`): a node of the reference implementation
//! assembled from its configuration file, on a devnet in a temporary
//! directory, with the system clock and the TCP transport on the loopback
//! interface.
//!
//! Every wait is on the node's state, through `Node::watch_status`, under
//! a deadline that only a fault reaches; none is a fixed sleep. The
//! devnet's slots last 100 ms, so an epoch begins within a second or two
//! of the deployment.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pubsub_node::chain::{
    encode_node, encode_parameters, encode_topic, Authority, BeaconSource, BlockRef, ChainError,
    ChainSource, ChainTx, ClockAnchor, Credential, DatumPolicy, DevnetChain, DevnetGenesis,
    DevnetOutput, DevnetTx, Durability, Endpoint, Hash28, HostAddr, NetworkKind, NodeDatum,
    NodeEntryState, OutputRef, ParametersDatum, Slot, TopicDatum, TopicEntryState,
};
use pubsub_node::cip::registration::sign_proof;
use pubsub_node::cip::topic_id;
use pubsub_node::config::{self, ControlAddr, NodeConfig};
use pubsub_node::control::{ControlClient, PhaseView, Published, StreamEvent};
use pubsub_node::crypto::keyfile;
use pubsub_node::devnet;
use pubsub_node::epoch::{SystemClock, WallClock};
use pubsub_node::recovery::{persist, PersistError};
use pubsub_node::runtime::{
    self, ChainParts, RunningNode, RuntimeError, StartParts, StopReason, DEVNET_TICK_PERIOD,
};
use pubsub_node::{
    AppNotification, CoreStatus, EpochIndex, EpochPhase, LinkState, Node, NotificationSink,
};

/// The script hash of the parameter output: the deployment's identity.
const PARAMS: Hash28 = [0x50; 28];
const NODES: Hash28 = [0x4e; 28];
const TOPICS: Hash28 = [0x54; 28];
const OPERATOR: Hash28 = [0xa1; 28];
const DEPOSIT: u64 = 100;
/// The length of a slot of the devnet.
const SLOT_MS: u64 = 100;
/// How many slots an epoch lasts.
const EPOCH_SLOTS: u64 = 20;
/// How many slots after the deployment the first epoch begins.
const FIRST_EPOCH_AFTER: u64 = 15;
/// The longest any wait of these tests may take. Reached only by a fault.
const PATIENCE: Duration = Duration::from_secs(60);

/// The key of the numbered node.
fn signer(n: u8) -> pubsub_node::Ed25519Signer {
    pubsub_node::Ed25519Signer::from_seed(&[n.wrapping_add(1); 32])
}

fn now_ms() -> u64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970");
    u64::try_from(since.as_millis()).expect("a time of this century")
}

/// A devnet in a temporary directory, and the files of the nodes on it.
struct Devnet {
    root: tempfile::TempDir,
    writer: DevnetChain,
    /// Which clock its nodes read (`chain.devnet_clock`).
    clock: &'static str,
}

impl Devnet {
    /// A devnet whose slot 0 began a little before now.
    fn new() -> Self {
        let root = tempfile::tempdir().expect("a temporary directory");
        let chain = root.path().join("chain");
        DevnetChain::init(
            &chain,
            &DevnetGenesis {
                system_start_unix_ms: now_ms() - 10 * SLOT_MS,
                slot_length_ms: SLOT_MS,
            },
        )
        .expect("a new devnet");
        let writer = DevnetChain::open(&chain, Arc::new(SystemClock), Durability::NoSync)
            .expect("the devnet opens");
        Self {
            root,
            writer,
            clock: "system",
        }
    }

    /// A devnet whose time stands still: its nodes are in the slot of the
    /// last record of its log until [`Devnet::pass`] writes a later one.
    fn standing_still() -> Self {
        Self {
            clock: "chain-log",
            ..Self::new()
        }
    }

    /// Moves the time of a devnet that stands still on by `slots`. Returns
    /// the slot it is in then.
    fn pass(&self, slots: u64) -> Slot {
        devnet::tick(&self.chain_dir(), slots).expect("a tick")
    }

    fn chain_dir(&self) -> PathBuf {
        self.root.path().join("chain")
    }

    /// The directory of the numbered node, with its key file.
    fn node_dir(&self, n: u8) -> PathBuf {
        let dir = self.root.path().join(format!("node{n}"));
        if !dir.exists() {
            std::fs::create_dir(&dir).expect("the node's directory");
            keyfile::write_new_secret(&dir.join("node.sk"), &signer(n)).expect("the key file");
        }
        dir
    }

    /// The configuration of the numbered node.
    fn config(&self, n: u8) -> NodeConfig {
        config::parse(&self.config_text(), &self.node_dir(n)).expect("the configuration is valid")
    }

    /// The configuration of the numbered node, with `more` after it,
    /// written to `node.toml` in its directory. Returns the file.
    fn config_file(&self, n: u8, more: &str) -> PathBuf {
        let file = self.node_dir(n).join("node.toml");
        std::fs::write(&file, format!("{}\n{more}", self.config_text())).expect("written");
        file
    }

    /// The text of the numbered node's configuration.
    fn config_text(&self) -> String {
        format!(
            r#"
[node]
key_file = "node.sk"
data_dir = "data"

[deployment]
parameter_script_hash = "{params}"

[chain]
source = "devnet"
devnet_dir = "{chain}"
devnet_clock = "{clock}"
poll_interval_ms = 50

[transport]
listen = "127.0.0.1:0"
allow_private_addresses = true

[profile]
pick_count = 10
admission_budget = 24
adversarial_fraction = "1/5"
failure_target = "1/10000"
honest_downtime = "0/1"
adversary_identities = "all"
confirmation_depth = 0
population_min = 1
population_max = 40
beacon_bias_bits = 0
"#,
            params = hex::encode(PARAMS),
            chain = self.chain_dir().display(),
            clock = self.clock,
        )
    }

    /// The slot the system clock is in.
    fn slot(&mut self) -> u64 {
        (now_ms() - self.writer.clock_anchor().expect("the anchor").unix_ms) / SLOT_MS
    }

    /// Puts the deployment on the chain: the parameters, with the first
    /// epoch a little after now, an open topic, and the registrations of
    /// `nodes`, each at the address given beside it. Returns the topic.
    fn deploy(&mut self, nodes: &[(u8, SocketAddr)]) -> [u8; 32] {
        self.deploy_with(nodes, |_| {})
    }

    /// [`Devnet::deploy`], with the parameters as `change` leaves them.
    fn deploy_with(
        &mut self,
        nodes: &[(u8, SocketAddr)],
        change: impl FnOnce(&mut ParametersDatum),
    ) -> [u8; 32] {
        let seed = OutputRef {
            tx_id: [0x01; 32],
            index: 0,
        };
        let topic = topic_id::derive(&seed);
        let mut parameters = ParametersDatum {
            node_registry: NODES,
            topic_registry: TOPICS,
            t_epoch: EPOCH_SLOTS,
            anchor_epoch: EpochIndex::new(0),
            anchor_slot: Slot(self.slot() + FIRST_EPOCH_AFTER),
            pending: None,
            authority: Authority::Authorised(Credential::Key([0xa7; 28])),
            cutoff_margin: 3,
            min_notice: 20,
            deposit: DEPOSIT,
            withdrawal_delay: 2,
            beacon: BeaconSource::Deterministic {
                seed: b"runtime".to_vec(),
                lead: 2,
            },
        };
        change(&mut parameters);
        let entry = TopicDatum {
            topic_id: topic,
            authority: pubsub_node::chain::TopicAuthority::of(Credential::Key([0x0e; 28])),
            quorum: 1,
            pending: None,
            seq: 0,
            policy: DatumPolicy::Open,
            retention: 3,
            state: TopicEntryState::Live,
        };
        let mut outputs = vec![
            pays(PARAMS, 2, encode_parameters(&parameters)),
            pays(TOPICS, 2, encode_topic(&entry)),
        ];
        for (n, addr) in nodes {
            let SocketAddr::V4(addr) = addr else {
                panic!("the nodes listen on IPv4")
            };
            let datum = NodeDatum {
                node_id: signer(*n).public_key_bytes(),
                pq_root: None,
                seq: 0,
                operator: Credential::Key(OPERATOR),
                topics: BTreeSet::from([topic]),
                endpoints: vec![Endpoint {
                    host: HostAddr::V4(addr.ip().octets()),
                    port: addr.port(),
                }],
                deposit: DEPOSIT,
                registered_epoch: EpochIndex::new(0),
                state: NodeEntryState::Active,
                proof: sign_proof(&signer(*n), &OPERATOR).expect("an Ed25519 signer"),
            };
            outputs.push(pays(NODES, DEPOSIT, encode_node(&datum)));
        }
        let height = self
            .writer
            .submit(DevnetTx {
                inputs: vec![seed],
                outputs,
                signers: vec![OPERATOR],
            })
            .expect("the deployment is appended");
        assert!(self.writer.took_effect(height).expect("a height"));
        topic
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

/// Waits until the node's status satisfies `reached`.
async fn until(node: &Node, what: &str, reached: impl Fn(&CoreStatus) -> bool) {
    let mut status = node.watch_status();
    let waited = tokio::time::timeout(PATIENCE, async {
        loop {
            if reached(&status.borrow_and_update()) {
                return;
            }
            status.changed().await.expect("the node runs");
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "{what}: not reached; the node stands at {:#?}",
        node.watch_status().borrow()
    );
}

/// Whether the status shows an active link with `peer` on some topic.
fn linked_with(status: &CoreStatus, peer: &pubsub_node::PeerId) -> bool {
    status.topics.iter().any(|topic| {
        topic
            .links
            .iter()
            .any(|link| link.peer == *peer && link.state == LinkState::Active)
    })
}

/// The local interface of a running node, connected.
async fn client(node: &RunningNode) -> ControlClient {
    ControlClient::connect(node.control_addr(), None)
        .await
        .expect("the local interface answers")
}

/// The path of a Unix socket the node listens on.
fn socket_path(node: &RunningNode) -> PathBuf {
    match node.control_addr() {
        ControlAddr::Unix(path) => path.clone(),
        ControlAddr::Tcp(_) => panic!("the default local interface is a Unix socket"),
    }
}

// The node starts on a devnet, says where it listens in one line, and
// installs the first epoch once the deployment is on the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_started_on_a_devnet_reaches_phase_running() {
    let mut devnet = Devnet::new();
    let node = runtime::start(devnet.config(0))
        .await
        .expect("the node starts");

    let line: serde_json::Value =
        serde_json::from_str(&node.startup_line()).expect("the start-up line is JSON");
    assert_eq!(
        line["node_id"],
        serde_json::Value::from(hex::encode(signer(0).public_key_bytes()))
    );
    assert_eq!(
        line["listen"],
        serde_json::Value::from(node.listen_addr().to_string())
    );
    assert_ne!(node.listen_addr().port(), 0, "the port the system chose");
    assert_eq!(
        line["control"],
        serde_json::Value::from(node.control_addr().to_string())
    );

    devnet.deploy(&[(0, node.listen_addr())]);
    until(node.node(), "phase running", |status| {
        status.phase == EpochPhase::Running && status.registered
    })
    .await;
    let mut client = client(&node).await;
    let status = client.status().await.expect("a status");
    assert_eq!(status.phase, PhaseView::Running);
    assert_eq!(
        status.listen.as_deref(),
        Some(node.listen_addr().to_string().as_str())
    );
    node.shutdown().await;
}

/// A devnet's chain whose clock anchor cannot be read until it is let.
struct Withheld {
    chain: DevnetChain,
    let_go: Arc<AtomicBool>,
    refused: Arc<AtomicU64>,
    asked: Arc<tokio::sync::Notify>,
}

impl ChainSource for Withheld {
    fn network(&self) -> NetworkKind {
        self.chain.network()
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        if self.let_go.load(Ordering::SeqCst) {
            return self.chain.clock_anchor();
        }
        self.refused.fetch_add(1, Ordering::SeqCst);
        self.asked.notify_one();
        Err(ChainError::Unavailable("withheld by the test".to_owned()))
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.chain.tip()
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.chain.block_at(height)
    }

    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        self.chain.transactions(watched, after, upto)
    }

    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.chain.ensure_block_after(slot)
    }
}

// While the chain's clock cannot be read the node is up, answers on its
// local interface, and says that it is starting; once it can be read the
// node follows the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn while_the_clock_anchor_is_unavailable_the_node_is_starting_and_answers() {
    let mut devnet = Devnet::new();
    let let_go = Arc::new(AtomicBool::new(false));
    let refused = Arc::new(AtomicU64::new(0));
    let asked = Arc::new(tokio::sync::Notify::new());
    let wall: Arc<dyn WallClock> = Arc::new(SystemClock);
    let chain = DevnetChain::open(&devnet.chain_dir(), Arc::clone(&wall), Durability::NoSync)
        .expect("the devnet opens");
    let node = runtime::start_with(
        devnet.config(0),
        StartParts {
            chain: Some(ChainParts {
                source: Box::new(Withheld {
                    chain,
                    let_go: Arc::clone(&let_go),
                    refused: Arc::clone(&refused),
                    asked: Arc::clone(&asked),
                }),
                wall,
                tick_period: DEVNET_TICK_PERIOD,
                nonces: None,
            }),
            also_notify: None,
            take_signals: false,
            import_snapshot: None,
        },
    )
    .await
    .expect("the node starts without the anchor");

    // Three refusals at least: the node has asked again, and waits.
    let again = tokio::time::timeout(PATIENCE, async {
        while refused.load(Ordering::SeqCst) < 3 {
            asked.notified().await;
        }
    })
    .await;
    assert!(again.is_ok(), "the node asks for the anchor again");
    assert!(node.is_starting());
    let mut client = client(&node).await;
    let hello = client.hello().await.expect("the interface answers hello");
    assert_eq!(hello.node_id.0, signer(0).public_key_bytes());
    assert_eq!(
        client.status().await.expect("a status").phase,
        PhaseView::Starting
    );

    let_go.store(true, Ordering::SeqCst);
    devnet.deploy(&[(0, node.listen_addr())]);
    until(node.node(), "phase running", |status| {
        status.phase == EpochPhase::Running
    })
    .await;
    assert!(!node.is_starting());
    assert_eq!(
        client.status().await.expect("a status").phase,
        PhaseView::Running
    );
    node.shutdown().await;
}

// A second node on the same data directory finds the first by the
// directory's lock, before it looks at the socket, and does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_instance_on_the_same_data_directory_is_already_running() {
    let devnet = Devnet::new();
    let first = runtime::start(devnet.config(0))
        .await
        .expect("the first starts");
    let second = runtime::start(devnet.config(0)).await;
    assert!(
        matches!(second, Err(RuntimeError::DataDirInUse)),
        "{:?}",
        second.err()
    );
    // The first is untouched, and answers.
    client(&first)
        .await
        .hello()
        .await
        .expect("the first answers");
    first.shutdown().await;
}

// A node on another data directory, told to listen on the socket of a
// node that runs, finds that node answering there and does not start.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_another_directory_does_not_take_the_socket_of_one_that_runs() {
    let devnet = Devnet::new();
    let first_config = devnet.config(0);
    let first_socket = first_config.control.listen.clone();
    let first = runtime::start(first_config)
        .await
        .expect("the first starts");
    let mut other = devnet.config(1);
    other.control.listen = first_socket;
    let second = runtime::start(other).await;
    assert!(
        matches!(second, Err(RuntimeError::AlreadyRunning)),
        "{:?}",
        second.err()
    );
    client(&first)
        .await
        .hello()
        .await
        .expect("the first answers");
    first.shutdown().await;
}

// A node whose local interface is on TCP has no socket a second node
// could find: the data directory's lock keeps the second off, before it
// touches the first one's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_instance_with_a_tcp_interface_does_not_start() {
    let devnet = Devnet::new();
    let tcp = |mut config: NodeConfig| {
        config.control.listen = ControlAddr::Tcp(
            config::LoopbackAddr::new("127.0.0.1:0".parse().expect("an address"))
                .expect("loopback"),
        );
        config.control.token_file = Some(config.node.data_dir.join("control.token"));
        config
    };
    let first = runtime::start(tcp(devnet.config(0)))
        .await
        .expect("the first starts");
    let second = runtime::start(tcp(devnet.config(0))).await;
    assert!(
        matches!(second, Err(RuntimeError::DataDirInUse)),
        "{:?}",
        second.err()
    );
    first.shutdown().await;
    // Once the first has stopped, the directory is free.
    let third = runtime::start(tcp(devnet.config(0)))
        .await
        .expect("the directory is free");
    third.shutdown().await;
}

// A node that stops removes its socket before it has written its last
// state: a node started then finds no socket, and the lock keeps it off
// until the first has stopped.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_stops_holds_its_directory_until_it_has_stopped() {
    let devnet = Devnet::new();
    let first = runtime::start(devnet.config(0))
        .await
        .expect("the first starts");
    // What a stop does first: the socket goes.
    std::fs::remove_file(socket_path(&first)).expect("the socket is removed");
    let second = runtime::start(devnet.config(0)).await;
    assert!(
        matches!(second, Err(RuntimeError::DataDirInUse)),
        "{:?}",
        second.err()
    );
    first.shutdown().await;
    let third = runtime::start(devnet.config(0))
        .await
        .expect("the directory is free once the first has stopped");
    third.shutdown().await;
}

// A token file that cannot be used is the configuration's fault: `run`
// says so as it does of a key file, with the exit code of a usage error.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unusable_token_file_is_a_usage_error() {
    let devnet = Devnet::new();
    let mut config = devnet.config(0);
    let token = devnet.node_dir(0).join("control.token");
    std::fs::write(&token, b"not a token").expect("written");
    set_mode(&token, 0o600);
    config.control.listen = ControlAddr::Tcp(
        config::LoopbackAddr::new("127.0.0.1:0".parse().expect("an address")).expect("loopback"),
    );
    config.control.token_file = Some(token);
    let error = runtime::start(config).await.err().expect("refused");
    assert!(
        matches!(
            error,
            RuntimeError::Control(pubsub_node::control::ControlError::Token(_))
        ),
        "{error:?}"
    );
    assert_eq!(error.exit_code(), 2);
}

// A socket left by a node that was killed answers nobody: it is removed,
// and the node starts.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_socket_left_by_a_killed_node_is_removed() {
    let devnet = Devnet::new();
    let config = devnet.config(0);
    let data = config.node.data_dir.clone();
    std::fs::create_dir(&data).expect("the data directory");
    set_mode(&data, 0o700);
    let socket = data.join("control.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).expect("a socket"));
    assert!(
        socket.exists(),
        "the socket file stays when its listener goes"
    );

    let node = runtime::start(config).await.expect("the node starts");
    client(&node).await.hello().await.expect("the node answers");
    node.shutdown().await;
}

// A file at the socket's path that is not a socket is never removed.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_at_the_sockets_path_is_left_and_the_node_does_not_start() {
    let devnet = Devnet::new();
    let config = devnet.config(0);
    let data = config.node.data_dir.clone();
    std::fs::create_dir(&data).expect("the data directory");
    set_mode(&data, 0o700);
    let socket = data.join("control.sock");
    std::fs::write(&socket, b"not a socket").expect("a file");

    let started = runtime::start(config).await;
    assert!(
        matches!(started, Err(RuntimeError::Control(_))),
        "{:?}",
        started.err()
    );
    assert_eq!(std::fs::read(&socket).expect("the file"), b"not a socket");
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("a mode");
}

// The data directory is created for its owner alone, and one that lets
// others in is refused, as is a socket's directory that does
// (`analysis.md`, F352).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_data_directory_and_the_sockets_directory_are_the_owners_alone() {
    use std::os::unix::fs::PermissionsExt;

    let devnet = Devnet::new();
    let config = devnet.config(0);
    let data = config.node.data_dir.clone();
    let node = runtime::start(config.clone())
        .await
        .expect("the node starts");
    let mode = std::fs::metadata(&data)
        .expect("created")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    node.shutdown().await;

    set_mode(&data, 0o750);
    let refused = runtime::start(config.clone()).await;
    assert!(
        matches!(refused, Err(RuntimeError::DataDirOpen { mode: 0o750 })),
        "{:?}",
        refused.err()
    );
    set_mode(&data, 0o700);

    // A socket elsewhere, in a directory others may enter.
    let open = devnet.root.path().join("open");
    std::fs::create_dir(&open).expect("a directory");
    set_mode(&open, 0o711);
    let mut elsewhere = config;
    elsewhere.control.listen = ControlAddr::Unix(open.join("control.sock"));
    let refused = runtime::start(elsewhere).await;
    assert!(
        matches!(
            refused,
            Err(RuntimeError::ControlDirectoryOpen { mode: 0o711 })
        ),
        "{:?}",
        refused.err()
    );
}

/// Two nodes on a devnet with a link between them, each knowing the
/// other's address.
async fn two_linked_nodes(devnet: &mut Devnet) -> (RunningNode, RunningNode) {
    let a = runtime::start(devnet.config(0)).await.expect("a starts");
    let b = runtime::start(devnet.config(1)).await.expect("b starts");
    devnet.deploy(&[(0, a.listen_addr()), (1, b.listen_addr())]);
    let (a_id, b_id) = (a.node().id().clone(), b.node().id().clone());
    until(a.node(), "a links with b", |status| {
        linked_with(status, &b_id)
    })
    .await;
    until(b.node(), "b links with a", |status| {
        linked_with(status, &a_id)
    })
    .await;
    (a, b)
}

/// Waits until `node` holds no session with `peer`.
async fn until_no_session(node: &RunningNode, peer: &pubsub_node::PeerId) {
    let gone = tokio::time::timeout(PATIENCE, async {
        while node.connected_peers().contains(peer) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(gone.is_ok(), "the session ends");
}

/// Two nodes of a devnet that stands still, linked and with nothing left to
/// say to each other: from here on neither sends the other anything of
/// itself.
///
/// The time passes until both have linked and each can publish. From then
/// on nothing begins, and what was on its way is waited for: `b` publishes
/// and `a` is told, so that `a` has had all that `b` sent it and has written
/// its answers; then `a` publishes and `b` is told, behind all of them.
async fn two_nodes_at_rest(devnet: &mut Devnet) -> (RunningNode, RunningNode) {
    let a = runtime::start(devnet.config(0)).await.expect("a starts");
    let b = runtime::start(devnet.config(1)).await.expect("b starts");
    let topic = devnet.deploy(&[(0, a.listen_addr()), (1, b.listen_addr())]);
    let both = [(&a, b.node().id()), (&b, a.node().id())];
    devnet.pass(FIRST_EPOCH_AFTER);
    let ready = tokio::time::timeout(PATIENCE, async {
        loop {
            let slot = devnet.pass(1);
            let mut ready = true;
            for (node, peer) in both {
                until(node.node(), "the slot", |status| status.now_slot >= slot).await;
                ready &= linked_with(&node.node().watch_status().borrow(), peer);
            }
            for (node, _) in both {
                ready = ready && publishes(node, topic, b"ready").await;
            }
            if ready {
                return;
            }
        }
    });
    assert!(ready.await.is_ok(), "both link and can publish");
    for (from, to, last) in [(&b, &a, "b's last"), (&a, &b, "a's last")] {
        let mut told = client(to)
            .await
            .subscribe(&[topic], None)
            .await
            .expect("the node's notifications");
        assert!(publishes(from, topic, last.as_bytes()).await);
        let heard = tokio::time::timeout(PATIENCE, async {
            loop {
                match told.next().await.expect("the stream reads") {
                    Some(StreamEvent::Message(event)) if event.payload_hex.0 == last.as_bytes() => {
                        return;
                    }
                    Some(_) => {}
                    None => panic!("the stream ended"),
                }
            }
        });
        assert!(heard.await.is_ok(), "the peer is told");
    }
    (a, b)
}

/// Whether `node` took `payload` for publication on `topic`: not before a
/// round of its own has told it where its stream stands.
async fn publishes(node: &RunningNode, topic: [u8; 32], payload: &[u8]) -> bool {
    match client(node).await.publish(topic, payload, None).await {
        Ok(_) => true,
        Err(refused) => {
            assert_eq!(refused.code(), Some("catch_up_pending"), "{refused}");
            false
        }
    }
}

// Shut down, a node tells every peer it holds a link with that the link
// ends: the peer is handed a message for it before the session goes.
// Dropped without a shutdown, the node tells it nothing. And the local
// interface's socket is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_sends_terminated_on_every_link_and_removes_the_socket() {
    let mut devnet = Devnet::standing_still();
    let (a, b) = two_nodes_at_rest(&mut devnet).await;
    let a_id = a.node().id().clone();
    let socket = socket_path(&a);
    assert!(socket.exists());

    let before = b.transport_stats().frames_in;
    a.shutdown().await;
    until_no_session(&b, &a_id).await;
    until(b.node(), "b no longer links with a", |status| {
        !linked_with(status, &a_id)
    })
    .await;
    let told = b.transport_stats().frames_in - before;
    assert!(
        told >= 1,
        "b was handed the end of its link: {told} messages"
    );
    assert!(!socket.exists(), "the socket is removed");
    b.shutdown().await;

    // The same, dropped: nothing is handed to the peer.
    let mut devnet = Devnet::standing_still();
    let (a, b) = two_nodes_at_rest(&mut devnet).await;
    let a_id = a.node().id().clone();
    let before = b.transport_stats().frames_in;
    drop(a);
    until_no_session(&b, &a_id).await;
    assert_eq!(b.transport_stats().frames_in, before);
    b.shutdown().await;
}

/// Waits until `node` has told its application that it caught up on
/// `topic`: from then on it publishes on it.
async fn until_caught_up(node: &RunningNode, topic: [u8; 32]) {
    let mut events = client(node)
        .await
        .subscribe(&[topic], Some(0))
        .await
        .expect("the node's notifications from the first");
    let caught_up = tokio::time::timeout(PATIENCE, async {
        loop {
            match events.next().await.expect("the stream reads") {
                Some(StreamEvent::CatchUpCompleted { .. }) => return,
                Some(_) => {}
                None => panic!("the stream ended"),
            }
        }
    })
    .await;
    assert!(caught_up.is_ok(), "the node catches up");
}

/// Has `node` publish on `topic`. A round that ended was not always enough
/// for the node to number its stream: it may have had its answer from a
/// peer the node did not pick itself. The node then says to ask again
/// after the next, and this does.
async fn publish_once_ready(node: &RunningNode, topic: [u8; 32], payload: &[u8]) -> Published {
    let mut client = client(node).await;
    let published = tokio::time::timeout(PATIENCE, async {
        loop {
            match client.publish(topic, payload, None).await {
                Err(refused) if refused.code() == Some("catch_up_pending") => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                outcome => return outcome,
            }
        }
    });
    published
        .await
        .expect("the node can number its stream")
        .expect("the node publishes")
}

/// A sink that panics at the first notification, on the node's event
/// loop.
struct Panics;

impl NotificationSink for Panics {
    fn notify(&self, _: AppNotification) {
        panic!("the test stops the event loop");
    }
}

// An event loop that ends by itself is a reason to stop, with exit code
// 1; the node then shuts down without a notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_event_loop_is_a_reason_to_stop() {
    let mut devnet = Devnet::new();
    let mut node = runtime::start_with(
        devnet.config(0),
        StartParts {
            chain: None,
            also_notify: Some(Arc::new(Panics)),
            take_signals: false,
            import_snapshot: None,
        },
    )
    .await
    .expect("the node starts");
    let topic = devnet.deploy(&[(0, node.listen_addr())]);
    until(node.node(), "phase running", |status| {
        status.phase == EpochPhase::Running && status.registered
    })
    .await;
    // The node's first notification, that it caught up on the topic,
    // or its own publication, stops the loop.
    let mut client = client(&node).await;
    let _ = client.publish(topic, b"the last", None).await;
    let reason = tokio::time::timeout(PATIENCE, node.wait(false))
        .await
        .expect("a reason to stop");
    assert_eq!(reason, StopReason::EventLoopStopped);
    assert_eq!(reason.exit_code(), 1);
    node.shutdown().await;
}

// A `shutdown` request on the local interface is a reason to stop, with
// exit code 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shutdown_request_is_a_reason_to_stop() {
    let devnet = Devnet::new();
    let mut node = runtime::start(devnet.config(0))
        .await
        .expect("the node starts");
    let mut client = client(&node).await;
    let _ = client.shutdown().await;
    let reason = tokio::time::timeout(PATIENCE, node.wait(false))
        .await
        .expect("a reason to stop");
    assert_eq!(reason, StopReason::ControlRequest);
    assert_eq!(reason.exit_code(), 0);
    let socket = socket_path(&node);
    node.shutdown().await;
    assert!(!socket.exists());
}

// The node keeps no list of what it received, whatever its configuration:
// its application is told through the local interface.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_keeps_no_list_of_received_deliveries() {
    let mut devnet = Devnet::new();
    let (a, b) = two_linked_nodes(&mut devnet).await;
    let topic = a
        .node()
        .subscriptions()
        .into_iter()
        .next()
        .expect("a topic");
    let mut events = client(&b)
        .await
        .subscribe(&[], None)
        .await
        .expect("b's notifications");
    let topic_bytes = *topic.id().expect("a topic of the CIP");
    until_caught_up(&a, topic_bytes).await;
    publish_once_ready(&a, topic_bytes, b"to b").await;
    let delivered = tokio::time::timeout(PATIENCE, events.next())
        .await
        .expect("b is told");
    assert!(
        matches!(delivered, Ok(Some(_))),
        "b is told of the message: {delivered:?}"
    );
    assert!(b.node().received_messages().is_empty());
    assert!(a.node().received_messages().is_empty());
    a.shutdown().await;
    b.shutdown().await;
}

// Each refusal of the runtime has its exit code: 2 for what the operator
// changes in a file, 1 for the rest.
#[test]
fn each_runtime_error_maps_to_its_exit_code() {
    let io = || std::io::Error::from(std::io::ErrorKind::Other);
    let no_key = keyfile::read_secret(Path::new("/nonexistent/key")).expect_err("no file");
    let strategy = pubsub_node::NodeStrategies::cip(pubsub_node::CipStrategyParams {
        self_id: pubsub_node::PeerId::new(pubsub_node::Signer::public_key(&signer(0))),
        pick_count: 0,
        admission_budget: 1,
        selection_secret: [0; 32],
    })
    .err()
    .expect("a pick count of 0 is refused");
    #[cfg_attr(not(feature = "indexer"), allow(unused_mut))]
    let mut usage = vec![
        RuntimeError::key("node.key_file", &no_key),
        RuntimeError::ControlDirectoryOpen { mode: 0o755 },
        RuntimeError::DataDirOpen { mode: 0o755 },
        RuntimeError::TokenEnv("chain.indexer_token_env"),
        RuntimeError::StaleRecovery,
        RuntimeError::PinnedEpochMissing,
        RuntimeError::ImportWithoutFreeze,
        RuntimeError::Import {
            reason: "the file is not an epoch".to_owned(),
        },
        RuntimeError::Unsupported("not built"),
        RuntimeError::Strategy(strategy),
        RuntimeError::Control(pubsub_node::control::ControlError::Token(
            pubsub_node::control::TokenFileError::NotAToken,
        )),
        RuntimeError::Control(pubsub_node::control::ControlError::Token(
            pubsub_node::control::TokenFileError::Permissions { mode: 0o644 },
        )),
        RuntimeError::Control(pubsub_node::control::ControlError::NoTokenFile),
    ];
    #[cfg(feature = "indexer")]
    usage.push(RuntimeError::Indexer(
        pubsub_node::chain::KoiosConfigError::Scheme,
    ));
    for error in usage {
        assert_eq!(error.exit_code(), 2, "{error}");
    }
    let failure = [
        RuntimeError::AlreadyRunning,
        RuntimeError::DataDirInUse,
        RuntimeError::ControlInUse,
        RuntimeError::DataDir {
            what: "cannot be created",
            source: io(),
        },
        RuntimeError::ControlSocket {
            what: "cannot be removed",
            source: io(),
        },
        RuntimeError::chain(&ChainError::Io(io())),
        RuntimeError::transport(&pubsub_node::TransportError::UnsupportedIdentity),
        RuntimeError::Node(pubsub_node::NodeError::VerifierNotEd25519),
        RuntimeError::Control(pubsub_node::control::ControlError::SocketExists),
        RuntimeError::persistence(&PersistError::WrongDeployment),
        RuntimeError::EpochStore {
            kind: std::io::ErrorKind::PermissionDenied,
        },
        RuntimeError::persistence(&PersistError::Corrupt {
            file: "tracker.snapshot".to_owned(),
        }),
    ];
    for error in failure {
        assert_eq!(error.exit_code(), 1, "{error}");
    }
    for (reason, code) in [
        (StopReason::Signal, 0),
        (StopReason::StdinClosed, 0),
        (StopReason::ControlRequest, 0),
        (StopReason::EventLoopStopped, 1),
        (StopReason::DeploymentRefused, 2),
    ] {
        assert_eq!(reason.exit_code(), code, "{reason:?}");
    }
}

// No refusal of the runtime repeats a path or an address of the
// configuration, in its message, its debug form or its sources.
#[test]
fn a_refusal_names_the_setting_and_not_its_path() {
    let path = Path::new("/a/secret/place/node.sk");
    let chain = ChainError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "/a/secret/place/chain.log: not found",
    ));
    let bind = pubsub_node::TransportError::Bind {
        addr: "10.9.8.7:6543".parse().expect("an address"),
        source: std::io::Error::from(std::io::ErrorKind::AddrInUse),
    };
    // A devnet whose genesis is not one: its message names the file.
    let broken = tempfile::tempdir().expect("a temporary directory");
    let secret = broken.path().join("secret");
    std::fs::create_dir(&secret).expect("a directory");
    std::fs::write(secret.join("genesis.toml"), "not a genesis").expect("a file");
    std::fs::write(secret.join("chain.log"), "").expect("a file");
    let Err(malformed) = DevnetChain::open(&secret, Arc::new(SystemClock), Durability::NoSync)
    else {
        panic!("a genesis that is not one is refused");
    };
    assert!(malformed.to_string().contains("secret"), "{malformed}");
    let errors = [
        RuntimeError::key(
            "node.key_file",
            &keyfile::read_secret(path).expect_err("no file"),
        ),
        RuntimeError::chain(&chain),
        RuntimeError::chain(&malformed),
        RuntimeError::chain(&ChainError::Unavailable("http://10.9.8.7/".to_owned())),
        RuntimeError::transport(&bind),
        RuntimeError::persistence(&PersistError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "/a/secret/place/recovery: permission denied",
        ))),
    ];
    for error in errors {
        let mut shown = vec![error.to_string(), format!("{error:?}")];
        let mut source = std::error::Error::source(&error);
        while let Some(inner) = source {
            shown.push(inner.to_string());
            source = inner.source();
        }
        for text in shown {
            assert!(
                !text.contains("secret") && !text.contains("10.9.8.7"),
                "{text}"
            );
        }
    }
    let key = RuntimeError::key(
        "node.key_file",
        &keyfile::read_secret(path).expect_err("no file"),
    );
    assert!(key.to_string().starts_with("node.key_file: "), "{key}");
}

/// The configuration of the numbered node, keeping its tracker and the
/// bodies it holds in its data directory.
fn keeping(devnet: &Devnet, n: u8) -> NodeConfig {
    let mut config = devnet.config(n);
    config.recovery.persistence = pubsub_node::PersistenceMode::TrackerAndBodies;
    config
}

/// Node `n`'s configuration with its recovery state kept nowhere.
fn keeping_nothing(devnet: &Devnet, n: u8) -> NodeConfig {
    let mut config = devnet.config(n);
    config.recovery.persistence = pubsub_node::PersistenceMode::Off;
    config
}

// A node that keeps its recovery state opens it in its data directory,
// writes its place in each stream it publishes on there, and leaves its
// tracker there at shutdown; restarted on that directory, it goes on
// with the next sequence number of its stream. (Here its peer could have
// told it that as well: that the node itself remembers is shown in
// `tests/recovery_persistence.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_restarted_on_its_data_directory_goes_on_with_its_stream() {
    let mut devnet = Devnet::new();
    let a = runtime::start(keeping(&devnet, 0)).await.expect("a starts");
    let b = runtime::start(keeping(&devnet, 1)).await.expect("b starts");
    let recovery = devnet.node_dir(0).join("data").join(runtime::RECOVERY_DIR);
    assert!(recovery.join("deployment").is_file(), "the state is opened");
    let topic = devnet.deploy(&[(0, a.listen_addr()), (1, b.listen_addr())]);
    until_caught_up(&a, topic).await;
    let first = publish_once_ready(&a, topic, b"before").await;
    let cursors: Vec<_> = std::fs::read_dir(recovery.join("publisher"))
        .expect("the publisher directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    let [cursor] = cursors.as_slice() else {
        panic!("one cursor file: {cursors:?}");
    };
    let cursor = persist::decode_cursor(&std::fs::read(cursor).expect("the cursor file"))
        .expect("a sound cursor");
    assert_eq!(
        (
            cursor.sequence,
            *cursor.hash.as_bytes(),
            cursor.published_through
        ),
        (first.sequence, first.hash.0, Some(first.sequence))
    );
    a.shutdown().await;
    assert!(
        recovery.join("tracker.snapshot").is_file(),
        "the tracker is kept"
    );
    let a = runtime::start(keeping(&devnet, 0))
        .await
        .expect("a starts again");
    until_caught_up(&a, topic).await;
    let next = publish_once_ready(&a, topic, b"after").await;
    assert_eq!(next.sequence, first.sequence + 1);
    assert!(!a.node().persistence_degraded());
    a.shutdown().await;
    b.shutdown().await;
}

/// The start of a node on `config`, which is refused for its recovery
/// state: the refusal, checked to name no path of the node's directory.
async fn refused_for_its_state(config: NodeConfig, dir: &Path) -> RuntimeError {
    let Err(refused) = runtime::start(config).await else {
        panic!("the start is refused");
    };
    assert!(
        matches!(refused, RuntimeError::Persistence { .. }),
        "{refused:?}"
    );
    assert_eq!(refused.exit_code(), 1);
    let shown = format!("{refused} {refused:?}");
    assert!(!shown.contains(&*dir.to_string_lossy()), "{shown}");
    refused
}

// A cursor file that is not what the node wrote refuses the start, and
// the refusal names the file within the recovery directory, not the
// directory's path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cursor_file_that_is_not_sound_refuses_the_start() {
    let devnet = Devnet::new();
    let node = runtime::start(keeping(&devnet, 0))
        .await
        .expect("it starts");
    node.shutdown().await;
    let dir = devnet.node_dir(0);
    let name = format!("{}.{}.cursor", "77".repeat(32), "ab".repeat(32));
    std::fs::write(
        dir.join("data")
            .join(runtime::RECOVERY_DIR)
            .join("publisher")
            .join(&name),
        b"not a cursor",
    )
    .expect("a file");
    let refused = refused_for_its_state(keeping(&devnet, 0), &dir).await;
    assert!(refused.to_string().contains(&name), "{refused}");
}

// A data directory that holds another deployment's state refuses the
// start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_state_of_another_deployment_refuses_the_start() {
    let devnet = Devnet::new();
    let node = runtime::start(keeping(&devnet, 0))
        .await
        .expect("it starts");
    node.shutdown().await;
    let mut other = keeping(&devnet, 0);
    other.deployment.parameter_script_hash = [0x51; 28];
    let refused = refused_for_its_state(other, &devnet.node_dir(0)).await;
    assert!(
        refused.to_string().contains("another deployment"),
        "{refused}"
    );
}

// A node that keeps nothing does not start on a data directory where an
// earlier run kept where its streams stood: it would leave the cursors
// there as they stand, and a later run keeping them would number its
// next publication at a position this run may have published at. State
// that holds no cursor, or that was moved away, is not in the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_keeps_nothing_does_not_start_on_kept_cursors() {
    let devnet = Devnet::new();
    let node = runtime::start(keeping(&devnet, 0))
        .await
        .expect("it starts");
    node.shutdown().await;
    let node = runtime::start(keeping_nothing(&devnet, 0))
        .await
        .expect("no cursor is kept: it starts keeping nothing");
    node.shutdown().await;

    let data = devnet.node_dir(0).join("data");
    let cursor = pubsub_node::recovery::PublisherCursor {
        sequence: 3,
        hash: pubsub_node::MessageHash::new([0x33; 32]),
        published_through: Some(3),
    };
    std::fs::write(
        data.join(runtime::RECOVERY_DIR)
            .join("publisher")
            .join(format!("{}.{}.cursor", "77".repeat(32), "ab".repeat(32))),
        persist::encode_cursor(&cursor),
    )
    .expect("a cursor");
    let Err(refused) = runtime::start(keeping_nothing(&devnet, 0)).await else {
        panic!("the start is refused");
    };
    assert!(
        matches!(refused, RuntimeError::StaleRecovery),
        "{refused:?}"
    );
    assert_eq!(refused.exit_code(), 2);
    assert!(!format!("{refused} {refused:?}").contains(&*data.to_string_lossy()));
    std::fs::rename(
        data.join(runtime::RECOVERY_DIR),
        devnet.node_dir(0).join("set-aside"),
    )
    .expect("moved away");
    let node = runtime::start(keeping_nothing(&devnet, 0))
        .await
        .expect("it starts keeping nothing");
    node.shutdown().await;
}

// A deployment whose least notice is below the longest lead of a
// registration cutoff is refused once the chain reader reads it: the node
// stops with exit code 2 and says why, naming no path. One whose least
// notice equals the lead is taken, as every other test here shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deployment_the_node_does_not_take_part_in_stops_it() {
    let mut devnet = Devnet::new();
    let mut node = runtime::start(devnet.config(0)).await.expect("it starts");
    // The beacon's lead is 2 slots and the margin 3: the longest lead of a
    // cutoff is 5 slots.
    devnet.deploy_with(&[(0, node.listen_addr())], |parameters| {
        parameters.min_notice = 4;
    });
    let reason = tokio::time::timeout(PATIENCE, node.wait(false))
        .await
        .expect("the node stops");
    assert_eq!(reason, StopReason::DeploymentRefused);
    assert_eq!(reason.exit_code(), 2);
    let refusal = node.refusal().expect("a reason");
    assert!(refusal.contains("least notice of 4 slots"), "{refusal}");
    assert!(refusal.contains("5 slots"), "{refusal}");
    assert!(!refusal.contains(&*devnet.node_dir(0).to_string_lossy()));
    node.shutdown().await;
}

// ---- frozen-snapshot mode -----------------------------------------------------------

/// The `[epoch]` table of a node that freezes, pinned to `pin` if given.
fn freezing(pin: Option<(u64, [u8; 32])>) -> String {
    let pinned = pin.map_or_else(String::new, |(epoch, digest)| {
        format!(
            "pinned_epoch = {epoch}\npinned_snapshot = \"{}\"\n",
            hex::encode(digest)
        )
    });
    format!("[epoch]\ndegraded_policy = \"freeze\"\n{pinned}")
}

/// `ctl` with `args`, run as the command runs it, on a thread of its own:
/// its exit code, and what it printed and said.
async fn ctl(args: &[&str]) -> (u8, String, String) {
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    tokio::task::spawn_blocking(move || ctl_now(&args))
        .await
        .expect("ctl returns")
}

fn ctl_now(args: &[String]) -> (u8, String, String) {
    use clap::Parser;
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        ctl: pubsub_node::cli::CtlArgs,
    }
    let cli = Cli::try_parse_from(std::iter::once("ctl").chain(args.iter().map(String::as_str)))
        .expect("the arguments parse");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = pubsub_node::cli::ctl::run(&cli.ctl, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).expect("text"),
        String::from_utf8(err).expect("text"),
    )
}

/// The start of a node on `config` with `import`, which is refused.
async fn refused_with(config: NodeConfig, import: Option<PathBuf>) -> RuntimeError {
    let Err(refused) = runtime::start_with(
        config,
        StartParts {
            import_snapshot: import,
            ..StartParts::default()
        },
    )
    .await
    else {
        panic!("the start is refused");
    };
    refused
}

/// The starts of node 1 that are refused: pinned with no epoch kept, with
/// a file that is not an epoch or is not there, and an import under a
/// policy that does not freeze. No refusal repeats a path.
async fn pinned_starts_refused(devnet: &Devnet, pinned: &NodeConfig, exported: &Path) {
    let refused = refused_with(pinned.clone(), None).await;
    assert!(
        matches!(refused, RuntimeError::PinnedEpochMissing),
        "{refused}"
    );
    assert_eq!(refused.exit_code(), 2);

    let garbage = devnet.node_dir(1).join("not-an-epoch");
    std::fs::write(&garbage, b"PSE1 and nothing else").expect("written");
    let refused = refused_with(pinned.clone(), Some(garbage)).await;
    assert!(matches!(refused, RuntimeError::Import { .. }), "{refused}");
    assert_eq!(refused.exit_code(), 2);
    let missing = refused_with(pinned.clone(), Some(devnet.node_dir(1).join("absent"))).await;
    for refusal in [&refused, &missing] {
        let shown = format!("{refusal} {refusal:?}");
        assert!(
            !shown.contains(&*devnet.node_dir(1).to_string_lossy()),
            "{shown}"
        );
    }
    let refused = refused_with(devnet.config(1), Some(exported.to_path_buf())).await;
    assert!(
        matches!(refused, RuntimeError::ImportWithoutFreeze),
        "{refused}"
    );
}

// A node that freezes keeps each epoch it installs from the chain, and the
// chain's clock, in its data directory. `ctl snapshot export` writes the
// kept epoch to a file; another node pinned to that epoch does not start
// without it, takes it with `run --import-snapshot`, and runs frozen on
// it. A file that is not an epoch, or an import under a policy that does
// not freeze, is refused, and no refusal repeats a path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_epoch_is_exported_and_a_node_pinned_to_it_runs_frozen_on_it() {
    let mut devnet = Devnet::new();
    let file = devnet.config_file(0, &freezing(None));
    let a = runtime::start(config::load(&file).expect("a configuration"))
        .await
        .expect("a starts");
    devnet.deploy(&[(0, a.listen_addr())]);
    until(a.node(), "the first epoch", |status| status.epoch.is_some()).await;
    let installed = a.node().status().epoch.expect("an epoch");
    // The status of a later slot is that of a later event: the install's
    // effects, the write among them, are done.
    let then = a.node().status().now_slot;
    until(a.node(), "a later slot", |status| status.now_slot > then).await;
    let epochs = devnet.node_dir(0).join("data").join("epochs");
    let wanted = format!(
        "{:016x}-{}.epoch",
        installed.index.get(),
        hex::encode(installed.snapshot_digest)
    );
    assert!(epochs.join(&wanted).is_file(), "the epoch is kept");
    assert!(epochs.join("clock").is_file(), "the clock is kept");
    assert_eq!(a.node().status().frozen, None);
    a.shutdown().await;

    // The export, from the data directory, with the node stopped.
    let exported = devnet.node_dir(0).join("epoch.bin");
    let (code, out, err) = ctl(&[
        "--config",
        file.to_str().expect("a path"),
        "snapshot",
        "export",
        "--out",
        exported.to_str().expect("a path"),
    ])
    .await;
    assert_eq!(code, 0, "{err}");
    let digest = hex::encode(installed.snapshot_digest);
    assert_eq!(
        out.trim(),
        format!(
            r#"{{"epoch":{},"snapshot_digest":"{digest}"}}"#,
            installed.index.get()
        )
    );
    let (code, _, err) = ctl(&[
        "--config",
        file.to_str().expect("a path"),
        "snapshot",
        "export",
        "--epoch",
        "999",
        "--out",
        exported.to_str().expect("a path"),
    ])
    .await;
    assert_eq!(code, 2);
    assert!(
        !err.contains(&*devnet.node_dir(0).to_string_lossy()),
        "{err}"
    );

    // Pinned to the epoch it kept, with another snapshot: none is kept.
    let wrong = Some((installed.index.get(), [0xee; 32]));
    let refused = refused_with(
        config::load(&devnet.config_file(0, &freezing(wrong))).expect("a configuration"),
        None,
    )
    .await;
    assert!(
        matches!(refused, RuntimeError::PinnedEpochMissing),
        "{refused}"
    );
    // Nor does the file of the epoch on the snapshot the chain gave it
    // import under that pin.
    let refused = refused_with(
        config::load(&devnet.config_file(1, &freezing(wrong))).expect("a configuration"),
        Some(exported.clone()),
    )
    .await;
    assert!(matches!(refused, RuntimeError::Import { .. }), "{refused}");

    // A node pinned to it: refused without the file, started with it.
    let pin = Some((installed.index.get(), installed.snapshot_digest));
    let pinned = config::load(&devnet.config_file(1, &freezing(pin))).expect("a configuration");
    pinned_starts_refused(&devnet, &pinned, &exported).await;

    let b = runtime::start_with(
        pinned,
        StartParts {
            import_snapshot: Some(exported),
            ..StartParts::default()
        },
    )
    .await
    .expect("b starts on the imported epoch");
    until(
        b.node(),
        "a frozen epoch on the pinned checkpoint",
        |status| status.frozen.is_some_and(|frozen| frozen.pinned),
    )
    .await;
    let status = b.node().status();
    let epoch = status.epoch.expect("an epoch");
    assert_eq!(epoch.snapshot_digest, installed.snapshot_digest);
    assert!(epoch.index >= installed.index);
    b.shutdown().await;
}

// A node that freezes, restarted while the chain's clock cannot be read,
// reads the slot from the clock it kept, is told the chain is away,
// freezes on the epoch it kept once that epoch's hold has run out, and
// returns to the chain once the chain can be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_restarted_while_the_chain_is_away_freezes_on_its_kept_epoch() {
    let mut devnet = Devnet::new();
    let file = devnet.config_file(0, &format!("{}max_hold_epochs = 0\n", freezing(None)));
    let a = runtime::start(config::load(&file).expect("a configuration"))
        .await
        .expect("a starts");
    devnet.deploy(&[(0, a.listen_addr())]);
    until(a.node(), "the first epoch", |status| status.epoch.is_some()).await;
    let installed = a.node().status().epoch.expect("an epoch");
    let then = a.node().status().now_slot;
    until(a.node(), "a later slot", |status| status.now_slot > then).await;
    a.shutdown().await;

    let let_go = Arc::new(AtomicBool::new(false));
    let wall: Arc<dyn WallClock> = Arc::new(SystemClock);
    let chain = DevnetChain::open(&devnet.chain_dir(), Arc::clone(&wall), Durability::NoSync)
        .expect("the devnet opens");
    let b = runtime::start_with(
        config::load(&file).expect("a configuration"),
        StartParts {
            chain: Some(ChainParts {
                source: Box::new(Withheld {
                    chain,
                    let_go: Arc::clone(&let_go),
                    refused: Arc::new(AtomicU64::new(0)),
                    asked: Arc::new(tokio::sync::Notify::new()),
                }),
                wall,
                tick_period: DEVNET_TICK_PERIOD,
                nonces: None,
            }),
            ..StartParts::default()
        },
    )
    .await
    .expect("the node starts on its kept epoch");
    until(b.node(), "a frozen epoch", |status| status.frozen.is_some()).await;
    let status = b.node().status();
    let frozen = status.epoch.expect("an epoch");
    assert_eq!(frozen.snapshot_digest, installed.snapshot_digest);
    assert!(frozen.index > installed.index);
    assert!(!status.frozen.expect("frozen").pinned);

    let_go.store(true, Ordering::SeqCst);
    until(b.node(), "an epoch from the chain", |status| {
        status.frozen.is_none() && status.epoch.is_some()
    })
    .await;
    b.shutdown().await;
}

/// A devnet's chain whose clock can be read and whose blocks cannot: a
/// poll of it panics, and the chain reader stops.
struct Broken {
    chain: DevnetChain,
}

impl ChainSource for Broken {
    fn network(&self) -> NetworkKind {
        self.chain.network()
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        self.chain.clock_anchor()
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        panic!("the test breaks the chain reader")
    }

    fn block_at(&mut self, _height: u64) -> Result<BlockRef, ChainError> {
        panic!("the test breaks the chain reader")
    }

    fn transactions(
        &mut self,
        _watched: &[Hash28],
        _after: u64,
        _upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        panic!("the test breaks the chain reader")
    }

    fn ensure_block_after(&mut self, _slot: Slot) -> Result<(), ChainError> {
        panic!("the test breaks the chain reader")
    }
}

// A node on a kept clock whose chain reader stops goes on reading the slot
// from the kept clock: it freezes on its kept epoch, and its slot goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_a_kept_clock_goes_on_after_its_chain_reader_stops() {
    let mut devnet = Devnet::new();
    let file = devnet.config_file(0, &format!("{}max_hold_epochs = 0\n", freezing(None)));
    let a = runtime::start(config::load(&file).expect("a configuration"))
        .await
        .expect("a starts");
    devnet.deploy(&[(0, a.listen_addr())]);
    until(a.node(), "the first epoch", |status| status.epoch.is_some()).await;
    let then = a.node().status().now_slot;
    until(a.node(), "a later slot", |status| status.now_slot > then).await;
    a.shutdown().await;

    let wall: Arc<dyn WallClock> = Arc::new(SystemClock);
    let chain = DevnetChain::open(&devnet.chain_dir(), Arc::clone(&wall), Durability::NoSync)
        .expect("the devnet opens");
    let b = runtime::start_with(
        config::load(&file).expect("a configuration"),
        StartParts {
            chain: Some(ChainParts {
                source: Box::new(Broken { chain }),
                wall,
                tick_period: DEVNET_TICK_PERIOD,
                nonces: None,
            }),
            ..StartParts::default()
        },
    )
    .await
    .expect("the node starts on its kept epoch");
    until(b.node(), "a frozen epoch", |status| status.frozen.is_some()).await;
    let then = b.node().status().now_slot;
    until(b.node(), "a later slot", |status| status.now_slot > then).await;
    b.shutdown().await;
}
