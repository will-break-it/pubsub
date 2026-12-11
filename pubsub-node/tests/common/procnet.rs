//! A devnet of separate node processes, driven by a test.
//!
//! [`ProcNet`] makes a devnet on the chain-log clock, starts
//! `pubsub-node run` as one process per node, registers the address each
//! one reports, and is the only writer of time: a slot passes when the
//! test, or a wait of the harness, appends a tick. A test asserts on what
//! the nodes report on their local interfaces, their status and their
//! notification streams, and on nothing else.
//!
//! - **No fixed ports.** Every node listens on a port of the system's
//!   choosing; its endpoint is registered once the start-up line names it.
//! - **No sleeps for correctness.** Every wait is for a predicate over what
//!   the nodes report. Real time is only a failure deadline
//!   ([`DEADLINE`]) and the pace at which a wait moves the slot on while
//!   its predicate does not hold ([`PUMP`]).
//! - **No orphans.** Each node runs with `--exit-on-stdin-eof` and its
//!   standard input piped, and is killed when its handle is dropped.
//! - **Logs are diagnostics only.** Each node's standard error goes to
//!   `node-<i>/node.log`; a failed wait prints every node's last status
//!   and the end of every log. No assertion reads a log.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use pubsub_node::chain::{DevnetTx, Endpoint, HostAddr, Slot};
use pubsub_node::config::{ControlAddr, DevnetClockKind};
use pubsub_node::control::{
    ClientError, ControlClient, LinkStateView, PhaseView, Published, StatusView, StreamEvent,
};
use pubsub_node::devnet::{self, tx, DevnetError, DevnetLedger, DevnetSpec, Manifest, Turn};
use pubsub_node::epoch::{EpochIndex, EpochSchedule, SystemClock, WallClock};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, watch};

/// How long any one wait may take before the test fails.
pub const DEADLINE: Duration = Duration::from_secs(30);

/// How long a wait lets nothing change before it moves the slot on.
pub const PUMP: Duration = Duration::from_millis(100);

/// A devnet of node processes.
///
/// The nodes are declared, and so dropped and killed, before the
/// directory they write in is removed.
pub struct ProcNet {
    nodes: Vec<ProcNode>,
    root: tempfile::TempDir,
    /// Whether the devnet runs on the chain-log clock, whose slots this
    /// harness moves; on the system's clock it moves none.
    chain_log: bool,
    /// The devnet's manifest as `init` wrote it.
    pub manifest: Manifest,
    /// Bumped whenever a node's status changes.
    changed: watch::Sender<u64>,
}

impl Drop for ProcNet {
    /// Kills every node and reaps it, before the directory goes.
    fn drop(&mut self) {
        for node in &mut self.nodes {
            if let Some(child) = node.child.as_mut() {
                let _ = child.start_kill();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while matches!(child.try_wait(), Ok(None)) && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

/// One node of a [`ProcNet`].
struct ProcNode {
    child: Option<Child>,
    _stdin: Option<ChildStdin>,
    _stdout: Option<BufReader<ChildStdout>>,
    control: Option<ControlAddr>,
    listen: Option<String>,
    status: watch::Receiver<Option<StatusView>>,
}

impl ProcNode {
    fn idle() -> Self {
        Self {
            child: None,
            _stdin: None,
            _stdout: None,
            control: None,
            listen: None,
            status: watch::channel(None).1,
        }
    }
}

/// The start-up line of `pubsub-node run`.
#[derive(serde::Deserialize)]
struct StartUp {
    control: String,
    listen: String,
}

impl ProcNet {
    /// `devnet::init` of `spec` on the chain-log clock, every node on a port
    /// of the system's choosing; no process is started.
    pub fn create(spec: DevnetSpec) -> Self {
        Self::create_on(DevnetSpec {
            clock: DevnetClockKind::ChainLog,
            ..spec
        })
    }

    /// `devnet::init` of `spec` on the clock it names, every node on a
    /// port of the system's choosing; no process is started.
    pub fn create_on(spec: DevnetSpec) -> Self {
        let root = tempfile::tempdir().expect("a temporary directory");
        let spec = DevnetSpec {
            base_port: 0,
            ..spec
        };
        let wall: Arc<dyn WallClock> = Arc::new(SystemClock);
        let manifest = devnet::init(&root.path().join("net"), &spec, &wall).expect("a devnet");
        let nodes = (0..manifest.nodes.len())
            .map(|_| ProcNode::idle())
            .collect();
        Self {
            nodes,
            root,
            chain_log: spec.clock == DevnetClockKind::ChainLog,
            manifest,
            changed: watch::channel(0).0,
        }
    }

    /// The devnet's directory.
    pub fn dir(&self) -> PathBuf {
        self.root.path().join("net")
    }

    /// Node `i`'s identity.
    pub fn id(&self, i: usize) -> [u8; 32] {
        let mut id = [0; 32];
        hex::decode_to_slice(&self.manifest.nodes[i].id, &mut id).expect("an identity");
        id
    }

    /// The topic of alias `alias`.
    pub fn topic(&self, alias: &str) -> [u8; 32] {
        self.manifest.topic_id(alias).expect("a topic")
    }

    /// The node directory of node `i`.
    fn node_dir(&self, i: usize) -> PathBuf {
        self.dir().join(format!("node-{i}"))
    }

    /// Starts node `i`: spawns it, reads its start-up line, registers the
    /// address it reports as its endpoint, and follows its status.
    pub async fn start(&mut self, i: usize) {
        self.spawn(i, true).await;
    }

    /// Stops node `i` and starts it again on the address it listened on,
    /// which its registration already names: nothing is written to the
    /// chain, which may be stalled ([`ProcNet::stall_chain`]).
    pub async fn restart_in_place(&mut self, i: usize) {
        let listen = self.nodes[i].listen.clone().expect("a running node");
        self.stop(i).await;
        let path = self.node_dir(i).join("node.toml");
        let text = std::fs::read_to_string(&path).expect("the configuration");
        let any_port = "listen = \"127.0.0.1:0\"";
        assert_eq!(text.matches(any_port).count(), 1, "one transport address");
        std::fs::write(
            &path,
            text.replace(any_port, &format!("listen = \"{listen}\"")),
        )
        .expect("the configuration");
        self.spawn(i, false).await;
    }

    async fn spawn(&mut self, i: usize, register: bool) {
        let config = self.dir().join(&self.manifest.nodes[i].config);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.node_dir(i).join("node.log"))
            .expect("the node's log");
        let mut child = Command::new(env!("CARGO_BIN_EXE_pubsub-node"))
            .args(["run", "--exit-on-stdin-eof", "--config"])
            .arg(&config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(log))
            .kill_on_drop(true)
            .spawn()
            .expect("the node starts");
        let stdin = child.stdin.take();
        let mut stdout = BufReader::new(child.stdout.take().expect("its output"));
        let mut line = String::new();
        let read = tokio::time::timeout(DEADLINE, stdout.read_line(&mut line)).await;
        assert!(
            matches!(read, Ok(Ok(n)) if n > 0),
            "node {i} wrote no start-up line:\n{}",
            self.log_tail(i)
        );
        let started: StartUp = serde_json::from_str(&line).expect("the start-up line");
        let control: ControlAddr = started.control.parse().expect("a control address");
        let endpoint = endpoint(&started.listen);
        let id = self.id(i);
        if register {
            self.transact(|turn| {
                let registries = turn.manifest().registries()?;
                let epoch = tx::epoch_now(&turn.ledger, turn.now)?;
                let tx = tx::update_node(
                    &registries,
                    &turn.ledger,
                    &id,
                    None,
                    Some(vec![endpoint]),
                    epoch,
                )?;
                Ok((tx, ()))
            });
        }
        let status = follow(&control, self.changed.clone()).await;
        self.nodes[i] = ProcNode {
            child: Some(child),
            _stdin: stdin,
            _stdout: Some(stdout),
            control: Some(control),
            listen: Some(started.listen),
            status,
        };
    }

    /// Starts every node, in order.
    pub async fn start_all(&mut self) {
        for i in 0..self.nodes.len() {
            self.start(i).await;
        }
    }

    /// Adds a node that `init` did not make: its key, derived from `seed`,
    /// and a configuration as node 0's, in `node-<i>/`. It is not
    /// registered; returns its index.
    pub fn add_node(&mut self, seed: [u8; 32]) -> usize {
        let i = self.nodes.len();
        let dir = self.node_dir(i);
        std::fs::create_dir(&dir).expect("the node's directory");
        let signer = pubsub_node::Ed25519Signer::from_seed(&seed);
        pubsub_node::crypto::keyfile::write_new_secret(&dir.join("node.sk"), &signer)
            .expect("the key file");
        // Node 0's configuration names its files relative to its
        // directory, and holds no publisher key unless asked.
        let config = std::fs::read_to_string(self.node_dir(0).join("node.toml"))
            .expect("node 0's configuration");
        let config = config
            .split("\n[[publisher]]")
            .next()
            .expect("the configuration")
            .to_owned();
        std::fs::write(dir.join("node.toml"), config).expect("the configuration");
        let public = signer.public_key_bytes();
        self.manifest.nodes.push(pubsub_node::devnet::ManifestNode {
            index: u16::try_from(i).expect("an index"),
            id: hex::encode(public),
            bech32: pubsub_node::cip::bech32::encode_public_key(&public),
            config: format!("node-{i}/node.toml"),
            control: format!("unix:node-{i}/data/control.sock"),
            listen: "127.0.0.1:0".to_owned(),
        });
        self.nodes.push(ProcNode::idle());
        i
    }

    /// Kills node `i` (SIGKILL) and reaps it. Its data directory is left
    /// as it is.
    pub async fn kill(&mut self, i: usize) {
        let node = std::mem::replace(&mut self.nodes[i], ProcNode::idle());
        if let Some(mut child) = node.child {
            child.kill().await.expect("the node is killed");
        }
        self.changed.send_modify(|n| *n += 1);
    }

    /// Sets node `i`'s `recovery.persistence` to `mode` in its
    /// configuration file, for its next start, in place of any it had.
    pub fn persist(&self, i: usize, mode: &str) {
        let path = self.node_dir(i).join("node.toml");
        let text = std::fs::read_to_string(&path).expect("the configuration");
        let mut kept = String::new();
        for line in text
            .lines()
            .filter(|line| !line.trim_start().starts_with("persistence"))
        {
            kept.push_str(line);
            kept.push('\n');
        }
        let text = kept;
        let line = format!("persistence = \"{mode}\"\n");
        let text = if let Some(at) = text.find("\n[recovery]\n") {
            let after = at + "\n[recovery]\n".len();
            format!("{}{line}{}", &text[..after], &text[after..])
        } else {
            format!("{text}\n[recovery]\n{line}")
        };
        std::fs::write(&path, text).expect("the configuration");
    }

    /// Puts node `i` under the policy that freezes, with no hold: at the
    /// end of an epoch the chain gave no successor for, it goes on in
    /// frozen epochs at once. Takes effect at its next start.
    pub fn freeze(&self, i: usize) {
        let path = self.node_dir(i).join("node.toml");
        let mut text = std::fs::read_to_string(&path).expect("the configuration");
        assert!(!text.contains("\n[epoch]\n"), "no [epoch] table yet");
        text.push_str("\n[epoch]\ndegraded_policy = \"freeze\"\nmax_hold_epochs = 0\n");
        std::fs::write(&path, text).expect("the configuration");
    }

    /// Stops the chain making blocks until the [`Stall`] is dropped: the
    /// test holds the devnet's lock, which every writer takes, so no node
    /// appends a tick and no transaction is written. The chain stays
    /// readable as it stands.
    pub fn stall_chain(&self) -> Stall {
        Stall::hold(devnet::chain_dir(&self.dir(), &self.manifest).join("chain.lock"))
    }

    /// Asks node `i` to shut down on its local interface, and waits for it
    /// to exit with status 0.
    pub async fn stop(&mut self, i: usize) {
        self.client(i)
            .await
            .shutdown()
            .await
            .expect("the node takes the shutdown");
        let node = std::mem::replace(&mut self.nodes[i], ProcNode::idle());
        let mut child = node.child.expect("a running node");
        let status = tokio::time::timeout(DEADLINE, child.wait())
            .await
            .expect("the node stops in time")
            .expect("its status");
        assert!(status.success(), "node {i} exited with {status}");
        self.changed.send_modify(|n| *n += 1);
    }

    /// Whether node `i` runs.
    pub fn running(&self, i: usize) -> bool {
        self.nodes[i].child.is_some()
    }

    /// Appends a tick `slots` after the chain's last record; returns the
    /// slot of the last record afterwards.
    pub fn advance(&mut self, slots: u64) -> u64 {
        if !self.chain_log {
            return self.ledger().1;
        }
        let chain = devnet::chain_dir(&self.dir(), &self.manifest);
        devnet::tick(&chain, slots).expect("a tick").0
    }

    /// The registries and the slot of the chain's last record.
    pub fn ledger(&self) -> (DevnetLedger, u64) {
        let (_, ledger, tip) = devnet::read(&self.dir()).expect("the devnet");
        (ledger, tip.0)
    }

    /// The epoch schedule the chain's parameters give.
    pub fn schedule(&self) -> EpochSchedule {
        let (ledger, _) = self.ledger();
        EpochSchedule::from_parameters(&ledger.parameters().expect("parameters").1)
            .expect("a schedule")
    }

    /// Appends the transaction `build` makes, as the devnet's operator.
    /// Returns the slot it was written at.
    pub fn transact(
        &mut self,
        build: impl FnOnce(&mut Turn<'_>) -> Result<(DevnetTx, ()), DevnetError>,
    ) -> u64 {
        let (slot, ()) = devnet::transact(&self.dir(), build).expect("the transaction");
        slot.0
    }

    /// A transaction the operator's builders refuse: its refusal.
    pub fn refused(
        &mut self,
        build: impl FnOnce(&mut Turn<'_>) -> Result<(DevnetTx, ()), DevnetError>,
    ) -> DevnetError {
        devnet::transact(&self.dir(), build).expect_err("refused")
    }

    /// Moves time to the first slot of the epoch after the one the chain's
    /// last record is in, and waits until every running node runs that
    /// epoch. Returns its index.
    pub async fn rotate(&mut self) -> u64 {
        let schedule = self.schedule();
        let (_, tip) = self.ledger();
        let now = schedule.epoch_at(Slot(tip)).map_or(0, |e| e.get() + 1);
        let start = schedule
            .start_slot(EpochIndex::new(now))
            .expect("a start")
            .0;
        if start > tip {
            self.advance(start - tip);
        }
        self.await_status(&format!("every node runs epoch {now}"), false, |all| {
            all.iter().flatten().all(|status| {
                status.phase == PhaseView::Running
                    && status
                        .epoch
                        .as_ref()
                        .is_some_and(|epoch| epoch.index == now)
            })
        })
        .await;
        now
    }

    /// The latest status of every node, `None` for one that does not run.
    pub fn statuses(&self) -> Vec<Option<StatusView>> {
        self.nodes
            .iter()
            .map(|node| node.child.as_ref().and(node.status.borrow().clone()))
            .collect()
    }

    /// Waits until `pred` holds over the latest status of every node. While
    /// it does not hold and nothing has changed for [`PUMP`], moves the
    /// slot on by one when `pump`. Fails after [`DEADLINE`] with `what`,
    /// every node's last status and the end of every node's log.
    pub async fn await_status(
        &mut self,
        what: &str,
        pump: bool,
        pred: impl Fn(&[Option<&StatusView>]) -> bool,
    ) {
        let mut changed = self.changed.subscribe();
        let waited = tokio::time::timeout(DEADLINE, async {
            loop {
                let statuses = self.statuses();
                let refs: Vec<Option<&StatusView>> = statuses.iter().map(Option::as_ref).collect();
                if pred(&refs) {
                    return;
                }
                if tokio::time::timeout(PUMP, changed.changed()).await.is_err() && pump {
                    self.advance(1);
                }
            }
        })
        .await;
        assert!(waited.is_ok(), "{}", self.report(what));
    }

    /// Waits until every pair of `members` holds an active link on `topic`,
    /// seen from both ends.
    pub async fn await_full_mesh(&mut self, topic: [u8; 32], members: &[usize]) {
        let ids: Vec<[u8; 32]> = members.iter().map(|&i| self.id(i)).collect();
        let members = members.to_vec();
        self.await_status(&format!("a full mesh of nodes {members:?}"), true, |all| {
            members.iter().zip(&ids).all(|(&i, own)| {
                let Some(status) = all[i] else { return false };
                let active = active_links(status, topic);
                ids.iter().all(|id| id == own || active.contains(id))
            })
        })
        .await;
    }

    /// A client of node `i`'s local interface.
    pub async fn client(&self, i: usize) -> ControlClient {
        let control = self.nodes[i].control.as_ref().expect("a running node");
        ControlClient::connect(control, None)
            .await
            .expect("the node's local interface")
    }

    /// Publishes through node `i`, asking again while the node has not
    /// yet asked its peers, with slots passing.
    pub async fn publish(
        &mut self,
        i: usize,
        topic: [u8; 32],
        payload: &[u8],
        publisher: Option<[u8; 32]>,
    ) -> Published {
        self.publish_through(&[i], topic, payload, publisher)
            .await
            .1
    }

    /// Publishes through the first of `candidates` that takes the
    /// publication, asking each again while it has not yet asked its
    /// peers, with slots passing. A node none of whose own picks has
    /// answered cannot tell whether it published before, and keeps
    /// answering `catch_up_pending`: another candidate may take it.
    pub async fn publish_through(
        &mut self,
        candidates: &[usize],
        topic: [u8; 32],
        payload: &[u8],
        publisher: Option<[u8; 32]>,
    ) -> (usize, Published) {
        let mut clients = Vec::new();
        for &i in candidates {
            clients.push((i, self.client(i).await));
        }
        let deadline = tokio::time::Instant::now() + DEADLINE;
        loop {
            for (i, client) in &mut clients {
                match client.publish(topic, payload, publisher).await {
                    Ok(taken) => return (*i, taken),
                    Err(error)
                        if error.code().is_some_and(|code| {
                            ["catch_up_pending", "not_participating"].contains(&code)
                        }) && tokio::time::Instant::now() < deadline => {}
                    Err(error) => {
                        panic!("{}", self.report(&format!("node {i} publishes: {error}")))
                    }
                }
            }
            // Waiting for a change of the node would be waiting for the
            // slot, which only this harness moves.
            let mut changed = self.changed.subscribe();
            if tokio::time::timeout(PUMP, changed.changed()).await.is_err() {
                self.advance(1);
            }
        }
    }

    /// Publishes through node `i` once, and gives the refusal's code.
    pub async fn refusal(
        &self,
        i: usize,
        topic: [u8; 32],
        payload: &[u8],
        publisher: Option<[u8; 32]>,
    ) -> String {
        match self
            .client(i)
            .await
            .publish(topic, payload, publisher)
            .await
        {
            Err(ClientError::Refused { code, .. }) => code,
            other => panic!("node {i} took the publication: {other:?}"),
        }
    }

    /// The stream of node `i`'s notifications on `topics`, from the first
    /// it kept.
    pub async fn stream(&self, i: usize, topics: &[[u8; 32]]) -> Recorder {
        let mut stream = self
            .client(i)
            .await
            .subscribe(topics, Some(0))
            .await
            .expect("a subscription");
        let (send, events) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok(Some(event)) = stream.next().await {
                if send.send(event).is_err() {
                    return;
                }
            }
        });
        Recorder {
            node: i,
            events,
            seen: Vec::new(),
        }
    }

    /// What a failed wait prints: every node's last status and the end of
    /// its log.
    fn report(&self, what: &str) -> String {
        let mut report = format!("timed out: {what}\n");
        for (i, status) in self.statuses().iter().enumerate() {
            let _ = writeln!(
                report,
                "--- node {i} ({}): {}\n{}",
                self.nodes[i].listen.as_deref().unwrap_or("not running"),
                status.as_ref().map_or_else(
                    || "no status".to_owned(),
                    |status| serde_json::to_string(status).expect("a status serialises")
                ),
                self.log_tail(i)
            );
        }
        report
    }

    /// The last 40 lines of node `i`'s log.
    fn log_tail(&self, i: usize) -> String {
        let text = std::fs::read_to_string(self.node_dir(i).join("node.log")).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

/// The active links of `status` on `topic`.
pub fn active_links(status: &StatusView, topic: [u8; 32]) -> BTreeSet<[u8; 32]> {
    status
        .topics
        .iter()
        .filter(|view| view.topic.0 == topic)
        .flat_map(|view| &view.links)
        .filter(|link| link.state == LinkStateView::Active)
        .map(|link| link.peer.0)
        .collect()
}

/// The endpoint of an address `127.0.0.1:port`.
fn endpoint(listen: &str) -> Endpoint {
    let address: std::net::SocketAddr = listen.parse().expect("an address");
    let std::net::IpAddr::V4(ip) = address.ip() else {
        panic!("a node of the devnet listens on IPv4")
    };
    Endpoint {
        host: HostAddr::V4(ip.octets()),
        port: address.port(),
    }
}

/// Follows the status of the node at `control`: the latest is in the
/// receiver, and every change bumps `changed`.
async fn follow(
    control: &ControlAddr,
    changed: watch::Sender<u64>,
) -> watch::Receiver<Option<StatusView>> {
    let mut stream = ControlClient::connect(control, None)
        .await
        .expect("the node's local interface")
        .watch_status()
        .await
        .expect("its status");
    // The first status is read before the node counts as started, so
    // that a wait over every running node never passes over one that has
    // not said anything yet.
    let first = tokio::time::timeout(DEADLINE, stream.next())
        .await
        .expect("a first status in time")
        .expect("the status stream")
        .expect("a first status");
    let (send, receive) = watch::channel(Some(first));
    changed.send_modify(|n| *n += 1);
    tokio::spawn(async move {
        while let Ok(Some(status)) = stream.next().await {
            if send.send(Some(status)).is_err() {
                return;
            }
            changed.send_modify(|n| *n += 1);
        }
    });
    receive
}

/// A node's notifications, in the order they came.
pub struct Recorder {
    node: usize,
    events: mpsc::UnboundedReceiver<StreamEvent>,
    seen: Vec<StreamEvent>,
}

impl Recorder {
    /// Reads until an event satisfies `pred`, and returns it. While none
    /// comes for [`PUMP`], moves `net`'s slot on by one. Fails after
    /// [`DEADLINE`].
    pub async fn until(
        &mut self,
        net: &mut ProcNet,
        what: &str,
        pred: impl Fn(&StreamEvent) -> bool,
    ) -> StreamEvent {
        self.wait(net, what, pred, true).await
    }

    /// Waits for the message of `hash` and moves no slot on meanwhile.
    pub async fn message_in_place(&mut self, net: &ProcNet, hash: [u8; 32]) -> StreamEvent {
        let what = format!("the message {}", hex::encode(hash));
        let deadline = tokio::time::Instant::now() + DEADLINE;
        if let Some(event) = self.seen.iter().find(|event| is_message(event, hash)) {
            return event.clone();
        }
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.events.recv()).await {
                Ok(Some(event)) => {
                    self.seen.push(event.clone());
                    if is_message(&event, hash) {
                        return event;
                    }
                }
                _ => panic!("{}", net.report(&format!("node {}: {what}", self.node))),
            }
        }
    }

    async fn wait(
        &mut self,
        net: &mut ProcNet,
        what: &str,
        pred: impl Fn(&StreamEvent) -> bool,
        pump: bool,
    ) -> StreamEvent {
        if let Some(event) = self.seen.iter().find(|event| pred(event)) {
            return event.clone();
        }
        let deadline = tokio::time::Instant::now() + DEADLINE;
        loop {
            match tokio::time::timeout(PUMP, self.events.recv()).await {
                Ok(Some(event)) => {
                    self.seen.push(event.clone());
                    if pred(&event) {
                        return event;
                    }
                }
                Ok(None) => panic!(
                    "{}",
                    net.report(&format!("node {}'s stream ended: {what}", self.node))
                ),
                Err(_) => {
                    if pump {
                        net.advance(1);
                    }
                }
            }
            assert!(
                tokio::time::Instant::now() <= deadline,
                "{}",
                net.report(&format!("node {}: {what}", self.node))
            );
        }
    }

    /// Waits for the message of `hash`.
    pub async fn message(&mut self, net: &mut ProcNet, hash: [u8; 32]) -> StreamEvent {
        self.until(
            net,
            &format!("the message {}", hex::encode(hash)),
            |event| is_message(event, hash),
        )
        .await
    }

    /// The events read so far.
    pub fn seen(&self) -> &[StreamEvent] {
        &self.seen
    }

    /// The messages read so far: their sequence numbers and hashes.
    pub fn messages(&self) -> Vec<(u64, [u8; 32])> {
        self.seen
            .iter()
            .filter_map(|event| match event {
                StreamEvent::Message(message) => Some((message.sequence, message.hash.0)),
                _ => None,
            })
            .collect()
    }
}

fn is_message(event: &StreamEvent, hash: [u8; 32]) -> bool {
    matches!(event, StreamEvent::Message(message) if message.hash.0 == hash)
}

/// The path of a node's directory, for a test that looks at its files.
pub fn data_dir(net: &ProcNet, i: usize) -> PathBuf {
    net.node_dir(i).join("data")
}

/// Whether `path` exists.
pub fn exists(path: &Path) -> bool {
    path.exists()
}

/// The devnet's lock, held by the test: see [`ProcNet::stall_chain`].
///
/// A writer takes a lock file whose time is old enough for one left
/// behind; the file's time is kept fresh while the stall lasts.
pub struct Stall {
    path: PathBuf,
    done: Arc<std::sync::atomic::AtomicBool>,
    keeper: Option<std::thread::JoinHandle<()>>,
}

impl Stall {
    fn hold(path: PathBuf) -> Self {
        // A node may hold the lock for a moment, writing: the test waits
        // until it lets go.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut file = loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => break file,
                Err(error)
                    if error.kind() == std::io::ErrorKind::AlreadyExists
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("the lock is not taken: {error}"),
            }
        };
        file.write_all(b"held by the test").expect("written");
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let keeper = {
            let (path, done) = (path.clone(), Arc::clone(&done));
            std::thread::spawn(move || {
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&path) {
                        let _ = file.set_modified(std::time::SystemTime::now());
                    }
                    std::thread::park_timeout(Duration::from_millis(500));
                }
            })
        };
        Self {
            path,
            done,
            keeper: Some(keeper),
        }
    }
}

impl Drop for Stall {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(keeper) = self.keeper.take() {
            keeper.thread().unpark();
            let _ = keeper.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}
