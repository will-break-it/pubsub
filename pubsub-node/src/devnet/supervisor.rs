//! `devnet up`: the devnet's nodes as child processes of one command.
//!
//! Each node runs `pubsub-node run --config <node.toml> --exit-on-stdin-eof`
//! with its standard input and output piped to this process and its
//! standard error appended to `node-<i>/node.log`. Once a node's start-up
//! line is read, a node the manifest gives a port of the system's choosing
//! has its endpoint registered at the address it reports, and one line
//! says where it can be reached.
//!
//! The supervisor owns its children and nothing else: the chain is
//! written by the transaction that registers an endpoint, under the
//! chain's lock, as by `devnet tx`. A child that stops by itself is
//! reported and the others run on. `SIGINT` or `SIGTERM` closes every
//! child's standard input, which stops it gracefully, and a child that
//! has not stopped [`STOP_PATIENCE`] later is killed; a second signal
//! kills at once. The children run in a process group of their own, so a
//! Ctrl-C at a terminal reaches this process only and the stop is the
//! one above.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use super::{load_manifest, parse_endpoint, transact, tx, DevnetError, Manifest};

/// How long a node has to write its start-up line.
pub const START_PATIENCE: Duration = Duration::from_secs(30);

/// How long the nodes have to stop once asked.
pub const STOP_PATIENCE: Duration = Duration::from_secs(10);

/// How often the children are looked at.
const POLL: Duration = Duration::from_millis(100);

/// One node process.
struct Node {
    index: u16,
    child: Child,
    /// Closed to ask the node to stop.
    stdin: Option<ChildStdin>,
    /// How it ended, once it has.
    ended: Option<ExitStatus>,
}

impl Node {
    /// Whether it has ended, looking again.
    fn ended(&mut self) -> Option<ExitStatus> {
        if self.ended.is_none() {
            self.ended = self.child.try_wait().ok().flatten();
        }
        self.ended
    }
}

/// What one node's start-up line says.
#[derive(serde::Deserialize)]
struct StartUp {
    control: String,
    listen: String,
}

/// Runs the nodes of the devnet in `dir` (those of `only`, or all of them
/// if it is empty) with `program` as `pubsub-node`, until a signal stops
/// them or every one has stopped by itself.
///
/// # Errors
///
/// A node `only` names that the devnet does not have; a node that does
/// not start, in which case the nodes started before it are stopped; an
/// endpoint that cannot be registered; nodes that had to be killed; every
/// node having stopped by itself.
pub fn up(
    dir: &Path,
    only: &[u16],
    program: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), DevnetError> {
    let manifest = load_manifest(dir)?;
    let selected = select(&manifest, only)?;
    let signals = interrupts()?;
    let mut nodes: Vec<Node> = Vec::new();
    for &index in &selected {
        if signals.try_recv().is_ok() {
            return stop_all(&mut nodes, &signals, err);
        }
        match start(dir, &manifest, index, program) {
            Ok((node, started)) => {
                nodes.push(node);
                let reached = register(dir, &manifest, index, &started)
                    .and_then(|()| announce(out, &manifest, index, &started));
                if let Err(error) = reached {
                    let _ = stop_all(&mut nodes, &signals, err);
                    return Err(error);
                }
            }
            Err(error) => {
                let _ = stop_all(&mut nodes, &signals, err);
                return Err(error);
            }
        }
    }
    let _ = writeln!(out, "{} node(s) run; Ctrl-C stops them", nodes.len());
    let _ = out.flush();
    loop {
        match signals.recv_timeout(POLL) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                return stop_all(&mut nodes, &signals, err);
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        for node in &mut nodes {
            let known = node.ended.is_some();
            if let (false, Some(status)) = (known, node.ended()) {
                let _ = writeln!(
                    err,
                    "pubsub-node: node {} stopped by itself ({}); the others run on",
                    node.index,
                    how(status)
                );
            }
        }
        if nodes.iter().all(|node| node.ended.is_some()) {
            return Err(DevnetError::Nodes(
                "every node has stopped; their logs say why".to_owned(),
            ));
        }
    }
}

/// The indices `only` names, in order and once each, or every node's.
fn select(manifest: &Manifest, only: &[u16]) -> Result<Vec<u16>, DevnetError> {
    let count = manifest.nodes.len();
    if only.is_empty() {
        return Ok(manifest.nodes.iter().map(|node| node.index).collect());
    }
    let mut selected: Vec<u16> = only.to_vec();
    selected.sort_unstable();
    selected.dedup();
    if selected.iter().any(|&index| usize::from(index) >= count) {
        return Err(DevnetError::Spec(format!(
            "--only names a node the devnet does not have; its nodes are 0 to {}",
            count.saturating_sub(1)
        )));
    }
    Ok(selected)
}

/// Takes `SIGINT` and `SIGTERM` over, on a thread of their own; each one
/// that comes is a message on the receiver.
fn interrupts() -> Result<Receiver<()>, DevnetError> {
    let (ready, installed) = mpsc::channel();
    let (send, signals) = mpsc::channel();
    thread::Builder::new()
        .name("devnet-signals".to_owned())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let mut terminate = crate::runtime::signals::Terminate::install();
                if ready.send(()).is_err() {
                    return;
                }
                loop {
                    terminate.recv().await;
                    if send.send(()).is_err() {
                        return;
                    }
                }
            });
        })
        .map_err(|source| DevnetError::Io {
            what: "the signal handler cannot be started",
            source,
        })?;
    installed.recv().map_err(|_| DevnetError::Io {
        what: "the signal handler cannot be started",
        source: std::io::Error::other("no asynchronous runtime"),
    })?;
    Ok(signals)
}

/// Spawns node `index` and reads its start-up line.
fn start(
    dir: &Path,
    manifest: &Manifest,
    index: u16,
    program: &Path,
) -> Result<(Node, StartUp), DevnetError> {
    let entry = &manifest.nodes[usize::from(index)];
    let node_dir = dir.join(format!("node-{index}"));
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(node_dir.join("node.log"))
        .map_err(|source| DevnetError::Io {
            what: "a node's log cannot be opened",
            source,
        })?;
    let mut command = Command::new(program);
    command
        .arg("run")
        .arg("--exit-on-stdin-eof")
        .arg("--config")
        .arg(dir.join(&entry.config))
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(log));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|source| DevnetError::Io {
        what: "a node process cannot be started",
        source,
    })?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let mut node = Node {
        index,
        child,
        stdin,
        ended: None,
    };
    let line = stdout.and_then(|stdout| first_line(stdout, START_PATIENCE));
    let started = line.and_then(|line| serde_json::from_str::<StartUp>(&line).ok());
    if let Some(started) = started {
        return Ok((node, started));
    }
    let how = if let Some(status) = node.ended() {
        how(status)
    } else {
        let _ = node.child.kill();
        let _ = node.child.wait();
        "it wrote no start-up line in time and was killed".to_owned()
    };
    Err(DevnetError::Nodes(format!(
        "node {index} did not start ({how}); its log says why"
    )))
}

/// The first line `stdout` gives within `patience`, on a thread that
/// then reads the rest to its end, so that the node never blocks on a
/// full pipe.
fn first_line(stdout: std::process::ChildStdout, patience: Duration) -> Option<String> {
    let (send, line) = mpsc::channel();
    thread::Builder::new()
        .name("devnet-node-output".to_owned())
        .spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut first = String::new();
            match reader.read_line(&mut first) {
                Ok(n) if n > 0 => {
                    let _ = send.send(first);
                }
                _ => return,
            }
            let _ = std::io::copy(&mut reader, &mut std::io::sink());
        })
        .ok()?;
    line.recv_timeout(patience).ok()
}

/// Registers the address node `index` reports, if the manifest gives it
/// a port of the system's choosing.
fn register(
    dir: &Path,
    manifest: &Manifest,
    index: u16,
    started: &StartUp,
) -> Result<(), DevnetError> {
    let entry = &manifest.nodes[usize::from(index)];
    if !entry.listen.ends_with(":0") {
        return Ok(());
    }
    let endpoint = parse_endpoint(&started.listen).ok_or_else(|| {
        DevnetError::Nodes(format!(
            "node {index} reports an address that is not an endpoint"
        ))
    })?;
    let mut id = [0; 32];
    hex::decode_to_slice(&entry.id, &mut id)
        .map_err(|_| DevnetError::Manifest("a node's identity"))?;
    transact(dir, |turn| {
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
    })?;
    Ok(())
}

/// The line that says where node `index` can be reached.
fn announce(
    out: &mut dyn Write,
    manifest: &Manifest,
    index: u16,
    started: &StartUp,
) -> Result<(), DevnetError> {
    let entry = &manifest.nodes[usize::from(index)];
    writeln!(
        out,
        "node {index} {} control {} listen {}",
        entry.bech32, started.control, started.listen
    )
    .and_then(|()| out.flush())
    .map_err(|source| DevnetError::Io {
        what: "cannot write to standard output",
        source,
    })
}

/// Closes every node's standard input, waits [`STOP_PATIENCE`] for them
/// to stop, and kills the rest; a signal meanwhile kills at once.
fn stop_all(
    nodes: &mut [Node],
    signals: &Receiver<()>,
    err: &mut dyn Write,
) -> Result<(), DevnetError> {
    for node in nodes.iter_mut() {
        node.stdin = None;
    }
    let deadline = Instant::now() + STOP_PATIENCE;
    let mut hurried = false;
    while Instant::now() < deadline && !hurried {
        if nodes.iter_mut().all(|node| node.ended().is_some()) {
            break;
        }
        hurried = matches!(signals.recv_timeout(POLL), Ok(()));
    }
    let mut killed = Vec::new();
    for node in nodes.iter_mut() {
        if node.ended().is_none() {
            let _ = node.child.kill();
            node.ended = node.child.wait().ok();
            killed.push(node.index.to_string());
        }
    }
    if killed.is_empty() {
        return Ok(());
    }
    let _ = writeln!(
        err,
        "pubsub-node: killed node(s) {} that had not stopped",
        killed.join(", ")
    );
    Err(DevnetError::Nodes(if hurried {
        "the nodes were killed at a second signal".to_owned()
    } else {
        format!(
            "not every node stopped within {} s",
            STOP_PATIENCE.as_secs()
        )
    }))
}

/// How a process ended, in words.
fn how(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("exit code {code}"),
        None => "ended by a signal".to_owned(),
    }
}
