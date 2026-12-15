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
    /// Kills it, and waits for it.
    fn kill(&mut self) {
        if self.ended().is_none() {
            let _ = self.child.kill();
            self.ended = self.child.wait().ok();
        }
    }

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
/// if it is empty) with `program` as `pubsub-node`, until `SIGINT` or
/// `SIGTERM` stops them or every one has stopped by itself.
///
/// # Errors
///
/// A node `only` names that the devnet does not have; a node that does
/// not start, in which case the nodes started before it are stopped; an
/// endpoint that cannot be registered; nodes that had to be killed; every
/// node having stopped by itself; and a signal handler that cannot be
/// installed.
pub fn up(
    dir: &Path,
    only: &[u16],
    program: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), DevnetError> {
    let signals = interrupts()?;
    supervise(dir, only, program, &signals, out, err)
}

/// [`up`], with each message on `signals` taken for a signal.
///
/// # Errors
///
/// A node `only` names that the devnet does not have; a node that does
/// not start, in which case the nodes started before it are stopped; an
/// endpoint that cannot be registered; nodes that had to be killed; every
/// node having stopped by itself.
pub(crate) fn supervise(
    dir: &Path,
    only: &[u16],
    program: &Path,
    signals: &Receiver<()>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), DevnetError> {
    let manifest = load_manifest(dir)?;
    let selected = select(&manifest, only)?;
    let mut nodes: Vec<Node> = Vec::new();
    for &index in &selected {
        if signals.try_recv().is_ok() {
            return stop_all(&mut nodes, signals, err);
        }
        match start(dir, &manifest, index, program, signals) {
            Ok(Started::Running(node, started)) => {
                nodes.push(node);
                let reached = register(dir, &manifest, index, &started)
                    .and_then(|()| announce(out, &manifest, index, &started));
                if let Err(error) = reached {
                    let _ = stop_all(&mut nodes, signals, err);
                    return Err(error);
                }
            }
            Ok(Started::Interrupted(node)) => {
                nodes.push(node);
                return stop_all(&mut nodes, signals, err);
            }
            Err(error) => {
                let _ = stop_all(&mut nodes, signals, err);
                return Err(error);
            }
        }
    }
    let _ = writeln!(out, "{} node(s) run; Ctrl-C stops them", nodes.len());
    let _ = out.flush();
    loop {
        match signals.recv_timeout(POLL) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                return stop_all(&mut nodes, signals, err);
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

/// What became of a node that was spawned.
enum Started {
    /// It wrote its start-up line.
    Running(Node, StartUp),
    /// A signal came before it had.
    Interrupted(Node),
}

/// What a node's standard output gave first.
enum FirstLine {
    /// A line.
    Line(String),
    /// Its end: the node stopped.
    Ended,
    /// Nothing within [`START_PATIENCE`].
    Late,
    /// Nothing before a signal came.
    Interrupted,
    /// Its output could not be read.
    Unread,
}

/// Spawns node `index` and reads its start-up line.
fn start(
    dir: &Path,
    manifest: &Manifest,
    index: u16,
    program: &Path,
    signals: &Receiver<()>,
) -> Result<Started, DevnetError> {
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
        // The node runs in the devnet's directory, which the manifest's
        // paths are relative to; a relative `dir` is relative to here, not
        // to there.
        .arg(&entry.config)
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
    let first = stdout.map_or(FirstLine::Unread, |stdout| first_line(stdout, signals));
    let how = match first {
        FirstLine::Interrupted => return Ok(Started::Interrupted(node)),
        FirstLine::Line(line) => {
            if let Ok(started) = serde_json::from_str::<StartUp>(&line) {
                return Ok(Started::Running(node, started));
            }
            node.kill();
            "its start-up line is not one this program reads".to_owned()
        }
        FirstLine::Ended => {
            // Its output ended: it is ending, if it has not.
            // A signal meanwhile is the stop that follows anyway.
            let deadline = Instant::now() + STOP_PATIENCE;
            while node.ended().is_none() && Instant::now() < deadline {
                let _ = signals.recv_timeout(POLL);
            }
            if let Some(status) = node.ended() {
                how(status)
            } else {
                node.kill();
                "it closed its output and was killed".to_owned()
            }
        }
        FirstLine::Late => {
            node.kill();
            "it wrote no start-up line in time and was killed".to_owned()
        }
        FirstLine::Unread => {
            node.kill();
            "its output could not be read, and it was killed".to_owned()
        }
    };
    Err(DevnetError::Nodes(format!(
        "node {index} did not start ({how}); its log says why"
    )))
}

/// The first line `stdout` gives, within [`START_PATIENCE`] and before a
/// signal, read on a thread that then reads the rest to its end, so that
/// the node never blocks on a full pipe.
fn first_line(stdout: std::process::ChildStdout, signals: &Receiver<()>) -> FirstLine {
    let (send, line) = mpsc::channel();
    let spawned = thread::Builder::new()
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
        });
    if spawned.is_err() {
        return FirstLine::Unread;
    }
    let deadline = Instant::now() + START_PATIENCE;
    loop {
        if signals.try_recv().is_ok() {
            return FirstLine::Interrupted;
        }
        match line.recv_timeout(POLL) {
            Ok(line) => return FirstLine::Line(line),
            Err(RecvTimeoutError::Disconnected) => return FirstLine::Ended,
            Err(RecvTimeoutError::Timeout) if Instant::now() >= deadline => {
                return FirstLine::Late;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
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
            node.kill();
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

#[cfg(all(test, unix))]
mod tests {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{supervise, STOP_PATIENCE};
    use crate::config::DevnetClockKind;
    use crate::devnet::{init, DevnetError, DevnetSpec};
    use crate::epoch::{ManualClock, WallClock};

    /// A writer whose every line is a message, so that a test can wait for
    /// what the supervisor says.
    struct Said(Sender<String>, String);

    impl Write for Said {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.1.push_str(&String::from_utf8_lossy(buf));
            while let Some(end) = self.1.find('\n') {
                let line: String = self.1.drain(..=end).collect();
                let _ = self.0.send(line);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A chain-log devnet of `nodes` nodes on ports of the system's choosing,
    /// and a stand-in for `pubsub-node` that runs `body` (its fourth
    /// argument is the node's configuration file).
    fn devnet(nodes: u16, body: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let spec = DevnetSpec {
            clock: DevnetClockKind::ChainLog,
            base_port: 0,
            seed: Some(5),
            ..DevnetSpec::new(nodes)
        };
        let wall: Arc<dyn WallClock> = Arc::new(ManualClock::new(0));
        init(&dir, &spec, &wall).expect("a devnet");
        // The script is written by a process of its own: a file this
        // process held open for writing could be inherited by another
        // test's child, and could not be run while it is.
        let program = root.path().join("node.sh");
        let written = std::process::Command::new("sh")
            .arg("-c")
            .arg("printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$2\" && chmod 755 \"$2\"")
            .arg("sh")
            .arg(body)
            .arg(&program)
            .status()
            .expect("sh runs");
        assert!(written.success());
        (root, dir, program)
    }

    /// The thread `supervise` runs on: its result, and what it wrote on its
    /// standard error.
    type Supervisor = std::thread::JoinHandle<(Result<(), DevnetError>, String)>;

    /// `supervise` on a thread of its own: what it says on its output, and
    /// its result.
    fn run(dir: &Path, program: &Path, signals: Receiver<()>) -> (Receiver<String>, Supervisor) {
        let (said, heard) = mpsc::channel();
        let (dir, program) = (dir.to_owned(), program.to_owned());
        let handle = std::thread::spawn(move || {
            let mut err = Vec::new();
            let result = supervise(
                &dir,
                &[],
                &program,
                &signals,
                &mut Said(said, String::new()),
                &mut err,
            );
            (result, String::from_utf8(err).expect("UTF-8"))
        });
        (heard, handle)
    }

    /// Reads what was said until a message contains `what`.
    fn hear(heard: &Receiver<String>, what: &str) {
        loop {
            let line = heard
                .recv_timeout(Duration::from_secs(30))
                .expect("the supervisor says it in time");
            if line.contains(what) {
                return;
            }
        }
    }

    const START_UP: &str = r#"echo '{"control":"unix:/nowhere","listen":"127.0.0.1:1"}'"#;

    // A node that does not stop when its input closes is killed at the
    // second signal, at once.
    #[test]
    fn a_second_signal_kills_at_once() {
        let (_root, dir, program) = devnet(1, &format!("{START_UP}\nexec sleep 60"));
        let (signal, signals) = mpsc::channel();
        let (heard, handle) = run(&dir, &program, signals);
        hear(&heard, "1 node(s) run");
        let asked = Instant::now();
        signal.send(()).expect("a signal");
        signal.send(()).expect("a second signal");
        let (result, err) = handle.join().expect("the supervisor ends");
        assert!(asked.elapsed() < STOP_PATIENCE);
        assert!(
            matches!(&result, Err(DevnetError::Nodes(why)) if why.contains("second signal")),
            "{result:?}"
        );
        assert!(err.contains("killed node(s) 0"), "{err}");
    }

    // A node that ends before its start-up line is reported with its exit
    // code, and the node started before it is stopped.
    #[test]
    fn a_node_that_does_not_start_stops_the_others() {
        let body = format!("case \"$4\" in *node-1*) exit 3 ;; esac\n{START_UP}\ncat > /dev/null");
        let (_root, dir, program) = devnet(2, &body);
        let (_signal, signals) = mpsc::channel();
        let (heard, handle) = run(&dir, &program, signals);
        hear(&heard, "node 0 ");
        let (result, err) = handle.join().expect("the supervisor ends");
        assert!(
            matches!(&result, Err(DevnetError::Nodes(why))
                if why == "node 1 did not start (exit code 3); its log says why"),
            "{result:?}"
        );
        assert!(err.is_empty(), "node 0 stopped when asked: {err}");
    }

    // A signal while a node has not yet written its start-up line stops it
    // and every node before it, and is a stop as asked.
    #[test]
    fn a_signal_during_start_up_stops_the_nodes() {
        let body = format!(
            "case \"$4\" in *node-1*) touch \"$(dirname \"$4\")/spawned\" ;; \
             *) {START_UP} ;; esac\ncat > /dev/null"
        );
        let (_root, dir, program) = devnet(2, &body);
        let (signal, signals) = mpsc::channel();
        let (heard, handle) = run(&dir, &program, signals);
        hear(&heard, "node 0 ");
        let spawned = dir.join("node-1/spawned");
        let deadline = Instant::now() + Duration::from_secs(30);
        while !spawned.exists() {
            assert!(Instant::now() < deadline, "the node was not spawned");
            std::thread::sleep(Duration::from_millis(10));
        }
        signal.send(()).expect("a signal");
        let (result, err) = handle.join().expect("the supervisor ends");
        assert!(result.is_ok(), "{result:?}");
        assert!(err.is_empty(), "{err}");
    }
}
