//! The node's side of the local interface: the socket, the connections,
//! and what each request is answered from.
//!
//! [`ControlServer::bind`] opens the socket and serves it from tasks of
//! its own. A request is answered from the node through a
//! [`NodeHandle`]: `publish` and `publish_signed` are the node's local
//! publish path, `status` its status view, and `gaps`, `equivocation`
//! and `messages` read its recovery state. `subscribe` reads the
//! [`NotificationHub`] the node tells its notifications to. Nothing here
//! decides anything of the protocol between nodes.
//!
//! # What a connection can cost
//!
//! Every line of a connection is input from outside the program. A line
//! is read up to [`MAX_REQUEST_LINE`] bytes and no further, and what it
//! asks for is bounded before anything is built from it
//! ([`codec::decode_request`]). At most
//! [`MAX_CONNECTIONS`] connections are served at once; one more is
//! answered `busy` and closed without a task being started for it. A
//! subscriber that reads slowly holds no notifications but those the hub
//! keeps for everyone: it waits in its own task, and is told how many it
//! missed.
//!
//! A TCP connection is asked to prove that it knows the token before it
//! is given a place among those served ([`token`]). The proof is of the
//! node's challenge and of the two ends of the connection as the node's
//! socket has them, so the answer a client gave on another connection is
//! none here. Until it has proven itself, a connection is
//! one of at most [`MAX_UNPROVEN_CONNECTIONS`], of which the oldest is
//! closed for a new one, and it is closed when [`TOKEN_DEADLINE`] has
//! passed: connections that are not let in hold no place of those that
//! are, however many there are and however long they stay.
//!
//! # Stopping
//!
//! The request `shutdown` stops nothing here: it is answered, and
//! [`ControlServer::shutdown_requested`] resolves for whoever runs the
//! node, whether or not the answer could be written.
//! [`ControlServer::stop`] ends the tasks, closes every connection and
//! removes the socket file this server created.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};

use super::codec::{
    self, encode_event, encode_ok, encode_refusal, evidence_view, gap_view, message_from_cbor,
    message_to_cbor, payload_of, refusal_of, render, status_view, topic_of, Decoded, Line,
    LineReader,
};
use super::token::{self, Challenge, Ends, TokenCheck, TokenFileError};
use super::{
    code, Ack, EquivocationReply, GapsReply, Hello, Hex32, Hex8, HexBytes, MessagesReply,
    Published, Refusal, Request, RequestId, StatusReply, StatusView, StreamEvent, Subscribed,
    TopicList, MAX_CONNECTIONS, MAX_MESSAGES_PAYLOAD_BYTES, MAX_MESSAGES_PER_REQUEST,
    MAX_REQUEST_LINE, PROTOCOL,
};
use crate::config::{ControlAddr, ControlSection, LoopbackAddr};
use crate::crypto::PublicKey;
use crate::node::NodeHandle;
use crate::peer::PeerId;
use crate::runtime::NotificationHub;
use crate::state::{CoreStatus, PublishOutcome};
use crate::topic::TopicId;

/// How long a TCP connection has to prove that it knows the token.
pub const TOKEN_DEADLINE: Duration = Duration::from_secs(5);

/// The longest the line that proves it may be, in bytes.
pub const MAX_TOKEN_LINE: usize = 512;

/// How many TCP connections that have not proven that they know the
/// token are kept at once. One more closes the oldest of them.
pub const MAX_UNPROVEN_CONNECTIONS: usize = 64;

/// How often the part of the status that the node's state does not hold
/// is compared with what was last shown, while a connection watches.
pub const SHELL_STATUS_TICK: Duration = Duration::from_millis(250);

/// For how long a change of the node's status is left to be followed by
/// others before the status is shown, with them. The chain reader
/// reports a trouble as two changes in one poll, the first of which reads
/// like its end. No change waits longer than this to be shown, however
/// many follow it.
pub const STATUS_COALESCE: Duration = Duration::from_millis(25);

/// How many notifications a subscriber's task takes from the hub at a
/// time.
const STREAM_BATCH: usize = 64;

/// How long the accepting task waits after the system refused it a
/// connection, such as for want of file descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// What the process around a node knows of it and the node's state does
/// not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellStatus {
    /// Whether the process is still starting: the node's clock has not
    /// been anchored yet.
    pub starting: bool,
    /// Where the node listens for its peers, once it does.
    pub listen: Option<SocketAddr>,
    /// The peers the node holds a session with.
    pub connected_peers: BTreeSet<PeerId>,
    /// Whether the node has given up writing its recovery state to disk.
    pub persistence_degraded: bool,
}

/// Where the interface reads the [`ShellStatus`] from, whenever a status
/// is asked for.
pub trait ShellStatusSource: Send + Sync {
    /// What the process knows now. Called from the interface's tasks; it
    /// must not wait.
    fn shell_status(&self) -> ShellStatus;
}

impl<F: Fn() -> ShellStatus + Send + Sync> ShellStatusSource for F {
    fn shell_status(&self) -> ShellStatus {
        self()
    }
}

/// What a [`ControlServer`] answers from.
pub struct ServerParts {
    /// The node.
    pub node: NodeHandle,
    /// The hub the node tells its notifications to.
    pub hub: Arc<NotificationHub>,
    /// The digest of the deployment profile the node was configured
    /// with, which `hello` and the status show.
    pub profile_digest: [u8; 32],
    /// What the process knows of the node.
    pub shell: Arc<dyn ShellStatusSource>,
}

/// Why the local interface could not be opened.
///
/// No variant holds or prints the socket's path, the address or the token
/// file's path. They are values of the node's configuration, where a
/// secret may have been written by mistake, and no refusal repeats one.
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    /// Something is at the path of the Unix socket already. It is not
    /// replaced here: it may be the socket of a node that runs.
    #[error(
        "a file is already at the path of the local interface's socket (`control.listen`); \
         it may be the socket of a node that runs, and is not replaced"
    )]
    SocketExists,
    /// The socket could not be opened.
    #[error("the local interface could not listen where `control.listen` says: {source}")]
    Bind {
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// The token file could not be read or created.
    #[error(transparent)]
    Token(#[from] TokenFileError),
    /// The interface is to listen on TCP and no token file is named.
    #[error("the local interface listens on a TCP address and no token file is named")]
    NoTokenFile,
    /// The node's identifier is not a key of the CIP profile, whose
    /// nodes this interface serves.
    #[error(
        "the local interface serves a node of the CIP profile, whose identifier is a 32-byte key"
    )]
    NotACipNode,
    /// This platform has no Unix sockets.
    #[error("this platform has no Unix sockets; state a `tcp:` address")]
    NoUnixSockets,
}

/// What the tasks of a server share.
struct Shared {
    node: NodeHandle,
    node_id: Hex32,
    node_id_bech32: String,
    hub: Arc<NotificationHub>,
    profile_digest: [u8; 32],
    shell: Arc<dyn ShellStatusSource>,
    /// `Some` on TCP: what a connection's proof is checked by.
    token: Option<TokenCheck>,
    /// The places of the connections served at once.
    places: Arc<Semaphore>,
    /// The TCP connections that have not proven that they know the
    /// token.
    unproven: Mutex<Unproven>,
    /// Set once a `shutdown` request was read.
    shutdown: watch::Sender<bool>,
    /// Set when the server stops; its tasks end.
    stop: watch::Sender<bool>,
    /// The status the watching connections are shown, refreshed by one
    /// task while any of them watches.
    watched: watch::Sender<Option<Arc<StatusView>>>,
    /// Whether that task runs. Held while a connection begins to watch
    /// and while the task decides to end, so that neither misses the
    /// other.
    pump_runs: Mutex<bool>,
    /// Tells that task of a watcher that has been shown nothing yet.
    newcomer: Notify,
}

/// The connections that have yet to prove that they know the token,
/// oldest first, each with what ends its task.
#[derive(Default)]
struct Unproven {
    /// The number the next of them is given.
    next: u64,
    waiting: VecDeque<(u64, AbortHandle)>,
}

/// The standing of one connection among the unproven ones. It leaves
/// them when it has proven itself, and at the latest when it ends.
struct Waiting {
    shared: Arc<Shared>,
    id: u64,
}

impl Waiting {
    /// Takes the connection out of the unproven ones. `false` if it was
    /// no longer among them: it was closed for a newer one, and its task
    /// is being ended.
    fn leave(&self) -> bool {
        let mut unproven = self.shared.unproven();
        let before = unproven.waiting.len();
        unproven.waiting.retain(|(id, _)| *id != self.id);
        unproven.waiting.len() < before
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.leave();
    }
}

/// The task of one connection, as it is handed to whoever starts it.
type ConnectionTask = Pin<Box<dyn Future<Output = ()> + Send>>;

impl Shared {
    /// The unproven connections. A poisoned lock is read all the same:
    /// nothing panics while it is held.
    fn unproven(&self) -> MutexGuard<'_, Unproven> {
        self.unproven.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes in a connection that has to prove that it knows the token,
    /// and has `start` run its task. If there are
    /// [`MAX_UNPROVEN_CONNECTIONS`] of them already, the oldest is closed
    /// first, without a word: what has proven nothing is not waited for
    /// when another comes.
    fn admit_unproven<S>(
        self: &Arc<Self>,
        stream: S,
        ends: Ends,
        start: impl FnOnce(ConnectionTask) -> AbortHandle,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // The lock is held until the task's handle is among the others,
        // so that the task finds itself there when it comes to leave.
        let mut unproven = self.unproven();
        while unproven.waiting.len() >= MAX_UNPROVEN_CONNECTIONS {
            let Some((_, oldest)) = unproven.waiting.pop_front() else {
                break;
            };
            oldest.abort();
        }
        let id = unproven.next;
        unproven.next = unproven.next.wrapping_add(1);
        let waiting = Waiting {
            shared: Arc::clone(self),
            id,
        };
        let task = serve(stream, Arc::clone(self), Entry::Unproven(waiting, ends));
        unproven.waiting.push_back((id, start(Box::pin(task))));
    }

    /// The status of this moment, as a request for it is answered.
    fn status_now(&self) -> StatusView {
        self.status_of(&self.node.status())
    }

    /// What the interface shows of a node whose state reports `core`.
    fn status_of(&self, core: &CoreStatus) -> StatusView {
        status_view(
            core,
            &self.shell.shell_status(),
            &self.hub.caught_up(),
            self.profile_digest,
        )
    }

    /// A receiver of the watched status. The refreshing task is started
    /// if it does not run, and is asked to show the status to the
    /// receiver, which has seen none.
    fn watch(self: &Arc<Self>) -> watch::Receiver<Option<Arc<StatusView>>> {
        let receiver = {
            let mut runs = self
                .pump_runs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let receiver = self.watched.subscribe();
            if !*runs {
                *runs = true;
                tokio::spawn(pump_status(Arc::clone(self)));
            }
            receiver
        };
        self.newcomer.notify_one();
        receiver
    }
}

/// Resolves when the server stops, or is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    // Either way there is nothing more to serve.
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Keeps the watched status current while a connection watches it: one
/// receiver of the node's status for all of them, given up when the last
/// of them has gone.
///
/// Every status the watchers are shown is computed here, one after the
/// other, so that none of them is shown an older one after a newer one.
/// A change of the node's status that comes while none is settling is
/// shown [`STATUS_COALESCE`] after it was told, with whatever followed it
/// in that time. Nothing is shown inside that time, to a watcher that
/// just came either. When the time has passed the status is shown as it
/// then is: what changed meanwhile does not put it off, so a node whose
/// status never stops changing is still shown, each time that long after
/// the first change it has not shown yet.
async fn pump_status(shared: Arc<Shared>) {
    let mut core = shared.node.watch_status();
    let mut core_open = true;
    // When the change that was told is shown, if one was.
    let mut settles_at: Option<Instant> = None;
    // Whether a watcher waits that has been shown nothing yet.
    let mut newcomer = false;
    let mut stop = shared.stop.subscribe();
    let mut tick = tokio::time::interval(SHELL_STATUS_TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        // Whether this round is the end of a settling time.
        let settled = tokio::select! {
            () = stopped(&mut stop) => return,
            changed = core.changed(), if core_open && settles_at.is_none() => {
                if changed.is_ok() {
                    settles_at = Some(Instant::now() + STATUS_COALESCE);
                } else {
                    // The node is gone. What it left is read at every
                    // tick from here on.
                    core_open = false;
                }
                continue;
            }
            () = tokio::time::sleep_until(settles_at.unwrap_or_else(Instant::now)),
                if settles_at.is_some() =>
            {
                settles_at = None;
                true
            }
            _ = tick.tick() => false,
            () = shared.newcomer.notified() => {
                newcomer = true;
                false
            }
        };
        if settles_at.is_some() {
            continue;
        }
        {
            let mut runs = shared
                .pump_runs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if shared.watched.receiver_count() == 0 {
                *runs = false;
                shared.watched.send_replace(None);
                return;
            }
        }
        let view = if core_open {
            // The `Arc` is taken out and the borrow given back at once:
            // the node's loop waits for it. Whether the status is one
            // this task has not taken up yet is read under the same
            // borrow, so no change slips in between the two.
            let (told, new) = {
                let told = core.borrow_and_update();
                (Arc::clone(&told), told.has_changed())
            };
            if new && !settled {
                // Woken by a tick or a watcher at the moment of a
                // change: the change settles like any other before it
                // is shown. At the end of a settling time what came
                // during it is shown with the rest, and starts no other.
                settles_at = Some(Instant::now() + STATUS_COALESCE);
                continue;
            }
            shared.status_of(&told)
        } else {
            shared.status_now()
        };
        let wake_all = std::mem::take(&mut newcomer);
        shared.watched.send_if_modified(|shown| {
            if shown.as_deref() == Some(&view) {
                // A watcher that just came is woken for what the others
                // have seen.
                wake_all
            } else {
                *shown = Some(Arc::new(view));
                true
            }
        });
    }
}

/// The socket file of a server on a Unix socket: what is removed when it
/// stops, if it is still what the server created.
#[derive(Debug)]
struct SocketFile {
    path: PathBuf,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

impl SocketFile {
    #[cfg(unix)]
    fn remove(&self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let Ok(found) = std::fs::symlink_metadata(&self.path) else {
            return;
        };
        if found.file_type().is_socket() && found.dev() == self.device && found.ino() == self.inode
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[cfg(not(unix))]
    fn remove(&self) {}
}

/// The socket a server accepts on.
enum Listener {
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
    Tcp(TcpListener),
}

/// The local interface of a node, listening.
pub struct ControlServer {
    addr: ControlAddr,
    shared: Arc<Shared>,
    accepting: Option<JoinHandle<()>>,
    socket: Option<SocketFile>,
}

impl std::fmt::Debug for ControlServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Where it listens is a value of the configuration, and is not
        // shown.
        f.debug_struct("ControlServer").finish_non_exhaustive()
    }
}

impl ControlServer {
    /// Opens the interface where `section` says and begins to serve it.
    ///
    /// A Unix socket is created with mode `0600`; a file that is at its
    /// path already is an error and is left as it is. For a TCP address
    /// the token file is read, or created with a new token and mode
    /// `0600` if it is not there, before the socket is opened.
    ///
    /// Must be called within a Tokio runtime.
    pub async fn bind(section: &ControlSection, parts: ServerParts) -> Result<Self, ControlError> {
        let node_key = parts.node.id().as_public_key();
        let node_id = node_key
            .ed25519_bytes()
            .copied()
            .map(Hex32)
            .ok_or(ControlError::NotACipNode)?;
        let node_id_bech32 = node_key.to_bech32().ok_or(ControlError::NotACipNode)?;

        let (listener, addr, socket, token) = match &section.listen {
            ControlAddr::Unix(path) => {
                let (listener, socket) = bind_unix(path)?;
                (listener, section.listen.clone(), Some(socket), None)
            }
            ControlAddr::Tcp(configured) => {
                let token_file = section
                    .token_file
                    .as_deref()
                    .ok_or(ControlError::NoTokenFile)?;
                let check = TokenCheck::new(token::load_or_create(token_file)?);
                let bind_error = |source| ControlError::Bind { source };
                let listener = TcpListener::bind(configured.get())
                    .await
                    .map_err(bind_error)?;
                // The port the system chose, if the configuration left
                // the choice to it.
                let bound = listener.local_addr().map_err(bind_error)?;
                let addr = LoopbackAddr::new(bound).unwrap_or(*configured);
                (
                    Listener::Tcp(listener),
                    ControlAddr::Tcp(addr),
                    None,
                    Some(check),
                )
            }
        };

        let shared = Arc::new(Shared {
            node: parts.node,
            node_id,
            node_id_bech32,
            hub: parts.hub,
            profile_digest: parts.profile_digest,
            shell: parts.shell,
            token,
            places: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            unproven: Mutex::new(Unproven::default()),
            shutdown: watch::Sender::new(false),
            stop: watch::Sender::new(false),
            watched: watch::Sender::new(None),
            pump_runs: Mutex::new(false),
            newcomer: Notify::new(),
        });
        let accepting = tokio::spawn(accept(listener, Arc::clone(&shared)));
        Ok(Self {
            addr,
            shared,
            accepting: Some(accepting),
            socket,
        })
    }

    /// Where the interface listens: the path of its Unix socket, or its
    /// TCP address with the port it was given.
    #[must_use]
    pub fn local_addr(&self) -> &ControlAddr {
        &self.addr
    }

    /// Resolves once a `shutdown` request was read, whether or not its
    /// answer reached whoever asked. The server goes on serving:
    /// stopping the node, and then this server, is for whoever runs
    /// them.
    pub async fn shutdown_requested(&self) {
        let mut requested = self.shared.shutdown.subscribe();
        if requested.wait_for(|requested| *requested).await.is_err() {
            // The sender is this server's own; it cannot be gone.
            std::future::pending::<()>().await;
        }
    }

    /// Stops the interface: no connection is accepted any more, every
    /// connection is closed, and the socket file is removed.
    pub async fn stop(mut self) {
        self.shared.stop.send_replace(true);
        if let Some(accepting) = self.accepting.take() {
            // The task ends by itself on the signal; a panic in it has
            // nothing more to stop.
            let _ = accepting.await;
        }
        if let Some(socket) = self.socket.take() {
            socket.remove();
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shared.stop.send_replace(true);
        if let Some(accepting) = self.accepting.take() {
            // The connections are the task's own and end with it.
            accepting.abort();
        }
        if let Some(socket) = self.socket.take() {
            socket.remove();
        }
    }
}

/// How many connections that came to a Unix socket before its mode was
/// narrowed are closed before the socket is given up. Far more than a
/// system keeps waiting on one socket; the bound is what ends the
/// closing if connections keep coming as fast as they are closed.
#[cfg(unix)]
const MAX_EARLY_CONNECTIONS: usize = 1 << 20;

/// Closes, unserved, every connection that waits to be accepted on
/// `listener`, which does not wait. It returns once none waits: every
/// connection made before then has been closed, however many there were.
/// If `most` were closed and still one waits, it is an error, and the
/// socket is not served: a connection of before could be among those
/// left.
#[cfg(unix)]
fn close_early_connections(
    listener: &std::os::unix::net::UnixListener,
    most: usize,
) -> io::Result<()> {
    let mut closed = 0usize;
    loop {
        match listener.accept() {
            Ok((early, _)) => {
                if closed >= most {
                    return Err(io::Error::other(
                        "connections came to the socket faster than those of before its mode \
                         was set could be closed",
                    ));
                }
                drop(early);
                closed = closed.saturating_add(1);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

/// Opens a Unix socket at `path` with mode `0600`.
#[cfg(unix)]
fn bind_unix(path: &Path) -> Result<(Listener, SocketFile), ControlError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let bind_error = |source| ControlError::Bind { source };
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|source| {
        if source.kind() == io::ErrorKind::AddrInUse {
            ControlError::SocketExists
        } else {
            bind_error(source)
        }
    })?;
    // From here the file is this call's own, and is removed again if the
    // rest fails.
    let prepared = (|| {
        let created = std::fs::symlink_metadata(path)?;
        let socket = SocketFile {
            path: path.to_path_buf(),
            device: created.dev(),
            inode: created.ino(),
        };
        listener.set_nonblocking(true)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        // The file was created with the mode the process's mask leaves,
        // and whoever that mode let in before it was narrowed may wait
        // to be accepted. None of them is served.
        close_early_connections(&listener, MAX_EARLY_CONNECTIONS)?;
        Ok(socket)
    })();
    let socket = match prepared {
        Ok(socket) => socket,
        Err(source) => {
            let _ = std::fs::remove_file(path);
            return Err(bind_error(source));
        }
    };
    match tokio::net::UnixListener::from_std(listener) {
        Ok(listener) => Ok((Listener::Unix(listener), socket)),
        Err(source) => {
            socket.remove();
            Err(bind_error(source))
        }
    }
}

#[cfg(not(unix))]
fn bind_unix(_: &Path) -> Result<(Listener, SocketFile), ControlError> {
    Err(ControlError::NoUnixSockets)
}

/// What a connection beyond the limit is told.
fn busy() -> Refusal {
    Refusal::new(
        code::BUSY,
        format!("the interface serves {MAX_CONNECTIONS} connections at once; try again"),
    )
}

/// Accepts connections until the server stops, and serves each in a
/// task of its own while there is a place for it.
async fn accept(listener: Listener, shared: Arc<Shared>) {
    let mut connections = JoinSet::new();
    let mut stop = shared.stop.subscribe();
    let mut busy = encode_refusal(None, &busy()).into_bytes();
    busy.push(b'\n');
    loop {
        tokio::select! {
            () = stopped(&mut stop) => break,
            // A connection that ended gives its task back.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = accept_one(&listener) => {
                let Ok(stream) = accepted else {
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                };
                if shared.token.is_some() {
                    // It takes its place when it has proven itself, on
                    // the two ends it has. A connection whose ends the
                    // system does not tell is gone already; a token is
                    // kept for a TCP socket only, so no other comes.
                    if let Some((stream, ends)) = stream.with_ends() {
                        shared.admit_unproven(stream, ends, |task| connections.spawn(task));
                    }
                    continue;
                }
                match Arc::clone(&shared.places).try_acquire_owned() {
                    Ok(place) => {
                        let shared = Arc::clone(&shared);
                        let entry = Entry::Placed(place);
                        match stream {
                            #[cfg(unix)]
                            Accepted::Unix(stream) => {
                                connections.spawn(serve(stream, shared, entry));
                            }
                            Accepted::Tcp(stream) => {
                                connections.spawn(serve(stream, shared, entry));
                            }
                        }
                    }
                    Err(_) => stream.refuse(&busy),
                }
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
}

/// A connection as it was accepted.
enum Accepted {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Tcp(tokio::net::TcpStream),
}

impl Accepted {
    /// A TCP connection with its two ends as this side's socket has
    /// them: this side accepted, so its own end is the node's. `None`,
    /// and the connection is closed, if it is not a TCP connection or
    /// the system does not tell its ends.
    fn with_ends(self) -> Option<(tokio::net::TcpStream, Ends)> {
        match self {
            #[cfg(unix)]
            Self::Unix(_) => None,
            Self::Tcp(stream) => {
                let ends = Ends::new(stream.peer_addr().ok()?, stream.local_addr().ok()?);
                Some((stream, ends))
            }
        }
    }

    /// Writes `line` to a connection that is not served, and closes it.
    ///
    /// One attempt that does not wait: the line fits the empty buffer of
    /// a new connection, and a connection that is not served is not
    /// waited for either. The socket is taken out of the runtime for it,
    /// which knows nothing yet of what a new socket is ready for.
    fn refuse(self, line: &[u8]) {
        use std::io::Write;
        match self {
            #[cfg(unix)]
            Self::Unix(stream) => {
                if let Ok(mut stream) = stream.into_std() {
                    let _ = stream.write(line);
                }
            }
            Self::Tcp(stream) => {
                if let Ok(mut stream) = stream.into_std() {
                    let _ = stream.write(line);
                }
            }
        }
    }
}

async fn accept_one(listener: &Listener) -> io::Result<Accepted> {
    match listener {
        #[cfg(unix)]
        Listener::Unix(listener) => listener
            .accept()
            .await
            .map(|(stream, _)| Accepted::Unix(stream)),
        Listener::Tcp(listener) => listener
            .accept()
            .await
            .map(|(stream, _)| Accepted::Tcp(stream)),
    }
}

/// The line a TCP connection answers the node's challenge with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofLine {
    proof: String,
}

/// Whether `line` is the proof of `challenge` on the connection with
/// these `ends` under the node's token.
fn proves_the_token(check: &TokenCheck, challenge: &Challenge, ends: &Ends, line: &[u8]) -> bool {
    serde_json::from_slice::<ProofLine>(line)
        .is_ok_and(|stated| check.accepts(challenge, ends, stated.proof.as_bytes()))
}

/// Writes the lines of one connection.
struct LineWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> LineWriter<W> {
    /// Writes `line` and a newline, and hands them to the system.
    async fn line(&mut self, line: String) -> io::Result<()> {
        let mut bytes = line.into_bytes();
        bytes.push(b'\n');
        self.inner.write_all(&bytes).await?;
        self.inner.flush().await
    }
}

/// How a connection comes to its place among those served at once.
enum Entry {
    /// It was given one when it was accepted.
    Placed(OwnedSemaphorePermit),
    /// It is given one when it has proven that it knows the token, on
    /// the connection with these ends.
    Unproven(Waiting, Ends),
}

/// Serves one connection until it ends. Its place among the connections
/// served at once is given back when this returns.
async fn serve<S>(stream: S, shared: Arc<Shared>, entry: Entry)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read, write) = tokio::io::split(stream);
    let mut lines = LineReader::new(read);
    let mut out = LineWriter { inner: write };
    // A failed write ends the connection: the other side is gone.
    let _: io::Result<()> = async {
        let _place = match entry {
            Entry::Placed(place) => place,
            Entry::Unproven(waiting, ends) => {
                match prove(&shared, &mut lines, &mut out, waiting, &ends).await? {
                    Some(place) => place,
                    None => return Ok(()),
                }
            }
        };
        converse(&shared, &mut lines, &mut out).await
    }
    .await;
    let _ = out.inner.shutdown().await;
}

/// Has a TCP connection prove that it knows the token, and gives it a
/// place among the connections served if it does and there is one.
/// `None` once the connection was told why it is not served.
///
/// The node writes a challenge drawn for this connection, and the
/// connection's first line is the proof of it and of the connection's
/// `ends`. The token itself is never asked for: whoever listens in the
/// node's place would be told it. The ends are those the node's socket
/// has, and are not asked for either: whoever stands between a client
/// and the node has the client's proof of other ends than its own.
async fn prove<R, W>(
    shared: &Shared,
    lines: &mut LineReader<R>,
    out: &mut LineWriter<W>,
    waiting: Waiting,
    ends: &Ends,
) -> io::Result<Option<OwnedSemaphorePermit>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Without random bytes there is no challenge, and nobody is let in.
    let challenge = Challenge::draw().ok();
    let proven = match (&shared.token, &challenge) {
        (Some(check), Some(challenge)) => {
            let asked = async {
                out.line(format!(r#"{{"challenge":"{}"}}"#, challenge.as_str()))
                    .await?;
                lines.next(MAX_TOKEN_LINE).await
            };
            let first = tokio::time::timeout(TOKEN_DEADLINE, asked).await;
            matches!(
                &first,
                Ok(Ok(Line::Complete(line)))
                    if proves_the_token(check, challenge, ends, line)
            )
        }
        _ => false,
    };
    if !proven {
        let refusal = Refusal::new(
            code::UNAUTHORIZED,
            "a TCP connection first answers the node's challenge with the proof of its token",
        );
        // Still among the unproven while this is written: a connection
        // that does not take the line holds nothing a newer one cannot
        // have.
        out.line(encode_refusal(None, &refusal)).await?;
        return Ok(None);
    }
    if !waiting.leave() {
        // Closed for a newer connection at this very moment.
        return Ok(None);
    }
    if let Ok(place) = Arc::clone(&shared.places).try_acquire_owned() {
        return Ok(Some(place));
    }
    out.line(encode_refusal(None, &busy())).await?;
    Ok(None)
}

/// The requests of one connection and their answers.
async fn converse<R, W>(
    shared: &Arc<Shared>,
    lines: &mut LineReader<R>,
    out: &mut LineWriter<W>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = match lines.next(MAX_REQUEST_LINE).await? {
            Line::Complete(line) => line,
            Line::TooLong => {
                let refusal = Refusal::new(
                    code::BAD_REQUEST,
                    format!("the line is longer than a request may be, {MAX_REQUEST_LINE} bytes"),
                );
                return out.line(encode_refusal(None, &refusal)).await;
            }
            Line::End => return Ok(()),
        };
        let (id, request) = match codec::decode_request(&line) {
            Decoded::Request { id, request } => (id, request),
            Decoded::Refused { id, refusal, close } => {
                out.line(encode_refusal(id.as_ref(), &refusal)).await?;
                if close {
                    return Ok(());
                }
                continue;
            }
        };
        drop(line);
        let id = id.as_ref();
        match request {
            Request::Subscribe { topics, after } => {
                return stream_notifications(shared, lines, out, id, &topics, after).await;
            }
            Request::WatchStatus => return stream_status(shared, lines, out, id).await,
            Request::Shutdown => {
                // The request is told whatever becomes of its answer:
                // whoever asked may have closed without waiting for it.
                let answered = out.line(encode_ok(id, &Ack {})).await;
                shared.shutdown.send_replace(true);
                answered?;
            }
            request => {
                let answer = match answer(shared, request).await {
                    Ok(granted) => granted.line(id),
                    Err(refusal) => encode_refusal(id, &refusal),
                };
                out.line(answer).await?;
            }
        }
    }
}

/// The answer that grants a request, before its line is written.
enum Granted {
    Hello(Hello),
    Status(Box<StatusReply>),
    Published(Published),
    Gaps(GapsReply),
    Equivocation(EquivocationReply),
    Messages(MessagesReply),
}

impl Granted {
    fn line(&self, id: Option<&RequestId>) -> String {
        match self {
            Self::Hello(body) => encode_ok(id, body),
            Self::Status(body) => encode_ok(id, body),
            Self::Published(body) => encode_ok(id, body),
            Self::Gaps(body) => encode_ok(id, body),
            Self::Equivocation(body) => encode_ok(id, body),
            Self::Messages(body) => encode_ok(id, body),
        }
    }
}

/// The refusal of a request the node could not answer for a reason of
/// its own.
fn internal(message: &str) -> Refusal {
    Refusal::new(code::INTERNAL, message)
}

fn published(outcome: PublishOutcome) -> Result<Granted, Refusal> {
    match outcome {
        PublishOutcome::Accepted {
            sequence,
            hash,
            forwarded_to,
        } => Ok(Granted::Published(Published {
            sequence,
            hash: Hex32(*hash.as_bytes()),
            forwarded_to,
            duplicate: false,
        })),
        PublishOutcome::Duplicate { sequence, hash } => Ok(Granted::Published(Published {
            sequence,
            hash: Hex32(*hash.as_bytes()),
            forwarded_to: 0,
            duplicate: true,
        })),
        PublishOutcome::Rejected(rejection) => Err(refusal_of(&rejection)),
    }
}

fn key(bytes: Hex32) -> PublicKey {
    PublicKey::new(bytes.0.to_vec())
}

/// Answers a request that is answered with one line and leaves the
/// connection as it is.
async fn answer(shared: &Shared, request: Request) -> Result<Granted, Refusal> {
    match request {
        Request::Hello => Ok(Granted::Hello(Hello {
            protocol: PROTOCOL,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            node_id: shared.node_id,
            node_id_bech32: shared.node_id_bech32.clone(),
            session: Hex8(shared.hub.session()),
            profile_digest: Hex32(shared.profile_digest),
            cursor: shared.hub.latest_cursor(),
        })),
        Request::Status => Ok(Granted::Status(Box::new(StatusReply {
            status: shared.status_now(),
        }))),
        Request::Publish {
            topic,
            payload,
            publisher,
        } => {
            let payload = payload_of(payload)?;
            let request =
                shared
                    .node
                    .publish_local(TopicId::from_id(topic.0), publisher.map(key), payload);
            published(request.await)
        }
        Request::PublishSigned { message } => {
            let message = message_from_cbor(&message.0)?;
            published(shared.node.publish_signed(message).await)
        }
        Request::Gaps { topic, publisher } => {
            let gaps = shared
                .node
                .gap_report(&TopicId::from_id(topic.0), &key(publisher));
            Ok(Granted::Gaps(GapsReply {
                gaps: gaps.iter().map(gap_view).collect(),
            }))
        }
        Request::Equivocation {
            topic,
            publisher,
            sequence,
        } => {
            let evidence =
                shared
                    .node
                    .equivocation(&TopicId::from_id(topic.0), &key(publisher), sequence);
            let evidence = evidence
                .map(|evidence| {
                    evidence_view(&evidence)
                        .ok_or_else(|| internal("a message the node holds has no CBOR form"))
                })
                .transpose()?;
            Ok(Granted::Equivocation(EquivocationReply { evidence }))
        }
        Request::Messages {
            topic,
            publisher,
            range,
        } => {
            let page = shared.node.retained_messages(
                &TopicId::from_id(topic.0),
                &key(publisher),
                range,
                MAX_MESSAGES_PER_REQUEST,
                MAX_MESSAGES_PAYLOAD_BYTES,
            );
            let messages = page
                .messages
                .iter()
                .map(|message| message_to_cbor(message).map(HexBytes))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| internal("a message the node holds has no CBOR form"))?;
            Ok(Granted::Messages(MessagesReply {
                messages,
                next: page.next,
            }))
        }
        // Answered where the connection is at hand.
        Request::Subscribe { .. } | Request::WatchStatus | Request::Shutdown => {
            Err(internal("the request is not answered here"))
        }
    }
}

/// Answers `subscribe` and writes the node's notifications as they
/// come, until the other side closes the connection or the server
/// stops.
async fn stream_notifications<R, W>(
    shared: &Shared,
    lines: &mut LineReader<R>,
    out: &mut LineWriter<W>,
    id: Option<&RequestId>,
    topics: &TopicList,
    after: Option<u64>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // The receiver first, so that what is told after the reading below
    // wakes this task.
    let mut wake = shared.hub.wake();
    let mut stop = shared.stop.subscribe();
    let latest = shared.hub.latest_cursor();
    // A cursor the node never gave names nothing: the stream begins at
    // the latest, and the answer says so.
    let mut cursor = after.map_or(latest, |after| after.min(latest));
    let wanted: BTreeSet<[u8; 32]> = topics.as_slice().iter().map(|topic| topic.0).collect();
    out.line(encode_ok(id, &Subscribed { cursor })).await?;
    loop {
        wake.borrow_and_update();
        let (entries, missed) = shared.hub.read_after(cursor, STREAM_BATCH);
        if missed > 0 {
            out.line(encode_event(&StreamEvent::Lagged { missed }))
                .await?;
        }
        if entries.is_empty() {
            tokio::select! {
                told = wake.changed() => {
                    if told.is_err() {
                        return Ok(());
                    }
                }
                () = lines.closed() => return Ok(()),
                () = stopped(&mut stop) => return Ok(()),
            }
            continue;
        }
        for (at, notification) in entries {
            cursor = at;
            // A notification about the node, and not a topic, is for
            // every stream.
            let asked_for = wanted.is_empty()
                || topic_of(&notification)
                    .is_none_or(|topic| topic.id().is_some_and(|topic| wanted.contains(topic)));
            if asked_for {
                out.line(encode_event(&render(at, &notification))).await?;
            }
        }
    }
}

/// Answers `watch_status` and writes the node's status, now and
/// whenever what it shows changes, until the other side closes the
/// connection or the server stops.
async fn stream_status<R, W>(
    shared: &Arc<Shared>,
    lines: &mut LineReader<R>,
    out: &mut LineWriter<W>,
    id: Option<&RequestId>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut watched = shared.watch();
    let mut stop = shared.stop.subscribe();
    out.line(encode_ok(id, &Ack {})).await?;
    let mut shown: Option<Arc<StatusView>> = None;
    loop {
        tokio::select! {
            changed = watched.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
            }
            () = lines.closed() => return Ok(()),
            () = stopped(&mut stop) => return Ok(()),
        }
        let current = watched.borrow_and_update().clone();
        let Some(current) = current else { continue };
        if shown.as_deref() != Some(&*current) {
            out.line(encode_event(&StreamEvent::Status {
                status: Box::new(StatusView::clone(&current)),
            }))
            .await?;
            shown = Some(current);
        }
    }
}

#[cfg(test)]
mod tests {
    //! One connection at a time, over a pipe in memory with the
    //! runtime's clock paused: what a connection is let in by, what ends
    //! it, and when the status is shown. The sockets themselves are
    //! `tests/control_interface.rs`'s.

    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

    use super::*;
    use crate::control::codec::{decode_event, decode_reply, DecodeError, Reply};
    use crate::control::token::Token;
    use crate::control::{ChainView, PhaseView};
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::epoch::ChainStatus;
    use crate::epoch::EpochIndex;
    use crate::event::Event;
    use crate::network::InMemoryNetwork;
    use crate::node::{Node, NodeParts};
    use crate::profile::{CipProfile, DeploymentId};
    use crate::recovery::RecoveryConfig;
    use crate::recovery::{AppNotification, NotificationSink};
    use crate::state::{EpochConfig, PopulationRange};
    use crate::strategies::config::{CipStrategyParams, NodeStrategies};
    use crate::strategies::fanout::ForwardToAll;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A node of the CIP profile that nothing drives: it is in no epoch.
    async fn idle_node() -> Node {
        let signer = Arc::new(Ed25519Signer::from_seed(&[7; 32]));
        let id = PeerId::from_ed25519(&signer.public_key_bytes()).expect("a key");
        let strategies = NodeStrategies::cip(CipStrategyParams {
            self_id: id.clone(),
            pick_count: 3,
            admission_budget: 3,
            selection_secret: signer.selection_secret(),
        })
        .expect("a pick count of 3");
        Node::from_parts(NodeParts {
            profile: CipProfile {
                deployment: DeploymentId::from_script_hash([0x50; 28]),
            },
            self_id: id,
            network: Arc::new(InMemoryNetwork::new()),
            signer,
            verifier: Arc::new(Ed25519Verifier),
            strategies,
            fanout_strategy: Arc::new(ForwardToAll),
            epoch: EpochConfig::default(),
            recovery: RecoveryConfig::default(),
            notifications: Arc::new(NotificationHub::new(16)),
            population: PopulationRange::ANY,
            local_signers: Vec::new(),
            scheme_verifiers: Vec::new(),
            persistence: Box::new(crate::recovery::NoPersistence),
            restored: crate::recovery::RestoredRecovery::default(),
        })
        .await
        .expect("the parts make a node")
    }

    /// What a server over `node` shares, with `token` as its token if it
    /// has one.
    fn shared(node: &Node, token: Option<&str>) -> Arc<Shared> {
        let key = node.id().as_public_key();
        Arc::new(Shared {
            node: node.handle(),
            node_id: Hex32(*key.ed25519_bytes().expect("32 bytes")),
            node_id_bech32: key.to_bech32().expect("32 bytes"),
            hub: Arc::new(NotificationHub::new(16)),
            profile_digest: [0xd1; 32],
            shell: Arc::new(ShellStatus::default),
            token: token.map(|token| TokenCheck::new(Token::parse(token).expect("a token"))),
            places: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            unproven: Mutex::new(Unproven::default()),
            shutdown: watch::Sender::new(false),
            stop: watch::Sender::new(false),
            watched: watch::Sender::new(None),
            pump_runs: Mutex::new(false),
            newcomer: Notify::new(),
        })
    }

    /// The application's end of a connection the server serves.
    struct Peer {
        lines: LineReader<ReadHalf<DuplexStream>>,
        out: WriteHalf<DuplexStream>,
    }

    /// The two ends the connections of these tests are taken to have.
    fn ends() -> Ends {
        ends_of("127.0.0.1:50000", "127.0.0.1:4200")
    }

    fn ends_of(client: &str, node: &str) -> Ends {
        Ends::new(
            client.parse().expect("an end"),
            node.parse().expect("an end"),
        )
    }

    /// A connection as the server takes one in: with a place at once, or
    /// among the unproven ones if the server has a token.
    fn connect(shared: &Arc<Shared>) -> Peer {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        if shared.token.is_some() {
            shared.admit_unproven(theirs, ends(), |task| tokio::spawn(task).abort_handle());
        } else {
            let place = Arc::clone(&shared.places)
                .try_acquire_owned()
                .expect("a place");
            tokio::spawn(serve(theirs, Arc::clone(shared), Entry::Placed(place)));
        }
        let (read, out) = tokio::io::split(ours);
        Peer {
            lines: LineReader::new(read),
            out,
        }
    }

    /// The line that proves `token` to whoever asked `challenge` on the
    /// connection of these tests.
    fn proof_line(token: &str, challenge: &Challenge) -> String {
        proof_line_on(token, challenge, &ends())
    }

    /// The line that proves `token` to whoever asked `challenge` on a
    /// connection with these `ends`.
    fn proof_line_on(token: &str, challenge: &Challenge, ends: &Ends) -> String {
        let token = Token::parse(token).expect("a token");
        format!(r#"{{"proof":"{}"}}"#, token.proof(challenge, ends))
    }

    impl Peer {
        async fn send(&mut self, line: &str) {
            // The server may have closed already; what it wrote is read
            // all the same.
            let _ = self.out.write_all(line.as_bytes()).await;
            let _ = self.out.write_all(b"\n").await;
        }

        /// The next line, or `None` once the server has closed.
        async fn line(&mut self) -> Option<String> {
            let line = tokio::time::timeout(
                Duration::from_secs(3600),
                self.lines.next(crate::control::MAX_RESPONSE_LINE),
            )
            .await
            .expect("the server writes or closes");
            match line {
                Ok(Line::Complete(line)) => Some(String::from_utf8(line).expect("text")),
                Ok(Line::End) | Err(_) => None,
                Ok(Line::TooLong) => panic!("the server wrote a line beyond the longest"),
            }
        }

        /// The challenge a server with a token begins a connection with.
        async fn challenge(&mut self) -> Challenge {
            let line = self.line().await.expect("a challenge");
            let digits = line
                .strip_prefix(r#"{"challenge":""#)
                .and_then(|rest| rest.strip_suffix(r#""}"#))
                .unwrap_or_else(|| panic!("a challenge: {line}"));
            Challenge::parse(digits).expect("64 digits")
        }

        /// Answers the server's challenge with the proof of `token`.
        async fn prove(&mut self, token: &str) {
            let challenge = self.challenge().await;
            self.send(&proof_line(token, &challenge)).await;
        }

        /// Whether the server has written nothing more and has not
        /// closed, a moment from now.
        async fn is_open_and_quiet(&mut self) -> bool {
            let moment = Duration::from_millis(1);
            tokio::time::timeout(moment, self.lines.next(1 << 20))
                .await
                .is_err()
        }

        async fn reply<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, Refusal> {
            let line = self.line().await.expect("an answer");
            let reply: Result<Reply<T>, DecodeError> = decode_reply(&line);
            reply.expect("an answer of the protocol").result
        }

        async fn status(&mut self) -> StatusView {
            let line = self.line().await.expect("a status");
            match decode_event(&line) {
                Ok(StreamEvent::Status { status }) => *status,
                other => panic!("a status event: {other:?}"),
            }
        }
    }

    fn refused<T: std::fmt::Debug>(reply: Result<T, Refusal>, code: &str) -> Refusal {
        let refusal = reply.expect_err("a refusal");
        assert_eq!(refusal.code, code);
        refusal
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_proves_the_token_is_served() {
        let node = idle_node().await;
        let shared = shared(&node, Some(TOKEN));
        let mut peer = connect(&shared);
        let challenge = peer.challenge().await;
        let proof = proof_line(TOKEN, &challenge);
        // What crosses the connection is not the token.
        assert!(!proof.contains(TOKEN));
        peer.send(&proof).await;
        peer.send(r#"{"cmd":"hello"}"#).await;
        let hello: Hello = peer.reply().await.expect("served");
        assert_eq!(hello.node_id, shared.node_id);
        assert_eq!(hello.profile_digest, Hex32([0xd1; 32]));
        assert_eq!(hello.protocol, 1);
        // The proof is given once. A second such line is a request like
        // any other, and no request has that form.
        peer.send(&proof).await;
        refused(peer.reply::<Hello>().await, code::BAD_REQUEST);
        // It left the unproven ones and has a place.
        assert!(shared.unproven().waiting.is_empty());
        assert_eq!(shared.places.available_permits(), MAX_CONNECTIONS - 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_does_not_prove_the_token_first_is_refused_and_closed() {
        /// What a connection sends first, given the challenge it was
        /// asked.
        type FirstLine = fn(&Challenge) -> String;
        fn proof(challenge: &Challenge) -> String {
            Token::parse(TOKEN)
                .expect("a token")
                .proof(challenge, &ends())
        }
        let node = idle_node().await;
        let shared = shared(&node, Some(TOKEN));
        let other = TOKEN.replace('0', "1");
        let first_lines: [FirstLine; 21] = [
            // No proof, the token itself, the token as its own proof.
            |_| r#"{"cmd":"hello"}"#.to_owned(),
            |_| format!(r#"{{"token":"{TOKEN}"}}"#),
            |_| format!(r#"{{"proof":"{TOKEN}"}}"#),
            // The challenge sent back, and the proof under another token.
            |challenge| format!(r#"{{"proof":"{}"}}"#, challenge.as_str()),
            |challenge| proof_line(&TOKEN.replace('0', "1"), challenge),
            // The proof cut short, drawn out, and with a space before it.
            |challenge| format!(r#"{{"proof":"{}"}}"#, &proof(challenge)[..63]),
            |challenge| format!(r#"{{"proof":"{}0"}}"#, proof(challenge)),
            |challenge| format!(r#"{{"proof":" {}"}}"#, proof(challenge)),
            |_| r#"{"proof":""}"#.to_owned(),
            |_| r#"{"proof":7}"#.to_owned(),
            // The proof with something beside it, twice, or not in an
            // object.
            |challenge| format!(r#"{{"proof":"{}","cmd":"hello"}}"#, proof(challenge)),
            |challenge| {
                let proof = proof(challenge);
                format!(r#"{{"proof":"{proof}","proof":"{proof}"}}"#)
            },
            |challenge| format!(r#""{}""#, proof(challenge)),
            proof,
            |_| String::new(),
            // The proof of a challenge the node did not ask this
            // connection.
            |_| {
                proof_line(
                    TOKEN,
                    &Challenge::parse(&"ab".repeat(32)).expect("64 digits"),
                )
            },
            // The proof of this challenge on a connection with other
            // ends: what a client answers on its own connection to
            // whoever hands it the challenge the node asked here. From
            // another port of the client, to another port of the node,
            // the two the other way round, and over the other version
            // of the protocol.
            |challenge| {
                let other = ends_of("127.0.0.1:50001", "127.0.0.1:4200");
                proof_line_on(TOKEN, challenge, &other)
            },
            |challenge| {
                let other = ends_of("127.0.0.1:50000", "127.0.0.1:4201");
                proof_line_on(TOKEN, challenge, &other)
            },
            |challenge| {
                let other = ends_of("127.0.0.1:4200", "127.0.0.1:50000");
                proof_line_on(TOKEN, challenge, &other)
            },
            |challenge| {
                let other = ends_of("[::1]:50000", "[::1]:4200");
                proof_line_on(TOKEN, challenge, &other)
            },
            // The proof on a line longer than its line may be.
            |challenge| {
                format!(
                    r#"{{"proof":"{}"{}}}"#,
                    proof(challenge),
                    " ".repeat(MAX_TOKEN_LINE)
                )
            },
        ];
        for (at, first) in first_lines.iter().enumerate() {
            let mut peer = connect(&shared);
            let challenge = peer.challenge().await;
            peer.send(&first(&challenge)).await;
            peer.send(r#"{"cmd":"hello"}"#).await;
            let refusal = refused(peer.reply::<Hello>().await, code::UNAUTHORIZED);
            assert!(!refusal.message.contains(TOKEN));
            assert!(!refusal.message.contains(&other));
            assert_eq!(
                peer.line().await,
                None,
                "first line {at}: the connection goes on"
            );
        }
        // None of them was given a place, and none is waited for.
        tokio::task::yield_now().await;
        assert!(shared.unproven().waiting.is_empty());
        assert_eq!(shared.places.available_permits(), MAX_CONNECTIONS);
    }

    // What one connection proved lets no other in: each is asked a
    // challenge of its own.
    #[tokio::test(start_paused = true)]
    async fn the_proof_of_one_connection_is_none_on_another() {
        let node = idle_node().await;
        let shared = shared(&node, Some(TOKEN));
        let mut first = connect(&shared);
        let asked_first = first.challenge().await;
        let mut second = connect(&shared);
        let asked_second = second.challenge().await;
        assert_ne!(asked_first, asked_second);

        let proof = proof_line(TOKEN, &asked_first);
        second.send(&proof).await;
        refused(second.reply::<Hello>().await, code::UNAUTHORIZED);
        assert_eq!(second.line().await, None);
        // On its own connection it is the proof.
        first.send(&proof).await;
        first.send(r#"{"cmd":"hello"}"#).await;
        first.reply::<Hello>().await.expect("served");
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_proves_nothing_is_closed_when_its_time_is_up() {
        let node = idle_node().await;
        let shared = shared(&node, Some(TOKEN));
        let mut peer = connect(&shared);
        let connected = Instant::now();
        peer.challenge().await;
        refused(peer.reply::<Hello>().await, code::UNAUTHORIZED);
        assert_eq!(connected.elapsed(), TOKEN_DEADLINE);
        assert_eq!(peer.line().await, None);

        // A line begun and not ended in time is no better.
        let mut peer = connect(&shared);
        let connected = Instant::now();
        let challenge = peer.challenge().await;
        let _ = peer
            .out
            .write_all(proof_line(TOKEN, &challenge).as_bytes())
            .await;
        refused(peer.reply::<Hello>().await, code::UNAUTHORIZED);
        assert_eq!(connected.elapsed(), TOKEN_DEADLINE);

        // A server without a token asks nothing and sets no such time.
        let open = super::tests::shared(&node, None);
        let mut peer = connect(&open);
        tokio::time::sleep(10 * TOKEN_DEADLINE).await;
        peer.send(r#"{"cmd":"hello"}"#).await;
        peer.reply::<Hello>().await.expect("served");
    }

    // Connections that prove nothing take no place of those served, and
    // when there are as many of them as are kept the oldest is closed
    // for the next: nobody who knows the token is kept out by them.
    #[tokio::test(start_paused = true)]
    async fn connections_that_prove_nothing_keep_nobody_out() {
        let node = idle_node().await;
        let shared = shared(&node, Some(TOKEN));
        let mut silent = std::collections::VecDeque::new();
        for _ in 0..MAX_UNPROVEN_CONNECTIONS {
            let mut peer = connect(&shared);
            peer.challenge().await;
            silent.push_back(peer);
        }
        assert_eq!(shared.places.available_permits(), MAX_CONNECTIONS);
        assert_eq!(shared.unproven().waiting.len(), MAX_UNPROVEN_CONNECTIONS);

        // One more: it is asked and served, and the oldest of the silent
        // ones was closed for it without a word. The others stay.
        let mut served = Vec::new();
        let mut peer = connect(&shared);
        peer.prove(TOKEN).await;
        peer.send(r#"{"cmd":"hello"}"#).await;
        peer.reply::<Hello>().await.expect("served");
        served.push(peer);
        let mut oldest = silent.pop_front().expect("the first");
        assert_eq!(oldest.line().await, None);
        for peer in &mut silent {
            assert!(peer.is_open_and_quiet().await);
        }
        assert_eq!(
            shared.unproven().waiting.len(),
            MAX_UNPROVEN_CONNECTIONS - 1
        );

        // Every place is taken by a connection that proved itself, with
        // silent ones coming all the while.
        while served.len() < MAX_CONNECTIONS {
            let mut quiet = connect(&shared);
            quiet.challenge().await;
            silent.push_back(quiet);
            let mut peer = connect(&shared);
            peer.prove(TOKEN).await;
            peer.send(r#"{"cmd":"hello"}"#).await;
            peer.reply::<Hello>().await.expect("served");
            served.push(peer);
        }
        assert_eq!(shared.places.available_permits(), 0);
        // A served connection is none of those that give way.
        for _ in 0..2 * MAX_UNPROVEN_CONNECTIONS {
            let mut quiet = connect(&shared);
            quiet.challenge().await;
            silent.push_back(quiet);
        }
        assert_eq!(shared.unproven().waiting.len(), MAX_UNPROVEN_CONNECTIONS);
        for peer in &mut served {
            peer.send(r#"{"cmd":"hello"}"#).await;
            peer.reply::<Hello>().await.expect("still served");
        }

        // With every place taken, one that proves itself is told so, and
        // only then: `busy` says nothing to who does not know the token.
        let mut one_more = connect(&shared);
        one_more.prove(TOKEN).await;
        let refusal = refused(one_more.reply::<Hello>().await, code::BUSY);
        assert_eq!(
            refusal.message,
            "the interface serves 64 connections at once; try again"
        );
        assert_eq!(one_more.line().await, None);
        let mut unproven = connect(&shared);
        unproven.challenge().await;
        unproven.send(r#"{"cmd":"hello"}"#).await;
        refused(unproven.reply::<Hello>().await, code::UNAUTHORIZED);

        // A place that is given back is the next one's.
        served.pop();
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut peer = connect(&shared);
        peer.prove(TOKEN).await;
        peer.send(r#"{"cmd":"hello"}"#).await;
        peer.reply::<Hello>().await.expect("served");
    }

    #[tokio::test(start_paused = true)]
    async fn a_line_of_the_longest_length_is_a_request_and_one_byte_more_ends_the_connection() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let padded = |len: usize| {
            let request = r#"{"cmd":"hello","id":5}"#;
            format!("{request}{}", " ".repeat(len - request.len()))
        };
        let mut peer = connect(&shared);
        peer.send(&padded(MAX_REQUEST_LINE)).await;
        peer.reply::<Hello>().await.expect("a request");
        // The connection is still served.
        peer.send(r#"{"cmd":"hello"}"#).await;
        peer.reply::<Hello>().await.expect("a request");

        peer.send(&padded(MAX_REQUEST_LINE + 1)).await;
        let refusal = refused(peer.reply::<Hello>().await, code::BAD_REQUEST);
        assert_eq!(
            refusal.message,
            "the line is longer than a request may be, 160000 bytes"
        );
        assert_eq!(peer.line().await, None);

        // A line that never ends is told the same once it is too long.
        let mut peer = connect(&shared);
        let _ = peer.out.write_all(&vec![b'a'; MAX_REQUEST_LINE + 1]).await;
        refused(peer.reply::<Hello>().await, code::BAD_REQUEST);
        assert_eq!(peer.line().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_line_that_is_no_object_ends_the_connection_and_a_bad_request_does_not() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"launch","id":"a"}"#).await;
        refused(peer.reply::<Hello>().await, code::UNKNOWN_COMMAND);
        peer.send(r#"{"cmd":"publish","id":"b"}"#).await;
        refused(peer.reply::<Hello>().await, code::BAD_REQUEST);
        peer.send(r#"{"cmd":"hello"}"#).await;
        peer.reply::<Hello>().await.expect("still served");

        peer.send("[]").await;
        peer.send(r#"{"cmd":"hello"}"#).await;
        refused(peer.reply::<Hello>().await, code::BAD_REQUEST);
        assert_eq!(peer.line().await, None, "the request after it was answered");
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_to_shut_down_is_answered_and_told_and_stops_nothing() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut requested = shared.shutdown.subscribe();
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"hello"}"#).await;
        peer.reply::<Hello>().await.expect("served");
        assert!(!*requested.borrow_and_update());

        peer.send(r#"{"cmd":"shutdown","id":1}"#).await;
        assert_eq!(peer.line().await.as_deref(), Some(r#"{"ok":true,"id":1}"#));
        assert!(*requested.borrow_and_update());
        // The connection and the node are as they were.
        peer.send(r#"{"cmd":"status"}"#).await;
        let status: StatusReply = peer.reply().await.expect("served");
        assert_eq!(status.status.phase, PhaseView::Idle);
    }

    // A script that writes the request and exits has closed before the
    // answer is written. The request was made all the same.
    #[tokio::test(start_paused = true)]
    async fn a_request_to_shut_down_is_told_though_whoever_asked_has_gone() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut requested = shared.shutdown.subscribe();
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"shutdown"}"#).await;
        drop(peer);
        tokio::time::timeout(Duration::from_secs(3600), requested.wait_for(|told| *told))
            .await
            .expect("the request is told")
            .expect("the server lives");
    }

    fn a_round(epoch: u64) -> AppNotification {
        AppNotification::CatchUpCompleted {
            topic: crate::topic::TopicId::from_id([7; 32]),
            epoch: EpochIndex::new(epoch),
            asked: 0,
            answered: 0,
        }
    }

    // After `subscribe` and after `watch_status` the node only writes.
    // What the application sends is read and dropped, whatever it is and
    // however much, and the stream goes on.
    #[tokio::test(start_paused = true)]
    async fn what_is_sent_on_a_stream_is_ignored_and_the_stream_goes_on() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let much = vec![b'x'; 300_000];
        let noise: [&[u8]; 5] = [
            b"{\"cmd\":\"hello\",\"id\":1}\n",
            b"[]\n",
            b"\n",
            b"a line without its end",
            &much,
        ];

        let mut subscriber = connect(&shared);
        subscriber.send(r#"{"cmd":"subscribe"}"#).await;
        subscriber.reply::<Subscribed>().await.expect("subscribed");
        for (cursor, sent) in (1u64..).zip(noise) {
            let _ = subscriber.out.write_all(sent).await;
            shared.hub.notify(a_round(cursor));
            let line = subscriber.line().await.expect("the stream goes on");
            assert_eq!(
                decode_event(&line),
                Ok(render(cursor, &a_round(cursor))),
                "after {} bytes were sent",
                sent.len()
            );
        }
        assert!(subscriber.is_open_and_quiet().await);

        let mut watcher = connect(&shared);
        watcher.send(r#"{"cmd":"watch_status"}"#).await;
        watcher.reply::<Ack>().await.expect("watching");
        assert_eq!(watcher.status().await.horizon_height, None);
        for (height, sent) in (1u64..).zip(noise) {
            let _ = watcher.out.write_all(sent).await;
            node.events().push(Event::ChainStatus(healthy_at(height)));
            assert_eq!(watcher.status().await.horizon_height, Some(height));
        }
        assert!(watcher.is_open_and_quiet().await);
    }

    fn healthy_at(height: u64) -> ChainStatus {
        ChainStatus::Healthy {
            horizon: crate::chain::BlockRef {
                height,
                slot: crate::chain::Slot(10 * height),
                hash: [9; 32],
            },
        }
    }

    // A node that accepts messages all the time reports another status
    // after each. Its watchers are shown a status all the same, and none
    // that is older than the settling time.
    #[tokio::test(start_paused = true)]
    async fn a_status_that_never_stops_changing_is_shown_within_the_settling_time() {
        const GAP: Duration = Duration::from_millis(10);
        const CHANGES: u64 = 500;
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"watch_status"}"#).await;
        peer.reply::<Ack>().await.expect("watching");
        assert_eq!(peer.status().await.horizon_height, None);

        // The change to height `n` is told `n - 1` gaps from now.
        let began = Instant::now();
        let events = node.events();
        let changing = tokio::spawn(async move {
            for height in 1..=CHANGES {
                events.push(Event::ChainStatus(healthy_at(height)));
                tokio::time::sleep(GAP).await;
            }
        });
        let told_at = |height: u64| GAP * u32::try_from(height - 1).expect("a few hundred");

        let mut shown = 0u64;
        let mut late: Option<Peer> = None;
        let mut statuses = 0u32;
        while shown < CHANGES {
            let status = tokio::time::timeout(2 * STATUS_COALESCE, peer.status())
                .await
                .expect("a status while the changes go on");
            let height = status.horizon_height.expect("a height");
            assert!(height > shown, "{height} after {shown}");
            // The first change that is not shown yet was told less than
            // the settling time ago.
            let now = began.elapsed();
            assert!(
                height == CHANGES || now < told_at(height + 1) + STATUS_COALESCE + GAP,
                "at {now:?} the status of height {height} is shown"
            );
            shown = height;
            statuses += 1;

            // A watcher that comes while the changes go on is shown its
            // first status as soon as the others.
            if late.is_none() && now > Duration::from_secs(1) {
                let mut comer = connect(&shared);
                comer.send(r#"{"cmd":"watch_status"}"#).await;
                comer.reply::<Ack>().await.expect("watching");
                let came = Instant::now();
                let first = tokio::time::timeout(2 * STATUS_COALESCE, comer.status())
                    .await
                    .expect("a first status while the changes go on");
                assert!(came.elapsed() <= STATUS_COALESCE, "{:?}", came.elapsed());
                assert!(first.horizon_height.expect("a height") >= shown);
                late = Some(comer);
            }
        }
        changing.await.expect("the changes were told");
        assert!(late.is_some(), "the changes ended within a second");
        // Changes ten milliseconds apart are shown some at a time, and
        // not one by one.
        assert!(
            (100..CHANGES).contains(&u64::from(statuses)),
            "{statuses} statuses for {CHANGES} changes"
        );
    }

    // Three changes inside one settling time are shown together when the
    // time that began with the first has passed, not when the last has
    // settled.
    #[tokio::test(start_paused = true)]
    async fn changes_are_shown_when_the_first_of_them_has_settled() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"watch_status"}"#).await;
        peer.reply::<Ack>().await.expect("watching");
        peer.status().await;

        let told = Instant::now();
        for height in 1..=3 {
            node.events().push(Event::ChainStatus(healthy_at(height)));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(peer.status().await.horizon_height, Some(3));
        // The reading began 30 ms after the first change; the status was
        // written 25 ms after it.
        assert_eq!(told.elapsed(), Duration::from_millis(30));
        assert!(peer.is_open_and_quiet().await);
    }

    #[tokio::test(start_paused = true)]
    async fn the_status_is_watched_through_one_receiver_that_is_given_up_with_the_last_watcher() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let runs = |shared: &Shared| *shared.pump_runs.lock().expect("not poisoned");
        assert!(!runs(&shared));

        let mut first = connect(&shared);
        first.send(r#"{"cmd":"watch_status"}"#).await;
        first.reply::<Ack>().await.expect("watching");
        let status = first.status().await;
        assert_eq!(status.phase, PhaseView::Idle);
        assert_eq!(status.chain, None);
        let mut second = connect(&shared);
        second.send(r#"{"cmd":"watch_status","id":2}"#).await;
        second.reply::<Ack>().await.expect("watching");
        assert_eq!(second.status().await, status);
        assert!(runs(&shared));
        assert_eq!(shared.watched.receiver_count(), 2);

        // Nothing changes: nothing is written, however long it lasts.
        let quiet = tokio::time::timeout(Duration::from_secs(60), first.lines.next(1 << 20));
        assert!(
            quiet.await.is_err(),
            "a status that did not change was shown"
        );

        // One watcher leaves; the other is still shown what changes.
        drop(first);
        tokio::time::sleep(2 * SHELL_STATUS_TICK).await;
        assert!(runs(&shared));
        node.events()
            .push(Event::ChainStatus(ChainStatus::DeepRollback { height: 4 }));
        assert_eq!(second.status().await.chain, Some(ChainView::DeepRollback));

        // The last one leaves: the task ends and keeps no status.
        drop(second);
        tokio::time::sleep(2 * SHELL_STATUS_TICK).await;
        assert!(!runs(&shared));
        assert_eq!(shared.watched.receiver_count(), 0);
        assert_eq!(*shared.watched.borrow(), None);

        // And a watcher that comes later is shown the status of then.
        let mut third = connect(&shared);
        third.send(r#"{"cmd":"watch_status"}"#).await;
        third.reply::<Ack>().await.expect("watching");
        assert_eq!(third.status().await.chain, Some(ChainView::DeepRollback));
        assert!(runs(&shared));
    }

    // Within one poll the chain reader says that it is well and then what
    // it found. A watcher is shown the second and never the first.
    #[tokio::test(start_paused = true)]
    async fn a_status_that_is_followed_at_once_by_another_is_not_shown() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"watch_status"}"#).await;
        peer.reply::<Ack>().await.expect("watching");
        assert_eq!(peer.status().await.chain, None);

        let healthy = ChainStatus::Healthy {
            horizon: crate::chain::BlockRef {
                height: 9,
                slot: crate::chain::Slot(90),
                hash: [9; 32],
            },
        };
        let trouble = ChainStatus::Unavailable {
            reason: "no answer".to_owned(),
        };
        let told = Instant::now();
        node.events().push(Event::ChainStatus(healthy.clone()));
        node.events().push(Event::ChainStatus(trouble.clone()));
        let status = peer.status().await;
        assert_eq!(status.chain, Some(ChainView::Unavailable));
        assert_eq!(told.elapsed(), STATUS_COALESCE);

        // A watcher that comes inside that time is shown nothing before
        // it has passed either.
        node.events().push(Event::ChainStatus(healthy));
        tokio::time::sleep(STATUS_COALESCE / 5).await;
        let mut late = connect(&shared);
        late.send(r#"{"cmd":"watch_status"}"#).await;
        late.reply::<Ack>().await.expect("watching");
        node.events().push(Event::ChainStatus(trouble));
        assert_eq!(late.status().await.chain, Some(ChainView::Unavailable));
        // The first watcher saw no change at all: the status it is shown
        // is the one it has.
        let quiet = tokio::time::timeout(Duration::from_secs(60), peer.lines.next(1 << 20));
        assert!(quiet.await.is_err(), "the status in between was shown");
    }

    // A watcher that comes at the moment the node's status changes wakes
    // the task as the change does. Whichever of the two the task takes
    // up first, the change is shown when it has settled and not before.
    #[tokio::test(start_paused = true)]
    async fn a_change_at_the_moment_a_watcher_comes_settles_before_it_is_shown() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut peer = connect(&shared);
        peer.send(r#"{"cmd":"watch_status"}"#).await;
        peer.reply::<Ack>().await.expect("watching");
        assert_eq!(peer.status().await.chain, None);

        for height in 1..=32 {
            let told = Instant::now();
            node.events().push(Event::ChainStatus(ChainStatus::Healthy {
                horizon: crate::chain::BlockRef {
                    height,
                    slot: crate::chain::Slot(10 * height),
                    hash: [9; 32],
                },
            }));
            shared.newcomer.notify_one();
            let status = peer.status().await;
            assert_eq!(status.horizon_height, Some(height));
            assert_eq!(
                told.elapsed(),
                STATUS_COALESCE,
                "the change at height {height}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_streams_end_when_the_server_stops() {
        let node = idle_node().await;
        let shared = shared(&node, None);
        let mut watcher = connect(&shared);
        watcher.send(r#"{"cmd":"watch_status"}"#).await;
        watcher.reply::<Ack>().await.expect("watching");
        watcher.status().await;
        let mut subscriber = connect(&shared);
        subscriber.send(r#"{"cmd":"subscribe"}"#).await;
        subscriber.reply::<Subscribed>().await.expect("subscribed");

        shared.stop.send_replace(true);
        assert_eq!(watcher.line().await, None);
        assert_eq!(subscriber.line().await, None);
    }

    // A socket file is created with the mode the process's mask leaves,
    // and narrowed after. Whoever connected in between is closed
    // unserved, all of them, before the first connection is taken.
    #[cfg(unix)]
    #[test]
    fn connections_made_before_the_socket_was_the_owners_alone_are_closed_unserved() {
        use std::io::Read;
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("early.sock");
        let listener = UnixListener::bind(&path).expect("bound");
        listener.set_nonblocking(true).expect("set");
        let wait = Some(Duration::from_secs(20));
        let closed = |early: &mut UnixStream| {
            early.set_read_timeout(wait).expect("set");
            // The end, or the reset of a connection that was never
            // accepted by anyone who read it; not a wait.
            match early.read(&mut [0u8; 8]) {
                Ok(read) => read == 0,
                Err(error) => !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ),
            }
        };

        // None waits: nothing to do.
        close_early_connections(&listener, 0).expect("none waits");

        let mut early: Vec<UnixStream> = (0..40)
            .map(|_| UnixStream::connect(&path).expect("queued"))
            .collect();
        close_early_connections(&listener, 1 << 20).expect("all of them closed");
        for (at, early) in early.iter_mut().enumerate() {
            assert!(closed(early), "connection {at} was left waiting");
        }
        let none = listener.accept().expect_err("none waits");
        assert_eq!(none.kind(), io::ErrorKind::WouldBlock);

        // More than are closed before the socket is given up: an error,
        // and no socket that is served with one of them still waiting.
        let _more: Vec<UnixStream> = (0..5)
            .map(|_| UnixStream::connect(&path).expect("queued"))
            .collect();
        close_early_connections(&listener, 3).expect_err("more than three");
        close_early_connections(&listener, 5).expect("the rest");
    }
}
