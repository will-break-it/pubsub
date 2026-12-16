//! What runs a node of the reference implementation as a process, beside
//! the node itself.
//!
//! [`start`] assembles a node from its configuration, in the order of
//! DESIGN 15.3: the keys, the data directory and the check that no other
//! node runs on it, the chain source, the transport, the hub, the node,
//! and the local interface. It returns a [`RunningNode`] as soon as the
//! local interface answers, which is before the node takes any part: the
//! chain's clock anchor is read after that, again every poll interval
//! until it is had, and only then are the slot ticker and the chain
//! follower started. Until the anchor is read the status's phase is
//! `starting`; a chain that cannot be read keeps the node up and out of
//! the protocol, never stops it (CIP l.645). A node that freezes and kept
//! the chain's clock is the exception: its slot ticker starts at once on
//! the kept clock, so that it can freeze on a kept epoch while the anchor
//! cannot be read (ADR 0066).
//!
//! [`RunningNode::wait`] resolves with the first reason to stop: a signal,
//! the end of standard input (when asked for), a `shutdown` request on
//! the local interface, or an event loop that ended by itself.
//! [`RunningNode::shutdown`] then stops the interface and shuts the node
//! down, which sends `Terminated` on every link it holds (CIP l.371) and
//! lets the transport write what waits.
//!
//! Two other parts are here: [`NotificationHub`], where the node's
//! notifications wait for the applications that read them, and
//! [`signals`].
//!
//! No [`RuntimeError`] repeats a value of the configuration file: a path,
//! an address or a name. The setting is named instead, as the
//! configuration's own refusals name it (ADR 0060).

pub mod epoch_store;
pub mod hub;
pub mod lock;
pub mod signals;

pub use hub::{NotificationHub, DEFAULT_RING_BYTES};

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "indexer")]
use crate::chain::CrossChecked;
use crate::chain::{
    follower_loop, AddressBook, ChainError, ChainSource, CipRules, ClockAnchor, DeploymentConfig,
    DevnetChain, Durability, FollowerConfig, FollowerCore, Slot,
};
use crate::config::{ChainSection, ControlAddr, DevnetClockKind, NodeConfig};
use crate::control::{
    ClientError, ControlClient, ControlError, ControlServer, ServerParts, ShellStatus,
    ShellStatusSource, TokenFileError,
};
use crate::crypto::keyfile::{self, KeyFileError};
#[cfg(feature = "indexer")]
use crate::epoch::DEFAULT_TICK_PERIOD;
use crate::epoch::{
    slot_ticker, ChainStatus, DegradedPolicy, EpochInputs, LedgerNonceSource, SlotClock,
    SystemClock, WallClock,
};
use crate::event::{Event, EventQueue};
use crate::network::tcp::{TcpConfig, TcpNetwork, TransportError};
use crate::network::TransportStats;
use crate::recovery::persist::{
    FilePersistence, NoPersistence, PersistError, RecoveryPersistence, RestoredRecovery,
};
use crate::recovery::{AppNotification, DeliveryRecord, NotificationSink, PersistenceMode};
use crate::state::EpochConfig;
use crate::strategies::config::{CipStrategyParams, NodeStrategies, StrategyConfigError};
use crate::strategies::fanout::ForwardToAll;
use crate::{
    CipProfile, DeploymentId, Ed25519Signer, Ed25519Verifier, Node, NodeError, NodeParts, PeerId,
    Signer,
};
use epoch_store::{EpochStore, KeepingEpochs, EPOCHS_DIR};

/// The directory of the data directory the recovery state is kept in.
pub const RECOVERY_DIR: &str = "recovery";

/// How long the check for a node already running on the data directory
/// waits for whatever answers at the socket to say what it is.
pub const INSTANCE_CHECK_DEADLINE: Duration = Duration::from_secs(2);

/// The least time the slot ticker waits between two readings of the
/// clock on a devnet, whose slots may be short.
pub const DEVNET_TICK_PERIOD: Duration = Duration::from_millis(20);

/// Why a node could not be started.
///
/// Each variant names the setting it is about and never its value
/// (ADR 0060): a path, an address or a name written in the file is not
/// repeated, since a secret may have been written there by mistake.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    /// A key file could not be read: `setting` names it, as
    /// `node.key_file` or `publisher[1].key_file`.
    #[error("{setting}: {reason}")]
    Key {
        /// The setting that names the file.
        setting: String,
        /// What went wrong, without the file's path.
        reason: String,
    },
    /// A node answers on the local interface of this data directory.
    #[error(
        "a node is already running on this data directory: its local interface \
         (`control.listen`) answered"
    )]
    AlreadyRunning,
    /// Another process holds the data directory's lock: a node runs on it,
    /// or one that stops is still writing its last state.
    #[error("a node is already running on this data directory: it holds the directory's lock")]
    DataDirInUse,
    /// Something listens at the local interface's socket and is not a node
    /// of this version. It is left as it is.
    #[error(
        "something listens at the local interface's socket (`control.listen`) that \
         is not a node of this version; it is not removed"
    )]
    ControlInUse,
    /// The directory the local interface's socket is created in lets
    /// group or other in, who could reach the socket before it is
    /// narrowed to its owner.
    #[error(
        "the directory of the local interface's socket (`control.listen`) grants \
         access to group or other (mode {mode:o}); restrict it to 0700"
    )]
    ControlDirectoryOpen {
        /// The directory's permission bits.
        mode: u32,
    },
    /// The data directory could not be created or used.
    #[error("node.data_dir: {what}: {source}")]
    DataDir {
        /// What was being done.
        what: &'static str,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// The local interface's socket, or its directory, could not be
    /// looked at or a leftover socket could not be removed.
    #[error("control.listen: {what}: {source}")]
    ControlSocket {
        /// What was being done.
        what: &'static str,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// The data directory lets group or other in.
    #[error("node.data_dir grants access to group or other (mode {mode:o}); restrict it to 0700")]
    DataDirOpen {
        /// The directory's permission bits.
        mode: u32,
    },
    /// The chain source could not be opened.
    #[error("[chain]: the chain source cannot be opened: {reason}")]
    Chain {
        /// What the source said, without a path.
        reason: String,
    },
    /// The recovery state kept in the data directory could not be opened
    /// (`recovery.persistence`).
    #[error("node.data_dir: the recovery state cannot be opened: {reason}")]
    Persistence {
        /// What went wrong, without a path.
        reason: String,
    },
    /// `recovery.persistence` is off, and the data directory holds where
    /// the streams of an earlier run that kept its recovery state stood: a
    /// later run keeping it would number its next publication from there,
    /// at a position this run may have published at.
    #[error(
        "recovery.persistence: the node keeps no recovery state, and the data directory holds \
         where an earlier run's streams stood, which a later run keeping it would go on from \
         as if this run had published nothing; move recovery away to start without it"
    )]
    StaleRecovery,
    /// A pinned checkpoint is configured, and no epoch kept in the data
    /// directory is the pinned epoch with the pinned snapshot.
    #[error(
        "epoch.pinned_epoch: the data directory keeps no file of the pinned epoch whose \
         snapshot has the digest epoch.pinned_snapshot states; import one with \
         `run --import-snapshot`"
    )]
    PinnedEpochMissing,
    /// `run --import-snapshot` was given to a node whose policy does not
    /// freeze, which keeps no epochs.
    #[error(
        "--import-snapshot is taken only with epoch.degraded_policy = \"freeze\": no other \
         policy reads kept epochs"
    )]
    ImportWithoutFreeze,
    /// The file `run --import-snapshot` names could not be imported.
    #[error("--import-snapshot: {reason}")]
    Import {
        /// Why, without the file's path.
        reason: String,
    },
    /// The epochs kept in the data directory could not be read.
    #[error("node.data_dir: the kept epochs cannot be read ({kind})")]
    EpochStore {
        /// What the system said, by its kind.
        kind: io::ErrorKind,
    },
    /// The indexer client could not be made.
    #[cfg(feature = "indexer")]
    #[error("[chain]: {0}")]
    Indexer(#[from] crate::chain::KoiosConfigError),
    /// The environment variable the key names is not set, or is not text.
    #[error("{0} names an environment variable that is not set, or not text")]
    TokenEnv(&'static str),
    /// What the configuration asks for is not built in this version.
    #[error("{0}")]
    Unsupported(&'static str),
    /// The transport could not listen.
    #[error("transport.listen: {0}")]
    Transport(String),
    /// The link strategies could not be built from the profile.
    #[error("[profile]: {0}")]
    Strategy(#[from] StrategyConfigError),
    /// The node could not be built from its parts.
    #[error(transparent)]
    Node(#[from] NodeError),
    /// The local interface could not be opened.
    #[error(transparent)]
    Control(#[from] ControlError),
}

impl RuntimeError {
    /// The process's exit code for this error: 2 for what the operator
    /// has to change in a file (the configuration, a key file), 1 for
    /// everything else.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Key { .. }
            | Self::ControlDirectoryOpen { .. }
            | Self::DataDirOpen { .. }
            | Self::TokenEnv(_)
            | Self::StaleRecovery
            | Self::PinnedEpochMissing
            | Self::ImportWithoutFreeze
            | Self::Import { .. }
            | Self::Unsupported(_)
            | Self::Strategy(_) => crate::cli::EXIT_USAGE,
            // What the configuration points the local interface at cannot
            // be used: the token file, or a kind of address this platform
            // has not.
            Self::Control(
                ControlError::Token(
                    TokenFileError::Io { .. }
                    | TokenFileError::Permissions { .. }
                    | TokenFileError::SecretKey
                    | TokenFileError::NotAToken,
                )
                | ControlError::NoTokenFile
                | ControlError::NoUnixSockets,
            ) => crate::cli::EXIT_USAGE,
            #[cfg(feature = "indexer")]
            Self::Indexer(_) => crate::cli::EXIT_USAGE,
            Self::AlreadyRunning
            | Self::DataDirInUse
            | Self::ControlInUse
            | Self::DataDir { .. }
            | Self::ControlSocket { .. }
            | Self::Chain { .. }
            | Self::Persistence { .. }
            | Self::EpochStore { .. }
            | Self::Transport(_)
            | Self::Node(_)
            | Self::Control(_) => crate::cli::EXIT_FAILURE,
        }
    }
}

impl RuntimeError {
    /// The refusal of the key file `setting` names, without its path.
    #[must_use]
    pub fn key(setting: &str, error: &KeyFileError) -> Self {
        Self::Key {
            setting: setting.to_owned(),
            reason: describe_key_error(error),
        }
    }

    /// The refusal of a chain source, without a path.
    #[must_use]
    pub fn chain(error: &ChainError) -> Self {
        Self::Chain {
            reason: describe_chain_error(error),
        }
    }

    /// The refusal of the recovery state, without a path.
    #[must_use]
    pub fn persistence(error: &PersistError) -> Self {
        let reason = match error {
            PersistError::Io(source) => {
                format!("its files cannot be read or written ({})", source.kind())
            }
            PersistError::Corrupt { file } => {
                format!("recovery/{file} is not what the node wrote there; move it away to start without it")
            }
            other @ (PersistError::WrongDeployment | PersistError::NotEncodable) => {
                other.to_string()
            }
        };
        Self::Persistence { reason }
    }

    /// The refusal of the transport, without its address.
    #[must_use]
    pub fn transport(error: &TransportError) -> Self {
        Self::Transport(describe_transport_error(error))
    }
}

/// What went wrong with a key file, without its path.
pub(crate) fn describe_key_error(error: &KeyFileError) -> String {
    match error {
        KeyFileError::Io { source, .. } => {
            format!("the key file cannot be read ({})", source.kind())
        }
        KeyFileError::Exists { .. } => "the key file already exists".to_owned(),
        KeyFileError::Permissions { mode, .. } => format!(
            "the key file is readable by group or other (mode {mode:o}); restrict it to 0600"
        ),
        KeyFileError::Encoding { source, .. } => {
            format!("the key file does not hold a secret key: {source}")
        }
        KeyFileError::Tagged { source, .. } => {
            format!("the key file does not hold a secret key this node reads: {source}")
        }
        KeyFileError::Text { source, .. } => {
            format!("the key file does not hold a key: {source}")
        }
    }
}

/// What went wrong with the chain source, without a path.
pub(crate) fn describe_chain_error(error: &ChainError) -> String {
    match error {
        // The message of an error of the devnet's files names the file,
        // and so may a source's word that its data is not what it should
        // be: only the kind of trouble is said.
        ChainError::Io(source) => format!("its files cannot be read ({})", source.kind()),
        ChainError::Malformed(_) => "what it holds is not a chain this version reads".to_owned(),
        ChainError::Unavailable(_) => "it does not answer".to_owned(),
        other @ (ChainError::DeepRollback { .. } | ChainError::RangeTooLarge { .. }) => {
            other.to_string()
        }
    }
}

/// What went wrong with the transport, without the address.
fn describe_transport_error(error: &TransportError) -> String {
    match error {
        TransportError::Bind { source, .. } => {
            format!("cannot listen there ({})", source.kind())
        }
        other @ TransportError::UnsupportedIdentity => other.to_string(),
    }
}

/// Why a running node stopped, or is to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// `SIGINT` or `SIGTERM`.
    Signal,
    /// Standard input ended, and the node was asked to stop on that.
    StdinClosed,
    /// A `shutdown` request on the local interface.
    ControlRequest,
    /// The node's event loop ended by itself. No `Terminated` notice can
    /// be sent: the loop that would send them is gone.
    EventLoopStopped,
    /// The deployment's parameters, as the chain reader found them, are
    /// not ones the node takes part under
    /// ([`RunningNode::refusal`]): the operator runs it on another
    /// deployment or another network.
    DeploymentRefused,
}

impl StopReason {
    /// The process's exit code after the node stopped for this reason.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Signal | Self::StdinClosed | Self::ControlRequest => crate::cli::EXIT_OK,
            Self::EventLoopStopped => crate::cli::EXIT_FAILURE,
            Self::DeploymentRefused => crate::cli::EXIT_USAGE,
        }
    }
}

/// What a caller of [`start_with`] puts in place of what the runtime
/// would build itself.
#[derive(Default)]
pub struct StartParts {
    /// The chain and clock, in place of those `[chain]` names. The rest
    /// of `[chain]`, the poll interval, is used.
    pub chain: Option<ChainParts>,
    /// A sink told every notification the hub is told, after the hub, on
    /// the node's event loop: it must not wait. A test watches the node
    /// with it.
    pub also_notify: Option<Arc<dyn NotificationSink>>,
    /// Whether the process's SIGINT and SIGTERM are taken over, as
    /// [`start`] does. Without, no signal is a reason to stop and the
    /// signals keep their default action.
    pub take_signals: bool,
    /// An epoch file to put beside the epochs the node keeps before it
    /// reads them (`run --import-snapshot`), under the policy that
    /// freezes.
    pub import_snapshot: Option<std::path::PathBuf>,
}

/// The chain a node reads, and the clock it reads the slot from.
pub struct ChainParts {
    /// Where the node reads the chain.
    pub source: Box<dyn ChainSource>,
    /// The clock the node reads the slot from.
    pub wall: Arc<dyn WallClock>,
    /// The least time between two readings of that clock.
    pub tick_period: Duration,
    /// Where the ledger epoch nonces are read, for a deployment whose
    /// beacon is the ledger's: the indexer, or both of two. `None` for a
    /// devnet, which has no ledger epochs.
    pub nonces: Option<Box<dyn LedgerNonceSource>>,
}

/// A node that runs: the node, its transport and its local interface.
pub struct RunningNode {
    node: Node,
    server: ControlServer,
    network: Arc<TcpNetwork>,
    listen: SocketAddr,
    control: ControlAddr,
    starting: Arc<AtomicBool>,
    terminate: signals::Terminate,
    /// Why the chain reader refused the deployment, once it did.
    refused: tokio::sync::watch::Receiver<Option<String>>,
    /// The data directory's lock, released once the node has stopped.
    lock: lock::DataDirLock,
}

impl RunningNode {
    /// The node.
    #[must_use]
    pub fn node(&self) -> &Node {
        &self.node
    }

    /// Where the local interface listens: the socket's path, or the
    /// address with the port the system chose.
    #[must_use]
    pub fn control_addr(&self) -> &ControlAddr {
        &self.control
    }

    /// Where the transport listens, with the port the system chose.
    #[must_use]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen
    }

    /// The peers the transport holds a session with.
    #[must_use]
    pub fn connected_peers(&self) -> BTreeSet<PeerId> {
        self.network.connected_peers()
    }

    /// What the transport has counted.
    #[must_use]
    pub fn transport_stats(&self) -> TransportStats {
        self.network.stats()
    }

    /// Whether the node still waits for the chain's clock anchor.
    #[must_use]
    pub fn is_starting(&self) -> bool {
        self.starting.load(Ordering::Acquire)
    }

    /// The one line `run` writes to standard output once both listeners
    /// are bound (appendix E, E8): the node's identifier and the two
    /// addresses, as one JSON object.
    #[must_use]
    pub fn startup_line(&self) -> String {
        let node_id = self
            .node
            .id()
            .as_public_key()
            .ed25519_bytes()
            .map(hex::encode)
            .unwrap_or_default();
        serde_json::json!({
            "node_id": node_id,
            "control": self.control.to_string(),
            "listen": self.listen.to_string(),
        })
        .to_string()
    }

    /// Resolves with the first reason to stop. Stops nothing.
    ///
    /// With `exit_on_stdin_eof`, the end of standard input is one.
    pub async fn wait(&mut self, exit_on_stdin_eof: bool) -> StopReason {
        let stdin = async {
            if exit_on_stdin_eof {
                signals::stdin_closed().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        // A signal first: of two reasons at once, the operator's.
        tokio::select! {
            biased;
            () = self.terminate.recv() => StopReason::Signal,
            () = stdin => StopReason::StdinClosed,
            () = self.server.shutdown_requested() => StopReason::ControlRequest,
            () = self.node.stopped() => StopReason::EventLoopStopped,
            () = refused(&mut self.refused) => StopReason::DeploymentRefused,
        }
    }

    /// Why the chain reader refused the deployment, if it did
    /// ([`StopReason::DeploymentRefused`]). The reason names no path and
    /// no value of the configuration.
    #[must_use]
    pub fn refusal(&self) -> Option<String> {
        self.refused.borrow().clone()
    }

    /// Stops the node: the local interface accepts nothing more and
    /// closes its connections and its socket, then the node sends
    /// `Terminated` on every link it holds and the transport writes what
    /// waits on its sessions and closes them. A node whose event loop
    /// ended sends no notice.
    pub async fn shutdown(self) {
        self.shutdown_unless_signalled().await;
    }

    /// As [`shutdown`](Self::shutdown), unless a signal comes while it
    /// runs: then it gives up at once, and returns `false`. A second
    /// signal is the operator's word that the graceful way takes too
    /// long. Given up, the node may still be writing, and its data
    /// directory stays locked until the process ends: no node starts on
    /// it in this process.
    pub async fn shutdown_unless_signalled(self) -> bool {
        let Self {
            node,
            server,
            network,
            mut terminate,
            lock,
            ..
        } = self;
        let graceful = async {
            server.stop().await;
            node.shutdown().await;
        };
        let done = tokio::select! {
            () = graceful => true,
            () = terminate.recv() => false,
        };
        drop(network);
        if done {
            // The node's last state is written: another may have the
            // directory.
            drop(lock);
        } else {
            // Given up half-way, the node may still be writing: the lock
            // goes when the process ends.
            std::mem::forget(lock);
        }
        done
    }
}

/// Tells two sinks every notification, in order.
struct Tee(Arc<NotificationHub>, Arc<dyn NotificationSink>);

impl NotificationSink for Tee {
    fn notify(&self, notification: AppNotification) {
        self.0.notify(notification.clone());
        self.1.notify(notification);
    }
}

/// What the local interface is told of the process, at every status.
struct Shell {
    starting: Arc<AtomicBool>,
    listen: SocketAddr,
    network: Arc<TcpNetwork>,
    persistence_degraded: Arc<AtomicBool>,
}

impl ShellStatusSource for Shell {
    fn shell_status(&self) -> ShellStatus {
        ShellStatus {
            starting: self.starting.load(Ordering::Acquire),
            listen: Some(self.listen),
            connected_peers: self.network.connected_peers(),
            persistence_degraded: self.persistence_degraded.load(Ordering::Acquire),
        }
    }
}

/// Starts a node from its configuration (DESIGN 15.3), reading the chain
/// `[chain]` names.
///
/// The process's SIGINT and SIGTERM are taken over first, for good: they
/// are the node's from then on, a reason to stop that [`RunningNode::wait`]
/// returns.
pub async fn start(config: NodeConfig) -> Result<RunningNode, RuntimeError> {
    start_with(
        config,
        StartParts {
            take_signals: true,
            ..StartParts::default()
        },
    )
    .await
}

/// The chain source and clock `[chain]` names.
fn chain_parts(config: &NodeConfig) -> Result<ChainParts, RuntimeError> {
    match &config.chain {
        ChainSection::Devnet { dir, clock, .. } => {
            // With the chain-log clock the time is the log's: it passes when
            // a record with a later slot is appended, by `devnet tick` or a
            // test, and the node never appends a tick of its own.
            let wall: Arc<dyn WallClock> = match clock {
                DevnetClockKind::System => Arc::new(SystemClock),
                DevnetClockKind::ChainLog => Arc::new(
                    crate::devnet::LogClock::open(dir)
                        .map_err(|error| RuntimeError::chain(&error))?,
                ),
            };
            let source = DevnetChain::open(dir, Arc::clone(&wall), Durability::Sync)
                .map_err(|error| RuntimeError::chain(&error))?;
            Ok(ChainParts {
                source: Box::new(source),
                wall,
                tick_period: DEVNET_TICK_PERIOD,
                nonces: None,
            })
        }
        #[cfg(feature = "indexer")]
        ChainSection::Koios {
            url,
            secondary_url,
            token_env,
            secondary_token_env,
            ..
        } => {
            // Each indexer is sent its own token, if any: the first's is
            // never sent to the second, which another party may run.
            let client = |url: &String, (key, token_env): (&'static str, &Option<String>)| {
                let mut koios = crate::chain::KoiosConfig::new(
                    url.clone(),
                    config.deployment.network_magic.unwrap_or_default(),
                );
                if let Some(name) = token_env {
                    let token = std::env::var(name).map_err(|_| RuntimeError::TokenEnv(key))?;
                    koios.bearer_token = Some(token);
                }
                Ok::<_, RuntimeError>(crate::chain::KoiosClient::new(koios)?)
            };
            let first = client(url, ("chain.indexer_token_env", token_env))?;
            // A clone shares the genesis it read: one answers for the
            // chain, the other for the nonces.
            let (source, nonces): (Box<dyn ChainSource>, Box<dyn LedgerNonceSource>) =
                match secondary_url {
                    Some(secondary) => {
                        let second = client(
                            secondary,
                            ("chain.indexer_token_env_secondary", secondary_token_env),
                        )?;
                        (
                            Box::new(CrossChecked::new(first.clone(), second.clone())),
                            Box::new(CrossChecked::new(first, second)),
                        )
                    }
                    None => (Box::new(first.clone()), Box::new(first)),
                };
            Ok(ChainParts {
                source,
                wall: Arc::new(SystemClock),
                tick_period: DEFAULT_TICK_PERIOD,
                nonces: Some(nonces),
            })
        }
        #[cfg(not(feature = "indexer"))]
        ChainSection::Koios { .. } => Err(RuntimeError::Unsupported(
            "this build has no indexer support; rebuild with the `indexer` feature",
        )),
    }
}

/// As [`start`], with what `parts` holds in place of what the runtime
/// would build.
#[allow(clippy::too_many_lines)] // The steps of DESIGN 15.3, in order.
pub async fn start_with(
    config: NodeConfig,
    parts: StartParts,
) -> Result<RunningNode, RuntimeError> {
    // The signals are taken over first, if asked: from here a SIGINT or
    // SIGTERM is the node's to act on, also while it starts.
    let terminate = if parts.take_signals {
        signals::Terminate::install()
    } else {
        signals::Terminate::none()
    };
    // The start-up line names the socket by an absolute path; the bind
    // and the check use the path as configured, which may be shorter than
    // the system's limit where the absolute one is not.
    let shown = match &config.control.listen {
        ControlAddr::Unix(path) if path.is_relative() => {
            let here = std::env::current_dir().map_err(|source| RuntimeError::ControlSocket {
                what: "the working directory, which the path is relative to, cannot be read",
                source,
            })?;
            Some(ControlAddr::Unix(here.join(path)))
        }
        _ => None,
    };

    // 1. The node's key and the publishers' keys.
    let signer = read_key("node.key_file", &config.node.key_file)?;
    let mut local_signers: Vec<Arc<dyn Signer>> = Vec::with_capacity(config.publishers.len());
    for (place, path) in config.publishers.iter().enumerate() {
        let setting = format!("publisher[{}].key_file", place + 1);
        local_signers.push(
            keyfile::read_publisher_secret(path)
                .map_err(|error| RuntimeError::key(&setting, &error))?,
        );
    }
    let self_id = PeerId::new(signer.public_key());
    let signer = Arc::new(signer);

    // 2. The data directory, and the check that no node runs on it.
    prepare_data_dir(&config.node.data_dir)?;
    // The lock finds every node on the directory: one whose local
    // interface is on TCP, or on another socket, or one that stops and
    // has removed its socket but not yet written its last state. It is
    // taken before anything in the directory is touched, a socket the
    // check below finds stale among them, and held until the node has
    // stopped. The socket's check finds a node on another directory that
    // answers on the same socket.
    let lock = lock::DataDirLock::acquire(&config.node.data_dir).map_err(|error| match error {
        lock::LockError::Held => RuntimeError::DataDirInUse,
        lock::LockError::Io(source) => RuntimeError::DataDir {
            what: "its lock cannot be taken",
            source,
        },
    })?;
    if !lock.is_held() {
        tracing::warn!(
            target: "pubsub_node::runtime",
            event = "data_dir_unlocked",
            "the data directory cannot be locked here; run one node on it"
        );
    }
    check_single_instance(&config.control.listen).await?;

    // 3. The deployment.
    let deployment = DeploymentId::from_script_hash(config.deployment.parameter_script_hash);

    // 4. Recovery: a node on a network keeps no list of what it received
    // (appendix E, start-up step 4); its application is told through the
    // hub. What it keeps across a restart is in the data directory.
    let mut recovery = config.recovery.clone();
    recovery.delivery_record = DeliveryRecord::NotificationsOnly;
    let (persistence, restored): (Box<dyn RecoveryPersistence>, RestoredRecovery) =
        if recovery.persistence == PersistenceMode::Off {
            // A node that keeps nothing would leave an earlier run's
            // cursors behind as they stand: a later run that keeps them
            // would number its next publication from there, at a position
            // this run may have published at, and sign a second message
            // for it. The operator moves the state away, or keeps it.
            if holds_cursors(&config.node.data_dir.join(RECOVERY_DIR)) {
                return Err(RuntimeError::StaleRecovery);
            }
            (Box::new(NoPersistence), RestoredRecovery::default())
        } else {
            let dir = config.node.data_dir.join(RECOVERY_DIR);
            let (files, restored) = FilePersistence::open(&dir, deployment, Durability::Sync)
                .map_err(|error| RuntimeError::persistence(&error))?;
            (Box::new(files), restored)
        };

    // 4b. Under the policy that freezes, the epochs kept from the chain:
    // the node keeps each it installs from there, and starts from the
    // greatest it kept, or from the pinned one (ADR 0066).
    let freezes = config.epoch.degraded_policy == DegradedPolicy::Freeze;
    if !freezes && parts.import_snapshot.is_some() {
        return Err(RuntimeError::ImportWithoutFreeze);
    }
    let (persistence, kept): (Box<dyn RecoveryPersistence>, Option<KeptEpochs>) = if freezes {
        let store = EpochStore::open(&config.node.data_dir.join(EPOCHS_DIR), Durability::Sync)
            .map_err(|error| RuntimeError::EpochStore { kind: error.kind() })?
            .pinned(config.epoch.pin.map(|pin| (pin.epoch, pin.snapshot)));
        if let Some(path) = &parts.import_snapshot {
            import_snapshot(&store, path, &deployment)?;
        }
        let kept = kept_epochs(&store, &config.epoch, &deployment)?;
        (
            Box::new(KeepingEpochs::new(persistence, store.clone())),
            Some(KeptEpochs { store, base: kept }),
        )
    } else {
        (persistence, None)
    };

    // 5. The chain source and the clock.
    let chain = match parts.chain {
        Some(chain) => chain,
        None => chain_parts(&config)?,
    };
    let poll_interval = match &config.chain {
        ChainSection::Devnet { poll_interval, .. } | ChainSection::Koios { poll_interval, .. } => {
            *poll_interval
        }
    };

    // 6. The address book and the transport. A session younger than the
    // chain's poll interval may be about to carry a link the node has not
    // recorded yet, and is not evicted (DESIGN 13.4; `deviations.md`,
    // W24-3).
    let book = AddressBook::default();
    let mut limits = config.transport.limits.clone();
    limits.eviction_min_age = poll_interval;
    let network = TcpNetwork::bind(
        TcpConfig {
            listen: config.transport.listen,
            allow_private_addresses: config.transport.allow_private_addresses,
            limits,
            jitter_seed: config.transport.jitter_seed,
        },
        deployment,
        signer.clone(),
        Arc::new(Ed25519Verifier),
        Arc::new(book.clone()),
    )
    .await
    .map_err(|error| RuntimeError::transport(&error))?;
    let listen = network.local_addr();

    // 7. The hub and the link strategies.
    let hub = Arc::new(NotificationHub::new(config.control.notification_buffer));
    let strategies = NodeStrategies::cip(CipStrategyParams {
        self_id: self_id.clone(),
        pick_count: config.profile.pick_count.get(),
        admission_budget: config.profile.admission_budget,
        selection_secret: signer.selection_secret(),
    })?;

    // 8. The node. It answers its network about its peers from here
    // (`Node::from_parts` attaches the session policy).
    let mut node = Node::from_parts(NodeParts {
        profile: CipProfile { deployment },
        self_id,
        network: Arc::clone(&network),
        signer,
        verifier: Arc::new(Ed25519Verifier),
        strategies,
        fanout_strategy: Arc::new(ForwardToAll),
        epoch: config.epoch,
        recovery,
        notifications: match parts.also_notify {
            None => hub.clone(),
            Some(also) => Arc::new(Tee(hub.clone(), also)),
        },
        population: config.profile.population,
        local_signers,
        scheme_verifiers: crate::crypto::built_scheme_verifiers(),
        persistence,
        restored,
    })
    .await?;

    // 8b. The epoch kept from the chain, the base of frozen epochs until
    // the chain gives one. It installs nothing: the node freezes on it
    // only once its hold has run out, at the clock's next slot.
    if let Some(base) = kept.as_ref().and_then(|kept| kept.base.clone()) {
        node.events().push(Event::LastChainEpoch(Box::new(base)));
    }

    // 9. The local interface. From here the node answers there, in phase
    // `starting`.
    let starting = Arc::new(AtomicBool::new(true));
    let shell = Arc::new(Shell {
        starting: Arc::clone(&starting),
        listen,
        network: Arc::clone(&network),
        persistence_degraded: node.persistence_flag(),
    });
    let server = ControlServer::bind(
        &config.control,
        ServerParts {
            node: node.handle(),
            hub,
            profile_digest: config.profile.digest(),
            shell,
        },
    )
    .await?;
    let control = shown.unwrap_or_else(|| server.local_addr().clone());

    // 10 and 11. The clock anchor, read until it is had, and then the
    // slot ticker and the chain follower. The node owns the task, which
    // ends with it.
    let follower = FollowerConfig {
        deployment: DeploymentConfig {
            parameter_script: config.deployment.parameter_script_hash,
            parameter_token: config.deployment.parameter_token.clone(),
            creation_guard: config.deployment.creation_guard,
        },
        confirmation_depth: config.profile.confirmation_depth,
        poll_interval,
        prepare_ahead: 1,
    };
    let anchored = Arc::clone(&starting);
    let (refusal, refused) = tokio::sync::watch::channel(None);
    // A node that freezes and kept the chain's clock reads the slot from
    // it at once, so that it can freeze while the chain is away; the chain
    // gives the same clock when it is back (ADR 0066).
    let kept_clock = kept
        .as_ref()
        .and_then(|kept| kept.store.clock())
        .and_then(|anchor| SlotClock::new(anchor).ok());
    let clock_store = kept.map(|kept| kept.store);
    node.spawn_producer(move |queue| async move {
        let ChainParts {
            source,
            wall,
            tick_period,
            nonces,
        } = chain;
        let early_ticker = kept_clock.map(|clock| {
            anchored.store(false, Ordering::Release);
            tokio::spawn(slot_ticker(
                queue.clone(),
                clock,
                Arc::clone(&wall),
                tick_period,
            ))
        });
        // The task ends with the node, and the ticker with it.
        let mut early_ticker = early_ticker.map(|ticker| AbortOnDrop(ticker.abort_handle()));
        // A node on a kept clock is told the chain is away while the
        // anchor cannot be read: it may freeze meanwhile.
        let away = early_ticker.as_ref().map(|_| &queue);
        let Some((source, clock, anchor)) = anchor(source, poll_interval, away).await else {
            // The kept clock goes on, if the node has one: the chain is
            // never read again, and the node stays frozen.
            if early_ticker.is_some() {
                std::future::pending::<()>().await;
            }
            return;
        };
        anchored.store(false, Ordering::Release);
        // The chain's clock is the one the node follows: a kept clock that
        // gives other slots than the chain's, as after a change to the
        // chain's slot length, is let go.
        if kept_clock.is_some_and(|kept| !same_slots(&kept, &anchor)) {
            early_ticker = None;
            tracing::warn!(
                target: "pubsub_node::runtime",
                event = "kept_clock_dropped",
                "the chain's clock gives other slots than the clock kept; \
                 the node follows the chain's"
            );
        }
        let ticking = early_ticker.is_some();
        if let Some(store) = clock_store {
            keep_clock(store, anchor).await;
        }
        let core = FollowerCore::new(follower, Arc::new(CipRules), nonces);
        // A reader that refused the deployment tells whoever waits on the
        // node, which stops it; the ticker goes on until then.
        let ticker = async {
            if !ticking {
                slot_ticker(queue.clone(), clock, Arc::clone(&wall), tick_period).await;
            }
        };
        let follow = async {
            if let Some(reason) =
                follower_loop(queue.clone(), core, source, clock, Arc::clone(&wall), book).await
            {
                refusal.send_replace(Some(reason));
            }
        };
        tokio::join!(ticker, follow);
        // The kept clock goes on after the reader, as the chain's own
        // ticker does: the node ends only with its task.
        if ticking {
            std::future::pending::<()>().await;
        }
    });

    Ok(RunningNode {
        node,
        server,
        network,
        listen,
        control,
        starting,
        terminate,
        refused,
        lock,
    })
}

/// What a node that freezes keeps of the chain: the store, and the epoch
/// it starts from, if it kept one.
struct KeptEpochs {
    store: EpochStore,
    base: Option<EpochInputs>,
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Puts the epoch file at `path` beside the kept epochs.
fn import_snapshot(
    store: &EpochStore,
    path: &Path,
    deployment: &DeploymentId,
) -> Result<(), RuntimeError> {
    let bytes = std::fs::read(path).map_err(|error| RuntimeError::Import {
        reason: format!("the file cannot be read ({})", error.kind()),
    })?;
    let (epoch, digest) =
        store
            .import(&bytes, deployment)
            .map_err(|error| RuntimeError::Import {
                reason: error.to_string(),
            })?;
    tracing::info!(
        target: "pubsub_node::runtime",
        event = "epoch_imported",
        %epoch,
        snapshot_digest = %hex::encode(digest),
        "an epoch is imported beside the kept ones"
    );
    Ok(())
}

/// The epoch a node that freezes starts from: the pinned one, which has
/// to be kept, or else the greatest kept.
fn kept_epochs(
    store: &EpochStore,
    epoch: &EpochConfig,
    deployment: &DeploymentId,
) -> Result<Option<EpochInputs>, RuntimeError> {
    let kept = store
        .load(deployment)
        .map_err(|error| RuntimeError::EpochStore { kind: error.kind() })?;
    match epoch.pin {
        Some(pin) => kept
            .into_iter()
            .find(|inputs| inputs.index == pin.epoch && inputs.snapshot.digest == pin.snapshot)
            .map(Some)
            .ok_or(RuntimeError::PinnedEpochMissing),
        None => Ok(kept.into_iter().next()),
    }
}

/// Whether `kept` gives every slot the time the chain's `anchor` gives it.
fn same_slots(kept: &SlotClock, anchor: &ClockAnchor) -> bool {
    let next = Slot(anchor.slot.0.saturating_add(1));
    kept.unix_ms_of(anchor.slot) == anchor.unix_ms
        && kept
            .unix_ms_of(next)
            .checked_sub(kept.unix_ms_of(anchor.slot))
            == Some(anchor.slot_length_ms)
}

/// Keeps the chain's clock for a restart while the chain is away. A
/// failure is said and the node goes on: it is a fallback.
async fn keep_clock(store: EpochStore, anchor: ClockAnchor) {
    let kept = tokio::task::spawn_blocking(move || store.keep_clock(anchor)).await;
    if let Ok(Err(error)) = kept {
        tracing::warn!(
            target: "pubsub_node::runtime",
            event = "clock_not_kept",
            error = %error.kind(),
            "the chain's clock could not be kept for a restart while the chain is away"
        );
    }
}

/// Waits until the chain reader refused the deployment; forever if it
/// never does, or if the sender went without a word.
async fn refused(watch: &mut tokio::sync::watch::Receiver<Option<String>>) {
    if watch.wait_for(Option::is_some).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Reads a secret key file; `setting` names it in a refusal.
fn read_key(setting: &str, path: &Path) -> Result<Ed25519Signer, RuntimeError> {
    keyfile::read_secret(path).map_err(|error| RuntimeError::key(setting, &error))
}

/// Creates the data directory with mode 0700 if it is not there, and
/// refuses one that grants anything to group or other.
fn prepare_data_dir(dir: &Path) -> Result<(), RuntimeError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|source| RuntimeError::DataDir {
            what: "cannot be created",
            source,
        })?;
    let metadata = std::fs::metadata(dir).map_err(|source| RuntimeError::DataDir {
        what: "cannot be read",
        source,
    })?;
    if !metadata.is_dir() {
        return Err(RuntimeError::DataDir {
            what: "is not a directory",
            source: io::Error::from(io::ErrorKind::InvalidInput),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(RuntimeError::DataDirOpen { mode });
        }
    }
    Ok(())
}

/// The check of appendix E, E9, before the local interface is bound: a
/// node that answers `hello` on the socket runs on this data directory; a
/// socket that refuses connections is what a killed node left, and is
/// removed. On TCP the bind itself finds a node that listens.
///
/// The directory of a Unix socket must let nobody in but its owner: the
/// server narrows the socket to its owner after it is created, and the
/// directory is what keeps others out until then (`analysis.md`, F352).
async fn check_single_instance(listen: &ControlAddr) -> Result<(), RuntimeError> {
    let ControlAddr::Unix(path) = listen else {
        return Ok(());
    };
    check_socket_directory(path)?;
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        // Nothing is there (or nothing that can be looked at, which the
        // bind will say).
        return Ok(());
    };
    if !is_socket(&metadata) {
        // A file that is not a socket is never removed; the bind refuses
        // it.
        return Ok(());
    }
    let probe = tokio::time::timeout(INSTANCE_CHECK_DEADLINE, async {
        let mut client = ControlClient::connect(listen, None).await?;
        client.hello().await
    })
    .await;
    match probe {
        Ok(Ok(_)) => Err(RuntimeError::AlreadyRunning),
        Ok(Err(ClientError::Io(error))) if error.kind() == io::ErrorKind::NotFound => {
            // It went between the look and the connection: nothing is
            // there.
            Ok(())
        }
        Ok(Err(ClientError::Io(error))) if error.kind() == io::ErrorKind::ConnectionRefused => {
            // Nobody listens: a leftover of a node that was killed. It is
            // removed only if it is still the file that was looked at; a
            // node that started meanwhile has made a new one. What is left
            // is the time between this look and the removal, which a node
            // started at the same moment would have to bind its socket in
            // (`deviations.md`, W28-4).
            if !same_file(path, &metadata) {
                return Err(RuntimeError::ControlInUse);
            }
            std::fs::remove_file(path).map_err(|source| RuntimeError::ControlSocket {
                what: "the leftover socket of an earlier node cannot be removed",
                source,
            })?;
            tracing::info!(
                target: "pubsub_node::runtime",
                event = "control_socket_removed",
                "the local interface's socket was left by a node that no longer runs; removed"
            );
            Ok(())
        }
        // It answered, and not as a node of this version does; or it took
        // the connection and said nothing.
        Ok(Err(_)) | Err(_) => Err(RuntimeError::ControlInUse),
    }
}

/// Whether `path` is still the file `seen` was read from.
#[cfg(unix)]
fn same_file(path: &Path, seen: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .is_ok_and(|now| now.dev() == seen.dev() && now.ino() == seen.ino())
}

#[cfg(not(unix))]
fn same_file(_: &Path, _: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn is_socket(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    metadata.file_type().is_socket()
}

#[cfg(not(unix))]
fn is_socket(_: &std::fs::Metadata) -> bool {
    false
}

/// Refuses a socket path whose directory grants anything to group or
/// other.
#[cfg(unix)]
fn check_socket_directory(path: &Path) -> Result<(), RuntimeError> {
    use std::os::unix::fs::PermissionsExt;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let metadata = std::fs::metadata(directory).map_err(|source| RuntimeError::ControlSocket {
        what: "the directory of the socket cannot be read",
        source,
    })?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(RuntimeError::ControlDirectoryOpen { mode });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_socket_directory(_: &Path) -> Result<(), RuntimeError> {
    Ok(())
}

/// Reads the chain's clock anchor, again every `interval` until it is
/// had, and returns the source with the clock. Logs the first failure
/// and the end of them; the node is in phase `starting` meanwhile.
///
/// `None` only if the read itself could not be run (its task panicked):
/// the node then never takes part, and says so.
///
/// `away`, if given, is told at the first failure that the chain is
/// unavailable, as the chain reader tells it once it follows.
async fn anchor(
    source: Box<dyn ChainSource>,
    interval: Duration,
    away: Option<&EventQueue>,
) -> Option<(Box<dyn ChainSource>, SlotClock, ClockAnchor)> {
    let mut source = source;
    let mut failures: u64 = 0;
    loop {
        let read = tokio::task::spawn_blocking(move || {
            let anchor = source.clock_anchor();
            (source, anchor)
        })
        .await;
        let Ok((returned, anchor)) = read else {
            tracing::error!(
                target: "pubsub_node::runtime",
                event = "chain_anchor_stopped",
                "the chain's clock could not be read and the reading stopped; \
                 the node takes no part"
            );
            return None;
        };
        source = returned;
        let fault = match anchor.map(|anchor| (SlotClock::new(anchor), anchor)) {
            Ok((Ok(clock), anchor)) => {
                tracing::info!(
                    target: "pubsub_node::runtime",
                    event = "chain_anchor_read",
                    failures,
                    "the chain's clock is read; the node follows the chain"
                );
                return Some((source, clock, anchor));
            }
            Ok((Err(error), _)) => error.to_string(),
            Err(error) => describe_chain_error(&error),
        };
        if failures == 0 {
            tracing::warn!(
                target: "pubsub_node::runtime",
                event = "chain_anchor_unavailable",
                reason = %fault,
                "the chain's clock cannot be read yet; the node waits and takes no part"
            );
            if let Some(queue) = away {
                queue.push(Event::ChainStatus(ChainStatus::Unavailable {
                    reason: fault,
                }));
            }
        }
        failures = failures.saturating_add(1);
        tokio::time::sleep(interval).await;
    }
}

/// Whether the recovery directory `dir` holds a publisher cursor: where a
/// stream the node published on stood. A directory that is not there, or
/// cannot be read, holds none the node could go on from.
fn holds_cursors(dir: &Path) -> bool {
    std::fs::read_dir(dir.join(crate::recovery::persist::PUBLISHER_DIR)).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".cursor"))
    })
}

#[cfg(test)]
mod tests {
    use super::{same_slots, ClockAnchor, Slot, SlotClock};

    // A kept clock is the chain's if it gives the chain's anchor slot the
    // chain's time and its slots the chain's length, whatever slot either
    // was anchored at.
    #[test]
    fn a_kept_clock_is_the_chains_only_if_it_gives_every_slot_the_same_time() {
        let anchor = |slot: u64, unix_ms: u64, slot_length_ms: u64| ClockAnchor {
            slot: Slot(slot),
            unix_ms,
            slot_length_ms,
        };
        let kept = SlotClock::new(anchor(10, 1_000_000, 100)).expect("a clock");
        assert!(same_slots(&kept, &anchor(10, 1_000_000, 100)));
        assert!(same_slots(&kept, &anchor(50, 1_004_000, 100)));
        assert!(!same_slots(&kept, &anchor(50, 1_004_001, 100)));
        assert!(!same_slots(&kept, &anchor(10, 1_000_000, 1_000)));
    }
}
