//! The configuration of a node of the reference implementation: one TOML
//! file, read once at start.
//!
//! A file is text from outside the program. It is read in two steps, and
//! nothing else in the crate reads one:
//!
//! 1. `raw` holds the structures the text is parsed into. Every table
//!    refuses a key it does not know, so a key that is misspelt, or that
//!    another version has, stops the node instead of being ignored.
//! 2. `validate` turns those into a [`NodeConfig`], whose values are
//!    typed and in range, with every relative path resolved against the
//!    directory of the file.
//!
//! A key the format knows is not always one the node acts on yet. The
//! limits of [`PendingTransportLimits`] and
//! [`TransportSection::jitter_seed`] are read, checked and kept, and the
//! transport of this tree has no field for them: stating one changes
//! nothing until it has.
//!
//! What the file cannot say: the epoch length, the registry scripts, the
//! beacon, the registration cutoff, the deposit and the node's topics are
//! read from the chain, and the bucket table and the payload limit are
//! constants of the software. None of them is a key here, so writing one
//! into a file is an unknown key and an error. The frame size of the
//! transport is a key, and cannot be stated below the longest message of
//! the protocol ([`MIN_FRAME_PAYLOAD`]): no file makes a node refuse what
//! its peers may send.
//!
//! What the file must say: the deployment's published profile
//! ([`ProfileSection`]), all ten values, with no default for any of them.
//! [`ProfileSection::digest`] is one value operators of a deployment can
//! compare.
//!
//! The file holds no secret. Keys are in files of their own, which the
//! file names; the indexer's token is in an environment variable, which
//! the file names; the token of a TCP control address is in a file, which
//! the file names. This module opens none of them.
//!
//! A file that is refused may hold one all the same: a key file or a
//! token file named as the configuration by mistake, or a token written
//! where a name belongs. So a refusal repeats no value of the file. Text
//! the parser does not read is refused with
//! [`ConfigError::Syntax`], which has the place and what was expected
//! there and nothing of what was found, a value out of its range with
//! the key and what the key takes, and a value stated twice with the
//! places it is stated at.

mod raw;
mod validate;

pub(crate) use validate::without_the_text;

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::chain::Hash28;
use crate::cip::lp::lp_into;
use crate::cip::message::MAX_ENCODED_LEN;
use crate::cip::tags::PROFILE_DIGEST_V1;
use crate::error::ConfigError;
use crate::network::TransportLimits;
use crate::recovery::{RecoveryConfig, MAX_RESPONSE_BYTES};
use crate::state::{EpochConfig, PopulationRange};
use crate::wire::MAX_FRAME_PAYLOAD;

/// The most bytes a configuration file may have. A longer file is refused
/// before it is parsed, and no more than this and one byte is read of it.
pub const MAX_CONFIG_BYTES: usize = 262_144;

/// The least confirmation depth a profile may state for a Cardano network,
/// in blocks.
pub const MIN_CARDANO_CONFIRMATION_DEPTH: u64 = 10;

/// The least frame size a file may state for the transport,
/// `transport.limits.max_frame_payload`: room for the longest response of
/// the recovery exchange, which is the longest message of the protocol,
/// with the bytes that frame its embedded messages.
///
/// A node whose frame limit is below a frame its peers send closes the
/// session of every honest peer that sends one, and forwards nothing of
/// that size. With this floor the limit refuses no valid frame, whatever
/// a file states.
pub const MIN_FRAME_PAYLOAD: usize = MAX_RESPONSE_BYTES + 1_024;

/// The floor is a frame size: at most the protocol's own, and room for
/// the longest published message in its envelope behind the type byte.
const _: () =
    assert!(MIN_FRAME_PAYLOAD <= MAX_FRAME_PAYLOAD && MIN_FRAME_PAYLOAD > 3 + MAX_ENCODED_LEN);

/// The longest time a setting in milliseconds may state: one day.
pub const MAX_SETTING_MS: u64 = 86_400_000;

/// The most `[[publisher]]` tables a file may have.
pub const MAX_PUBLISHERS: usize = 256;

/// The most worker threads a file may ask for.
pub const MAX_WORKER_THREADS: usize = 1_024;

/// The least and the most notifications the local interface may keep for
/// its subscribers.
pub const NOTIFICATION_BUFFER_RANGE: std::ops::RangeInclusive<usize> = 16..=1_048_576;

/// The greatest bias tolerance a profile may state, in bits: the length of
/// the epoch randomness.
pub const MAX_BEACON_BIAS_BITS: u16 = 256;

/// The configuration of one node, as [`load`] or [`parse`] made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// The node's key and its directory.
    pub node: NodeSection,
    /// Which deployment the node joins.
    pub deployment: DeploymentSection,
    /// Where the node reads the chain.
    pub chain: ChainSection,
    /// The settings of the epoch engine.
    pub epoch: EpochConfig,
    /// Where the node listens for its peers, and the bounds of that.
    pub transport: TransportSection,
    /// The deployment's published profile.
    pub profile: ProfileSection,
    /// The local interface.
    pub control: ControlSection,
    /// The secret key files of the publisher keys the node signs with
    /// beside its identity key, in the order of the file.
    pub publishers: Vec<PathBuf>,
    /// The settings of recovery. The list of received deliveries is off
    /// ([`DeliveryRecord::NotificationsOnly`](crate::DeliveryRecord::NotificationsOnly)):
    /// no key turns it on, since nothing bounds it.
    pub recovery: RecoveryConfig,
    /// What the node logs, and how.
    pub log: LogSection,
}

/// `[node]`: the node's key and its directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSection {
    /// The secret key file of the node's identity.
    pub key_file: PathBuf,
    /// The directory the node keeps its files in. Not the path of a
    /// secret key file, the node's or a publisher's.
    pub data_dir: PathBuf,
    /// How many threads run the node; the machine's parallelism if not
    /// stated. At most [`MAX_WORKER_THREADS`].
    pub worker_threads: Option<NonZeroUsize>,
}

/// `[deployment]`: which deployment the node joins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentSection {
    /// The script hash of the deployment's parameter output: the one value
    /// that says which deployment this is.
    pub parameter_script_hash: Hash28,
    /// The minting policy and the asset name (at most 32 bytes) of the
    /// token that marks the parameter output. Always stated for a Cardano
    /// network.
    pub parameter_token: Option<(Hash28, Vec<u8>)>,
    /// The network magic of the Cardano network: stated for one, and never
    /// for a devnet.
    pub network_magic: Option<u32>,
}

/// `[chain]`: where the node reads the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainSection {
    /// The file chain of a devnet.
    Devnet {
        /// The directory of the chain.
        dir: PathBuf,
        /// What tells the time of the devnet.
        clock: DevnetClockKind,
        /// How long the reader waits between two readings, a millisecond
        /// at the least.
        poll_interval: Duration,
    },
    /// A Cardano network, read from a Koios indexer.
    Koios {
        /// The indexer's address, as the reader's policy takes it:
        /// `https://`, or `http://` to a loopback address written out.
        url: String,
        /// The address of a second indexer whose answers must agree with
        /// the first's, under the same policy and another address than
        /// `url`: another scheme, host, port or path, whatever the letter
        /// case of the host and whether or not the scheme's own port is
        /// written.
        secondary_url: Option<String>,
        /// The name of the environment variable that holds the indexer's
        /// bearer token. The token itself is never in the file.
        token_env: Option<String>,
        /// How long the reader waits between two readings, a millisecond
        /// at the least.
        poll_interval: Duration,
    },
}

impl ChainSection {
    /// The source as the file names it: `devnet` or `koios`.
    #[must_use]
    pub const fn source_name(&self) -> &'static str {
        match self {
            Self::Devnet { .. } => "devnet",
            Self::Koios { .. } => "koios",
        }
    }

    /// Whether the chain is a Cardano network's, and not a devnet's.
    #[must_use]
    pub const fn is_cardano_network(&self) -> bool {
        matches!(self, Self::Koios { .. })
    }
}

/// What tells the time of a devnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum DevnetClockKind {
    /// The clock of the machine.
    System,
    /// The chain's log: time passes when a tick is appended to it.
    ChainLog,
}

/// `[transport]`: where the node listens for its peers, and the bounds of
/// that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportSection {
    /// The address to listen on. A port of 0 is one the operating system
    /// chooses.
    pub listen: SocketAddr,
    /// Whether peers may be dialled at loopback, link-local and private
    /// addresses. A devnet, whose nodes share a machine, sets it.
    pub allow_private_addresses: bool,
    /// The seed of the waits between two dials of one peer. Stated, the
    /// waits repeat from run to run; it is for tests.
    pub jitter_seed: Option<u64>,
    /// The bounds the transport has a field for: its defaults, with what
    /// `[transport.limits]` states in their place. The frame size is at
    /// least [`MIN_FRAME_PAYLOAD`].
    pub limits: TransportLimits,
    /// The bounds `[transport.limits]` states that the transport has no
    /// field for yet.
    pub pending: PendingTransportLimits,
}

/// How much of something is allowed at once and how fast the allowance
/// comes back: in the file, an array of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// What may be used at once.
    pub burst: u64,
    /// What comes back in a second.
    pub per_second: u64,
}

/// The settings of `[transport.limits]` that are read and checked, and
/// that the transport has no field for yet: the limits on how many
/// sessions there are, on what a session may send, and the keep-alive.
///
/// `None` is a setting the file does not state. Each is in its range, and
/// of two that are stated together `max_inbound_sessions` is at most
/// `max_sessions` and `ping_after` is below `dead_after`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingTransportLimits {
    /// The most sessions at once.
    pub max_sessions: Option<usize>,
    /// The most sessions at once that peers opened.
    pub max_inbound_sessions: Option<usize>,
    /// The most handshakes under way from one source address.
    pub max_pending_per_source: Option<usize>,
    /// The connections accepted from one source address.
    pub accept_rate_per_source: Option<Rate>,
    /// How long a session may be silent before it is pinged.
    pub ping_after: Option<Duration>,
    /// How long a session may be silent before it is closed.
    pub dead_after: Option<Duration>,
    /// How long a session without a link is kept.
    pub unlinked_grace: Option<Duration>,
    /// How often the sessions are looked over.
    pub maintenance_interval: Option<Duration>,
    /// How long a session has to last for a dial's backoff to start anew.
    pub stable_after: Option<Duration>,
    /// How long a peer that broke a rule is not dialled and not answered.
    pub violation_cooloff: Option<Duration>,
    /// How many commands may wait for the connection manager.
    pub command_queue: Option<usize>,
    /// The link messages a session may deliver.
    pub control_in: Option<Rate>,
    /// The published messages a session may deliver, in frames.
    pub data_in_frames: Option<Rate>,
    /// The published messages a session may deliver, in bytes.
    pub data_in_bytes: Option<Rate>,
    /// The recovery requests a session may deliver.
    pub recovery_request_in: Option<Rate>,
    /// The recovery responses a session may deliver, in frames.
    pub recovery_response_in_frames: Option<Rate>,
    /// The recovery responses a session may deliver, in bytes.
    pub recovery_response_in_bytes: Option<Rate>,
    /// The bytes of the recovery exchange a session may be sent.
    pub recovery_out_rate: Option<Rate>,
}

/// A fraction between zero and one, both included, in lowest terms.
///
/// In the file it is the text `n/d`: digits, a stroke, digits. It is never
/// a floating-point number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratio {
    numerator: u64,
    denominator: u64,
}

/// Why a text or a pair of numbers is not a [`Ratio`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RatioError {
    /// The text is not digits, a stroke and digits, or a number is too
    /// large.
    #[error("expected a fraction written as two whole numbers, such as \"1/5\"")]
    Form,
    /// The denominator is zero.
    #[error("the denominator is zero")]
    ZeroDenominator,
    /// The fraction is above one.
    #[error("the fraction is above 1")]
    AboveOne,
}

impl Ratio {
    /// The fraction `numerator / denominator`, reduced.
    pub fn new(numerator: u64, denominator: u64) -> Result<Self, RatioError> {
        if denominator == 0 {
            return Err(RatioError::ZeroDenominator);
        }
        if numerator > denominator {
            return Err(RatioError::AboveOne);
        }
        // The denominator is above zero, so the divisor is.
        let divisor = gcd(numerator, denominator);
        Ok(Self {
            numerator: numerator.checked_div(divisor).unwrap_or(numerator),
            denominator: denominator.checked_div(divisor).unwrap_or(denominator),
        })
    }

    /// The numerator, in lowest terms.
    #[must_use]
    pub const fn numerator(&self) -> u64 {
        self.numerator
    }

    /// The denominator, in lowest terms: 1 for zero.
    #[must_use]
    pub const fn denominator(&self) -> u64 {
        self.denominator
    }

    /// Whether the fraction is zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.numerator == 0
    }

    /// Whether the fraction is one.
    #[must_use]
    pub const fn is_one(&self) -> bool {
        self.numerator == self.denominator
    }
}

/// The greatest common divisor of `a` and `b`; `b` if `a` is zero.
const fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let rest = a % b;
        a = b;
        b = rest;
    }
    a
}

impl FromStr for Ratio {
    type Err = RatioError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (numerator, denominator) = text.split_once('/').ok_or(RatioError::Form)?;
        Self::new(whole_number(numerator)?, whole_number(denominator)?)
    }
}

/// A number written in digits alone: no sign, no space, nothing else.
fn whole_number(text: &str) -> Result<u64, RatioError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RatioError::Form);
    }
    text.parse().map_err(|_| RatioError::Form)
}

impl std::fmt::Display for Ratio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.numerator, self.denominator)
    }
}

/// How many identities the deployment assumes the adversary holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdversaryIdentities {
    /// As many as its fraction of a topic's population.
    All,
    /// This many.
    Count(u64),
}

/// `[profile]`: what the deployment publishes of its sizing, as this node
/// is configured with it.
///
/// The pick count and the admission budget are what the node's link
/// strategies run with. The confirmation depth is what its chain reader
/// runs with. The population range is what its status compares each topic
/// against. The rest is declared: nothing in the protocol reads it, and it
/// is in the [digest](Self::digest) so that two nodes configured
/// differently show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileSection {
    /// How many peers the node picks on a topic that is not small.
    pub pick_count: NonZeroUsize,
    /// How many links chosen by other nodes the node admits per topic and
    /// epoch.
    pub admission_budget: usize,
    /// The fraction of identities assumed adversarial: below one.
    pub adversarial_fraction: Ratio,
    /// The probability of failure the sizing aims below: above zero.
    pub failure_target: Ratio,
    /// The fraction of honest nodes assumed unavailable in an epoch: below
    /// one.
    pub honest_downtime: Ratio,
    /// How many identities the adversary is assumed to hold.
    pub adversary_identities: AdversaryIdentities,
    /// How many blocks below the tip a block has to lie to be read: at
    /// least [`MIN_CARDANO_CONFIRMATION_DEPTH`] on a Cardano network.
    pub confirmation_depth: u64,
    /// The topic populations the profile was computed for.
    pub population: PopulationRange,
    /// The bias of the beacon the profile tolerates, in bits: at most
    /// [`MAX_BEACON_BIAS_BITS`].
    pub beacon_bias_bits: u16,
}

impl ProfileSection {
    /// The digest of the profile: SHA-256 over the tag
    /// [`PROFILE_DIGEST_V1`] behind its length prefix and then, each as
    /// eight big-endian bytes, the pick count, the admission budget, the
    /// numerator and the denominator of the adversarial fraction, of the
    /// failure target and of the honest downtime (in lowest terms), the
    /// adversary's identities (one byte `0x00` for all of its fraction, or
    /// `0x01` and the count), the confirmation depth, the least and the
    /// greatest population, and the beacon's bias in bits.
    ///
    /// Two profiles are equal exactly when their digests are, short of a
    /// collision of the hash.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(160);
        lp_into(&mut preimage, PROFILE_DIGEST_V1);
        let mut number = |value: u64| preimage.extend_from_slice(&value.to_be_bytes());
        number(wide(self.pick_count.get()));
        number(wide(self.admission_budget));
        for ratio in [
            self.adversarial_fraction,
            self.failure_target,
            self.honest_downtime,
        ] {
            number(ratio.numerator());
            number(ratio.denominator());
        }
        match self.adversary_identities {
            AdversaryIdentities::All => preimage.push(0x00),
            AdversaryIdentities::Count(count) => {
                preimage.push(0x01);
                preimage.extend_from_slice(&count.to_be_bytes());
            }
        }
        let mut number = |value: u64| preimage.extend_from_slice(&value.to_be_bytes());
        number(self.confirmation_depth);
        number(self.population.min());
        number(self.population.max());
        number(u64::from(self.beacon_bias_bits));
        Sha256::digest(&preimage).into()
    }
}

/// A count as the 64 bits the digest takes. A count is never wider on a
/// machine the crate runs on; one that were is the largest.
fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// A socket address on the loopback interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackAddr(SocketAddr);

impl LoopbackAddr {
    /// `addr`, if its address is a loopback address written out:
    /// `127.0.0.0/8` or `::1`.
    #[must_use]
    pub fn new(addr: SocketAddr) -> Option<Self> {
        addr.ip().is_loopback().then_some(Self(addr))
    }

    /// The address.
    #[must_use]
    pub const fn get(&self) -> SocketAddr {
        self.0
    }
}

/// Where the local interface listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlAddr {
    /// A Unix socket at this path.
    Unix(PathBuf),
    /// A TCP socket on the loopback interface.
    Tcp(LoopbackAddr),
}

/// Why a text is not a [`ControlAddr`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ControlAddrError {
    /// The text begins with neither `unix:` nor `tcp:`.
    #[error("expected \"unix:<path>\" or \"tcp:<address>:<port>\"")]
    Form,
    /// The path after `unix:` is empty.
    #[error("the path after \"unix:\" is empty")]
    EmptyPath,
    /// What follows `tcp:` is not an IP address and a port.
    #[error("what follows \"tcp:\" is not an IP address and a port, such as 127.0.0.1:4200")]
    Address,
    /// The TCP address is not on the loopback interface.
    #[error("a TCP address must be a loopback address, 127.0.0.1 or [::1]: the interface gives whoever reaches it control of the node")]
    NotLoopback,
}

impl FromStr for ControlAddr {
    type Err = ControlAddrError;

    /// `unix:<path>` or `tcp:<address>:<port>`. A relative path stays
    /// relative: whoever reads the text knows what it is relative to.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(path) = text.strip_prefix("unix:") {
            if path.is_empty() {
                return Err(ControlAddrError::EmptyPath);
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        let address = text.strip_prefix("tcp:").ok_or(ControlAddrError::Form)?;
        let address: SocketAddr = address.parse().map_err(|_| ControlAddrError::Address)?;
        LoopbackAddr::new(address)
            .map(Self::Tcp)
            .ok_or(ControlAddrError::NotLoopback)
    }
}

impl std::fmt::Display for ControlAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
            Self::Tcp(address) => write!(f, "tcp:{}", address.get()),
        }
    }
}

/// `[control]`: the local interface.
///
/// `token_file` is stated exactly when `listen` is a TCP address. Neither
/// it nor the path of a Unix socket is the path of a secret key file, the
/// node's or a publisher's, as the file states the paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlSection {
    /// Where the interface listens: stated, or the socket `control.sock`
    /// in the node's directory.
    pub listen: ControlAddr,
    /// The file of the token a TCP connection has to prove it knows.
    pub token_file: Option<PathBuf>,
    /// How many notifications are kept for subscribers that read slowly:
    /// within [`NOTIFICATION_BUFFER_RANGE`].
    pub notification_buffer: usize,
}

/// The form of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat {
    /// Lines of text.
    Text,
    /// One JSON object for each line.
    Json,
}

/// `[log]`: what the node logs, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogSection {
    /// The least severe level that is logged.
    pub level: tracing::Level,
    /// The form of the log.
    pub format: LogFormat,
}

/// Reads the configuration file at `path`, parses it and checks it.
/// Relative paths in the file are resolved against the directory of the
/// file.
///
/// Only a regular file is read, and no more of it than
/// [`MAX_CONFIG_BYTES`] and one byte: a longer file is
/// [`ConfigError::FileTooLarge`].
pub fn load(path: &Path) -> Result<NodeConfig, ConfigError> {
    let text = read_bounded(path)?;
    let base = path.parent().unwrap_or_else(|| Path::new(""));
    validate::parse_at(&text, base, path, BUILT)
}

/// Parses and checks the text of a configuration file. Relative paths in
/// the text are resolved against `base`, which also stands for the file in
/// an error that names one.
pub fn parse(text: &str, base: &Path) -> Result<NodeConfig, ConfigError> {
    validate::parse_at(text, base, base, BUILT)
}

/// What this build of the crate can do, of what a file can ask for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Build {
    /// Whether the reader of a Koios indexer is compiled in.
    pub(crate) indexer: bool,
}

/// This build.
const BUILT: Build = Build {
    indexer: cfg!(feature = "indexer"),
};

/// The text of the file at `path`, if it is a regular file of at most
/// [`MAX_CONFIG_BYTES`] bytes of UTF-8.
fn read_bounded(path: &Path) -> Result<String, ConfigError> {
    let failed = |source: io::Error| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let not_a_file = || {
        failed(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    };
    // Looked at before it is opened: opening a named pipe waits for a
    // writer.
    if !fs::metadata(path).map_err(failed)?.is_file() {
        return Err(not_a_file());
    }
    let file = File::open(path).map_err(failed)?;
    // And again once open, in case the path was replaced in between.
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(not_a_file());
    }
    let limit = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: path.to_path_buf(),
            limit: MAX_CONFIG_BYTES,
        });
    }
    String::from_utf8(bytes)
        .map_err(|_| failed(io::Error::new(io::ErrorKind::InvalidData, "not UTF-8 text")))
}

#[cfg(test)]
mod tests;
