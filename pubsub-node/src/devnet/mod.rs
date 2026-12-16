//! A local devnet: a deployment on a file-backed chain, for several node
//! processes on one machine.
//!
//! [`init`] writes a whole deployment into an empty directory:
//!
//! ```text
//! <dir>/devnet.toml                   the manifest (Manifest)
//! <dir>/chain/genesis.toml, chain.log the file chain (DevnetChain)
//! <dir>/keys/ghost-<i>.sk             identities registered with no process
//! <dir>/keys/publisher-<alias>.sk     a publisher key of a restricted topic
//! <dir>/node-<i>/node.sk, node.pub    a node's identity
//! <dir>/node-<i>/node.toml            its configuration
//! ```
//!
//! The chain starts with the deployment: the parameter output, one entry
//! for each topic and one for each node and ghost, all at the slot the
//! clock reads when `init` runs. The first epoch starts four slots later
//! and its registration cutoff is a slot after the genesis, so every entry
//! of the genesis is in the first epoch's snapshot.
//!
//! The derivations below are the devnet's own and no rule of the protocol:
//!
//! ```text
//! script hash X = first 28 bytes of SHA-256( LP("pubsub/devnet/script/v1") ‖ LP(devnet_id) ‖ LP(X) )
//!                 X ∈ { "parameter", "node-registry", "topic-registry" }
//! operator      = first 28 bytes of SHA-256( LP("pubsub/devnet/operator/v1") ‖ LP(devnet_id) )
//! key seed      = SHA-256( LP("pubsub/devnet/key/v1") ‖ u64be(seed) ‖ LP(role) ‖ u32be(index) )
//!                 role ∈ { "node", "ghost", "publisher" }
//! devnet_id     = first 16 bytes of the key seed of role "devnet", index 0 (with a seed)
//! fuel input    = ( SHA-256( LP("pubsub/devnet/fuel/v1") ‖ LP(devnet_id) ‖ u64be(counter) ), 0 )
//!                 counter = the number of records already in chain.log
//! ```
//!
//! [`tx`] builds the registry transactions an operator makes, refusing
//! what a validator would refuse; [`ledger`](mod@ledger) reads the
//! registries back; [`log_clock`] is the clock of a devnet whose time is
//! its log.

pub mod ledger;
pub mod log_clock;
pub mod supervisor;
pub mod tx;
pub mod writer;

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chain::{
    encode_node, encode_parameters, encode_topic, Authority, BeaconSource, ChainError, ChainSource,
    Credential, DatumPolicy, DevnetChain, DevnetGenesis, DevnetOutput, DevnetTx, Durability,
    Endpoint, Hash28, HostAddr, NodeDatum, NodeEntryState, OutputRef, ParametersDatum, Slot,
    TopicAuthority, TopicDatum, TopicEntryState,
};
use crate::cip::lp::lp_into;
use crate::cip::{registration, tags, topic_id};
use crate::config::{self, DevnetClockKind};
use crate::crypto::keyfile;
use crate::crypto::scheme::SignatureScheme;
use crate::epoch::{EpochIndex, WallClock};
use crate::{Ed25519Signer, PublicKey};

pub use ledger::DevnetLedger;
pub use log_clock::{tick, LogClock};
pub use tx::TxError;
pub use writer::{read, transact, Turn};

/// The manifest's name in a devnet's directory.
pub const MANIFEST_FILE: &str = "devnet.toml";
/// The manifest's format.
pub const MANIFEST_FORMAT: u32 = 1;
/// The chain's directory in a devnet's directory.
pub const CHAIN_DIR: &str = "chain";
/// The most nodes a devnet has.
pub const MAX_NODES: u16 = 64;
/// The most ghosts a devnet has.
pub const MAX_GHOSTS: u16 = 1024;
/// The lovelace every node entry locks.
pub const DEPOSIT: u64 = 1_000_000;
/// How many slots before an epoch its randomness counts as fixed.
pub const LEAD: u64 = 2;
/// The cutoff margin of a devnet deployment.
pub const CUTOFF_MARGIN: u64 = 1;
/// How many epochs a retiring entry waits before its deposit is claimed.
pub const WITHDRAWAL_DELAY: u64 = 1;
/// The longest alias of a topic.
pub const MAX_ALIAS_LEN: usize = 32;

// ---------------------------------------------------------------------
// What is asked for

/// Who may publish on a topic of a devnet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyKind {
    /// Every registered node.
    Open,
    /// The publisher keys the topic lists.
    Restricted,
}

impl fmt::Display for PolicyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Restricted => "restricted",
        })
    }
}

/// A topic of a devnet: `alias`, `alias:open` or `alias:restricted`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopicSpec {
    /// The name the devnet's tools know the topic by.
    pub alias: String,
    /// Who may publish on it.
    pub policy: PolicyKind,
}

impl FromStr for TopicSpec {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (alias, policy) = match text.split_once(':') {
            None => (text, PolicyKind::Open),
            Some((alias, "open")) => (alias, PolicyKind::Open),
            Some((alias, "restricted")) => (alias, PolicyKind::Restricted),
            Some(_) => return Err("a policy is \"open\" or \"restricted\"".to_owned()),
        };
        check_alias(alias)?;
        Ok(Self {
            alias: alias.to_owned(),
            policy,
        })
    }
}

/// A publisher key of a devnet: `alias=<node index>[:<scheme>]`, a fresh
/// key of the scheme (Ed25519 if none is named) that the node holds,
/// authorised on the restricted topic `alias`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherSpec {
    /// The alias of the restricted topic.
    pub topic: String,
    /// The index of the node that holds the key.
    pub holder: u16,
    /// The key's scheme.
    pub scheme: SignatureScheme,
}

impl PublisherSpec {
    /// The key's secret key file, relative to the devnet's directory: the
    /// topic's, with the scheme's name after it for a scheme other than
    /// Ed25519.
    fn key_file(&self) -> String {
        match self.scheme {
            SignatureScheme::Ed25519 => format!("keys/publisher-{}.sk", self.topic),
            other @ SignatureScheme::SlhDsaSha2_128s => {
                format!("keys/publisher-{}-{}.sk", self.topic, other.name())
            }
        }
    }
}

impl FromStr for PublisherSpec {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (alias, holder) = text
            .split_once('=')
            .ok_or_else(|| "expected alias=<node index>[:<scheme>]".to_owned())?;
        check_alias(alias)?;
        let (holder, scheme) = match holder.split_once(':') {
            None => (holder, SignatureScheme::Ed25519),
            Some((holder, scheme)) => (
                holder,
                SignatureScheme::from_name(scheme)
                    .ok_or_else(|| "a scheme is ed25519 or slh-dsa-sha2-128s".to_owned())?,
            ),
        };
        let holder = holder
            .parse()
            .map_err(|_| "a node index is a number".to_owned())?;
        Ok(Self {
            topic: alias.to_owned(),
            holder,
            scheme,
        })
    }
}

/// An alias is 1 to 32 letters, digits, `-` and `_`, and is not 64
/// hexadecimal digits, which name a topic by its identifier.
pub(crate) fn check_alias(alias: &str) -> Result<(), String> {
    if alias.is_empty()
        || alias.len() > MAX_ALIAS_LEN
        || !alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "an alias is 1 to {MAX_ALIAS_LEN} letters, digits, '-' and '_'"
        ));
    }
    Ok(())
}

/// What [`init`] makes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevnetSpec {
    /// The node processes, 1 to [`MAX_NODES`].
    pub nodes: u16,
    /// Identities registered with no process and no endpoint.
    pub ghosts: u16,
    /// The topics; one open topic `t0` if none.
    pub topics: Vec<TopicSpec>,
    /// The publisher keys of the restricted topics.
    pub publishers: Vec<PublisherSpec>,
    /// The nodes' clock.
    pub clock: DevnetClockKind,
    /// The length of a slot in milliseconds.
    pub slot_ms: u64,
    /// The length of an epoch in slots.
    pub epoch_slots: u64,
    /// For how many complete epochs a message is retained.
    pub retention: u64,
    /// The profile's pick count.
    pub pick_count: usize,
    /// The profile's admission budget.
    pub admission_budget: usize,
    /// Node `i` listens on `base_port + i`; 0: every node binds a port of
    /// the system's choosing and registers no endpoint.
    pub base_port: u16,
    /// Every key and the devnet's identifier derived from this value.
    pub seed: Option<u64>,
}

impl DevnetSpec {
    /// A devnet of `nodes` nodes with the command's defaults.
    #[must_use]
    pub fn new(nodes: u16) -> Self {
        Self {
            nodes,
            ghosts: 0,
            topics: Vec::new(),
            publishers: Vec::new(),
            clock: DevnetClockKind::System,
            slot_ms: 1000,
            epoch_slots: 30,
            retention: 2,
            pick_count: 10,
            admission_budget: 24,
            base_port: 4100,
            seed: None,
        }
    }

    /// The topics, with the default when none is asked for.
    fn topics(&self) -> Vec<TopicSpec> {
        if self.topics.is_empty() {
            vec![TopicSpec {
                alias: "t0".to_owned(),
                policy: PolicyKind::Open,
            }]
        } else {
            self.topics.clone()
        }
    }

    fn check(&self) -> Result<(), DevnetError> {
        let spec = |why: String| Err(DevnetError::Spec(why));
        if self.nodes == 0 || self.nodes > MAX_NODES {
            return spec(format!("a devnet has 1 to {MAX_NODES} nodes"));
        }
        if self.ghosts > MAX_GHOSTS {
            return spec(format!("a devnet has at most {MAX_GHOSTS} ghosts"));
        }
        if self.slot_ms == 0 {
            return spec("a slot lasts at least one millisecond".to_owned());
        }
        if self.epoch_slots < LEAD + CUTOFF_MARGIN + 2 {
            return spec(format!(
                "an epoch lasts at least {} slots",
                LEAD + CUTOFF_MARGIN + 2
            ));
        }
        if self.retention == 0 {
            return spec("retention must be at least 1".to_owned());
        }
        if self.base_port != 0 && u32::from(self.base_port) + u32::from(self.nodes) > 65_536 {
            return spec("the nodes' ports go past 65535".to_owned());
        }
        let topics = self.topics();
        let mut aliases = BTreeSet::new();
        for topic in &topics {
            check_alias(&topic.alias).or_else(spec)?;
            if !aliases.insert(topic.alias.as_str()) {
                return spec(format!("topic {} is named twice", topic.alias));
            }
        }
        let mut held = BTreeSet::new();
        for publisher in &self.publishers {
            match topics.iter().find(|topic| topic.alias == publisher.topic) {
                Some(topic) if topic.policy == PolicyKind::Restricted => {}
                Some(_) => {
                    return spec(format!(
                        "topic {} is open and takes no publisher key",
                        publisher.topic
                    ))
                }
                None => return spec(format!("no topic {}", publisher.topic)),
            }
            if publisher.holder >= self.nodes {
                return spec(format!("no node {}", publisher.holder));
            }
            if !held.insert((publisher.topic.as_str(), publisher.scheme)) {
                return spec(format!(
                    "topic {} has two publisher keys of the scheme {}",
                    publisher.topic, publisher.scheme
                ));
            }
            if !publisher.scheme.is_built() {
                return spec(format!(
                    "this build makes no {} key: it was built without the feature pq-signatures",
                    publisher.scheme
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// The manifest

/// The clock a devnet's nodes read, as the manifest names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManifestClock {
    /// The machine's clock.
    System,
    /// The chain's log.
    ChainLog,
}

impl From<DevnetClockKind> for ManifestClock {
    fn from(kind: DevnetClockKind) -> Self {
        match kind {
            DevnetClockKind::System => Self::System,
            DevnetClockKind::ChainLog => Self::ChainLog,
        }
    }
}

impl From<ManifestClock> for DevnetClockKind {
    fn from(clock: ManifestClock) -> Self {
        match clock {
            ManifestClock::System => Self::System,
            ManifestClock::ChainLog => Self::ChainLog,
        }
    }
}

/// A topic in the manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestTopic {
    /// Its alias.
    pub alias: String,
    /// Its identifier, 64 hexadecimal digits.
    pub id: String,
    /// Its policy at the genesis.
    pub policy: PolicyKind,
}

/// A node in the manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestNode {
    /// Its index.
    pub index: u16,
    /// Its identity key, 64 hexadecimal digits.
    pub id: String,
    /// Its identity key in its display form.
    pub bech32: String,
    /// Its configuration file, relative to the devnet's directory.
    pub config: String,
    /// Its local interface, the socket relative to the devnet's directory.
    pub control: String,
    /// Where it listens.
    pub listen: String,
}

/// A publisher key in the manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPublisher {
    /// The restricted topic it is authorised on.
    pub alias: String,
    /// The public key, 64 hexadecimal digits.
    pub public: String,
    /// The key's scheme, by name; a manifest that names none lists
    /// Ed25519 keys.
    #[serde(default = "ed25519_name")]
    pub scheme: String,
    /// The secret key file, relative to the devnet's directory.
    pub key_file: String,
    /// The node that holds it.
    pub held_by: u16,
}

/// What `devnet.toml` holds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// [`MANIFEST_FORMAT`].
    pub format: u32,
    /// The devnet's identifier, 32 hexadecimal digits.
    pub devnet_id: String,
    /// The nodes' clock.
    pub clock: ManifestClock,
    /// The length of a slot in milliseconds.
    pub slot_ms: u64,
    /// The chain's directory, relative to the devnet's.
    pub chain_dir: String,
    /// The parameter script's hash, 56 hexadecimal digits.
    pub parameter_script_hash: String,
    /// The node registry's hash.
    pub node_registry_hash: String,
    /// The topic registry's hash.
    pub topic_registry_hash: String,
    /// The one credential every operator, owner and authority is.
    pub operator: String,
    /// The lovelace a node entry locks.
    pub deposit: u64,
    /// The topics.
    #[serde(default, rename = "topic")]
    pub topics: Vec<ManifestTopic>,
    /// The nodes.
    #[serde(default, rename = "node")]
    pub nodes: Vec<ManifestNode>,
    /// The publisher keys.
    #[serde(default, rename = "publisher")]
    pub publishers: Vec<ManifestPublisher>,
}

impl Manifest {
    /// The devnet's identifier.
    pub fn devnet_id(&self) -> Result<[u8; 16], DevnetError> {
        hex_field("devnet_id", &self.devnet_id)
    }

    /// The parameter script's hash.
    pub fn parameter_script(&self) -> Result<Hash28, DevnetError> {
        hex_field("parameter_script_hash", &self.parameter_script_hash)
    }

    /// The node registry's hash.
    pub fn node_registry(&self) -> Result<Hash28, DevnetError> {
        hex_field("node_registry_hash", &self.node_registry_hash)
    }

    /// The topic registry's hash.
    pub fn topic_registry(&self) -> Result<Hash28, DevnetError> {
        hex_field("topic_registry_hash", &self.topic_registry_hash)
    }

    /// The operator's credential hash.
    pub fn operator(&self) -> Result<Hash28, DevnetError> {
        hex_field("operator", &self.operator)
    }

    /// The topic `text` names: its alias in the manifest, or 64 hexadecimal
    /// digits.
    pub fn topic_id(&self, text: &str) -> Result<[u8; 32], DevnetError> {
        if let Some(topic) = self.topics.iter().find(|topic| topic.alias == text) {
            return hex_field("topic", &topic.id);
        }
        parse_hex::<32>(text).ok_or_else(|| {
            DevnetError::Spec("a topic is an alias of the manifest or 64 hexadecimal digits".into())
        })
    }

    /// The node `text` names: its index in the manifest, its display form,
    /// or 64 hexadecimal digits.
    pub fn node_id(&self, text: &str) -> Result<[u8; 32], DevnetError> {
        if let Ok(index) = text.parse::<u16>() {
            let node = self
                .nodes
                .iter()
                .find(|node| node.index == index)
                .ok_or_else(|| DevnetError::Spec(format!("no node {index}")))?;
            return hex_field("node", &node.id);
        }
        public_key(text).ok_or_else(|| {
            DevnetError::Spec(
                "a node is an index of the manifest, a pubsub1… key or 64 hexadecimal digits"
                    .into(),
            )
        })
    }

    /// The hashes and the credential the devnet's transactions are built
    /// with.
    pub fn registries(&self) -> Result<tx::Registries, DevnetError> {
        Ok(tx::Registries {
            parameter: self.parameter_script()?,
            node_registry: self.node_registry()?,
            topic_registry: self.topic_registry()?,
            operator: self.operator()?,
        })
    }

    /// The parts of the devnet's deployment the reader is configured with.
    pub fn deployment(&self) -> Result<crate::chain::DeploymentConfig, DevnetError> {
        Ok(crate::chain::DeploymentConfig {
            parameter_script: self.parameter_script()?,
            parameter_token: None,
            creation_guard: false,
        })
    }
}

/// The name of Ed25519: what a manifest without a scheme states.
fn ed25519_name() -> String {
    SignatureScheme::Ed25519.name().to_owned()
}

/// A key given as `pubsub1…` or as 64 hexadecimal digits.
#[must_use]
pub fn public_key(text: &str) -> Option<[u8; 32]> {
    crate::cip::bech32::decode_public_key(text)
        .ok()
        .or_else(|| parse_hex::<32>(text))
}

/// A publisher key and its scheme: an Ed25519 key as [`public_key`] reads
/// it, or a key of another scheme as the hexadecimal digits of its
/// CIP-0206 object (Appendix F, F.4).
#[must_use]
pub fn publisher_key(text: &str) -> Option<(SignatureScheme, [u8; 32])> {
    if let Some(key) = public_key(text) {
        return Some((SignatureScheme::Ed25519, key));
    }
    let (scheme, key) = crate::crypto::scheme::parse_key_text(text).ok()?;
    Some((scheme, key.as_bytes().try_into().ok()?))
}

fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut bytes = [0_u8; N];
    hex::decode_to_slice(text, &mut bytes).ok().map(|()| bytes)
}

fn hex_field<const N: usize>(field: &'static str, text: &str) -> Result<[u8; N], DevnetError> {
    parse_hex(text).ok_or(DevnetError::Manifest(field))
}

/// Reads the manifest of the devnet in `dir`.
pub fn load_manifest(dir: &Path) -> Result<Manifest, DevnetError> {
    let text = fs::read_to_string(dir.join(MANIFEST_FILE)).map_err(|source| DevnetError::Io {
        what: "the manifest cannot be read",
        source,
    })?;
    let manifest: Manifest =
        toml::from_str(&text).map_err(|_| DevnetError::Manifest("the file"))?;
    if manifest.format != MANIFEST_FORMAT {
        return Err(DevnetError::Manifest("format"));
    }
    manifest.devnet_id()?;
    manifest.parameter_script()?;
    manifest.node_registry()?;
    manifest.topic_registry()?;
    manifest.operator()?;
    // The nodes are found by their index: each stands at its own place.
    if manifest
        .nodes
        .iter()
        .enumerate()
        .any(|(place, node)| usize::from(node.index) != place)
    {
        return Err(DevnetError::Manifest("nodes.index"));
    }
    Ok(manifest)
}

/// The chain's directory of the devnet in `dir`.
#[must_use]
pub fn chain_dir(dir: &Path, manifest: &Manifest) -> PathBuf {
    dir.join(&manifest.chain_dir)
}

// ---------------------------------------------------------------------
// Errors

/// Why a devnet could not be made or used. No message repeats a path.
#[derive(Debug, thiserror::Error)]
pub enum DevnetError {
    /// A file could not be written or read.
    #[error("{what}: {source}")]
    Io {
        /// What could not be done.
        what: &'static str,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// The directory `init` was given is not empty.
    #[error("the directory is not empty; a devnet is made in a new or empty directory")]
    Exists,
    /// What was asked for is not a devnet `init` makes.
    #[error("{0}")]
    Spec(String),
    /// The manifest is not one this version reads.
    #[error("the manifest is not readable: {0}")]
    Manifest(&'static str),
    /// The chain refused or failed.
    #[error("the chain: {0}")]
    Chain(String),
    /// A written configuration does not validate.
    #[error("node {node}'s configuration does not validate: {reason}")]
    Config {
        /// The node.
        node: u16,
        /// Why.
        reason: String,
    },
    /// A key file could not be written or read.
    #[error("a key file: {0}")]
    Key(&'static str),
    /// A transaction would break a rule of the registries.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// A node process did not start, or not every one stopped as asked.
    #[error("{0}")]
    Nodes(String),
    /// A transaction was written, and the manifest that should record what
    /// it made could not be.
    #[error(
        "the transaction was written and the manifest was not ({}): {note}; \
         add it to the manifest by hand",
        .source.kind()
    )]
    Unrecorded {
        /// What the manifest misses.
        note: String,
        /// Why it could not be written.
        source: io::Error,
    },
}

impl From<ChainError> for DevnetError {
    /// The chain's refusal, without the path its message may hold.
    fn from(error: ChainError) -> Self {
        Self::Chain(crate::runtime::describe_chain_error(&error))
    }
}

impl DevnetError {
    /// The exit code of a command that failed with this error: 2 for what
    /// is changed in the command or the directory, 1 for the rest.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Exists | Self::Spec(_) | Self::Manifest(_) | Self::Tx(_) => {
                crate::cli::EXIT_USAGE
            }
            Self::Io { .. }
            | Self::Chain(_)
            | Self::Config { .. }
            | Self::Key(_)
            | Self::Nodes(_)
            | Self::Unrecorded { .. } => crate::cli::EXIT_FAILURE,
        }
    }
}

// ---------------------------------------------------------------------
// Derivations

/// The first `N` bytes of SHA-256 over the length-prefixed `parts`.
fn digest<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut preimage = Vec::new();
    for part in parts {
        lp_into(&mut preimage, part);
    }
    let hash = Sha256::digest(&preimage);
    let mut out = [0_u8; N];
    out.copy_from_slice(&hash[..N]);
    out
}

/// The script hash of `script` in the devnet `devnet_id`.
#[must_use]
pub fn script_hash(devnet_id: &[u8; 16], script: &str) -> Hash28 {
    digest(&[tags::DEVNET_SCRIPT_V1, devnet_id, script.as_bytes()])
}

/// The operator credential of the devnet `devnet_id`.
#[must_use]
pub fn operator(devnet_id: &[u8; 16]) -> Hash28 {
    digest(&[tags::DEVNET_OPERATOR_V1, devnet_id])
}

/// The seed of the key of `role` and `index` under `seed`.
#[must_use]
pub fn key_seed(seed: u64, role: &str, index: u32) -> [u8; 32] {
    let mut preimage = Vec::new();
    lp_into(&mut preimage, tags::DEVNET_KEY_V1);
    preimage.extend_from_slice(&seed.to_be_bytes());
    lp_into(&mut preimage, role.as_bytes());
    preimage.extend_from_slice(&index.to_be_bytes());
    Sha256::digest(&preimage).into()
}

/// The devnet identifier a seed gives.
#[must_use]
pub fn seeded_devnet_id(seed: u64) -> [u8; 16] {
    let mut id = [0_u8; 16];
    id.copy_from_slice(&key_seed(seed, "devnet", 0)[..16]);
    id
}

/// The fuel input of the devnet `devnet_id` for a chain of `counter`
/// records: an output no transaction created, which a transaction spends
/// so that its identifier is its own.
#[must_use]
pub fn fuel(devnet_id: &[u8; 16], counter: u64) -> OutputRef {
    let mut preimage = Vec::new();
    lp_into(&mut preimage, tags::DEVNET_FUEL_V1);
    lp_into(&mut preimage, devnet_id);
    preimage.extend_from_slice(&counter.to_be_bytes());
    OutputRef {
        tx_id: Sha256::digest(&preimage).into(),
        index: 0,
    }
}

/// The fuel input for the next record of `chain`.
pub fn next_fuel(chain: &mut DevnetChain, devnet_id: &[u8; 16]) -> Result<OutputRef, ChainError> {
    Ok(fuel(devnet_id, chain.tip()?.height))
}

/// The key of `role` and `index`: derived from the seed, or the system's.
pub(crate) fn key(seed: Option<u64>, role: &str, index: u32) -> Ed25519Signer {
    seed.map_or_else(Ed25519Signer::generate, |seed| {
        Ed25519Signer::from_seed(&key_seed(seed, role, index))
    })
}

// ---------------------------------------------------------------------
// init

/// The genesis parameters of a devnet whose genesis is at slot `s0`.
#[must_use]
pub fn genesis_parameters(devnet_id: &[u8; 16], s0: Slot, epoch_slots: u64) -> ParametersDatum {
    ParametersDatum {
        node_registry: script_hash(devnet_id, "node-registry"),
        topic_registry: script_hash(devnet_id, "topic-registry"),
        t_epoch: epoch_slots,
        anchor_epoch: EpochIndex::ZERO,
        anchor_slot: Slot(s0.0 + LEAD + CUTOFF_MARGIN + 1),
        pending: None,
        authority: Authority::Authorised(Credential::Key(operator(devnet_id))),
        cutoff_margin: CUTOFF_MARGIN,
        min_notice: LEAD + CUTOFF_MARGIN,
        deposit: DEPOSIT,
        withdrawal_delay: WITHDRAWAL_DELAY,
        beacon: BeaconSource::Deterministic {
            seed: devnet_id.to_vec(),
            lead: LEAD,
        },
    }
}

/// Makes the devnet `spec` asks for in `dir`, which is new or empty.
/// `wall` is the clock the genesis is written at.
pub fn init(
    dir: &Path,
    spec: &DevnetSpec,
    wall: &Arc<dyn WallClock>,
) -> Result<Manifest, DevnetError> {
    spec.check()?;
    let empty = match fs::read_dir(dir) {
        Ok(mut entries) => entries.next().is_none(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(source) => {
            return Err(DevnetError::Io {
                what: "the directory cannot be read",
                source,
            })
        }
    };
    if !empty {
        return Err(DevnetError::Exists);
    }
    let io = |what: &'static str| move |source| DevnetError::Io { what, source };
    fs::create_dir_all(dir).map_err(io("the directory cannot be created"))?;
    fs::create_dir(dir.join("keys")).map_err(io("the keys' directory cannot be created"))?;

    let devnet_id = spec
        .seed
        .map_or_else(rand::random::<[u8; 16]>, seeded_devnet_id);
    let operator = operator(&devnet_id);

    // The keys.
    let nodes: Vec<Ed25519Signer> = (0..spec.nodes)
        .map(|i| key(spec.seed, "node", u32::from(i)))
        .collect();
    let ghosts: Vec<Ed25519Signer> = (0..spec.ghosts)
        .map(|i| key(spec.seed, "ghost", u32::from(i)))
        .collect();
    let publishers: Vec<(PublisherSpec, PublisherKey)> = spec
        .publishers
        .iter()
        .zip(0_u32..)
        .map(|(publisher, i)| {
            PublisherKey::new(spec.seed, publisher.scheme, i).map(|key| (publisher.clone(), key))
        })
        .collect::<Result<_, _>>()?;

    let keys = Keys {
        nodes,
        ghosts,
        publishers,
    };
    let (parameters, manifest_topics) =
        genesis(&dir.join(CHAIN_DIR), wall, spec, &devnet_id, &keys)?;
    let parameter_script = script_hash(&devnet_id, "parameter");
    let (manifest_nodes, manifest_publishers) = write_files(dir, spec, &keys, &parameter_script)?;

    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        devnet_id: hex::encode(devnet_id),
        clock: spec.clock.into(),
        slot_ms: spec.slot_ms,
        chain_dir: CHAIN_DIR.to_owned(),
        parameter_script_hash: hex::encode(parameter_script),
        node_registry_hash: hex::encode(parameters.node_registry),
        topic_registry_hash: hex::encode(parameters.topic_registry),
        operator: hex::encode(operator),
        deposit: DEPOSIT,
        topics: manifest_topics,
        nodes: manifest_nodes,
        publishers: manifest_publishers,
    };
    save_manifest(dir, &manifest)?;
    Ok(manifest)
}

/// Writes `manifest` as the manifest of the devnet in `dir`: into a
/// temporary file first, flushed to the disk, which then takes the
/// manifest's place, so that a reader finds the old manifest or the new
/// one. Two processes that change the manifest are ordered by the chain's
/// lock ([`transact`]).
pub fn save_manifest(dir: &Path, manifest: &Manifest) -> Result<(), DevnetError> {
    let text = toml::to_string(manifest)
        .map_err(|_| DevnetError::Manifest("the manifest cannot be written"))?;
    let temporary = dir.join(format!("{MANIFEST_FILE}.{}.new", std::process::id()));
    let written = fs::File::create(&temporary)
        .and_then(|mut file| {
            io::Write::write_all(&mut file, text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, dir.join(MANIFEST_FILE)));
    written.map_err(|source| {
        let _ = fs::remove_file(&temporary);
        DevnetError::Io {
            what: "the manifest cannot be written",
            source,
        }
    })
}

/// An endpoint given as `host:port`: an IPv4 address, an IPv6 address in
/// brackets, or a host name of letters, digits, `-` and `.`; the port is
/// not 0.
#[must_use]
pub fn parse_endpoint(text: &str) -> Option<Endpoint> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (inside, port) = rest.split_once("]:")?;
        let address: std::net::Ipv6Addr = inside.parse().ok()?;
        (HostAddr::V6(address.octets()), port)
    } else {
        let (host, port) = text.rsplit_once(':')?;
        let host = if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
            HostAddr::V4(address.octets())
        } else if (1..=255).contains(&host.len())
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
        {
            HostAddr::Name(host.to_owned())
        } else {
            return None;
        };
        (host, port)
    };
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    Some(Endpoint { host, port })
}

/// The keys of a devnet.
struct Keys {
    nodes: Vec<Ed25519Signer>,
    ghosts: Vec<Ed25519Signer>,
    publishers: Vec<(PublisherSpec, PublisherKey)>,
}

/// A publisher key a devnet makes.
enum PublisherKey {
    Ed25519(Ed25519Signer),
    #[cfg(feature = "pq-signatures")]
    SlhDsa(crate::crypto::slh_dsa::SlhDsaSigner),
}

impl PublisherKey {
    /// The `index`th publisher key of a devnet, of `scheme`: derived from
    /// `seed`, or fresh if there is none.
    fn new(seed: Option<u64>, scheme: SignatureScheme, index: u32) -> Result<Self, DevnetError> {
        match scheme {
            SignatureScheme::Ed25519 => Ok(Self::Ed25519(key(seed, "publisher", index))),
            SignatureScheme::SlhDsaSha2_128s => Self::slh_dsa(seed, index),
        }
    }

    #[cfg(feature = "pq-signatures")]
    fn slh_dsa(seed: Option<u64>, index: u32) -> Result<Self, DevnetError> {
        use crate::crypto::slh_dsa::SlhDsaSigner;
        let signer = match seed {
            None => SlhDsaSigner::generate().map_err(|_| DevnetError::Key("cannot be made"))?,
            Some(seed) => {
                let one = key_seed(seed, "publisher-slh-dsa", index);
                let two = key_seed(seed, "publisher-slh-dsa-public", index);
                let part = |bytes: &[u8]| -> [u8; 16] {
                    bytes.try_into().expect("16 bytes of a 32-byte seed")
                };
                SlhDsaSigner::from_seeds(&part(&one[..16]), &part(&one[16..]), &part(&two[..16]))
            }
        };
        Ok(Self::SlhDsa(signer))
    }

    #[cfg(not(feature = "pq-signatures"))]
    fn slh_dsa(_: Option<u64>, _: u32) -> Result<Self, DevnetError> {
        Err(DevnetError::Spec(
            "this build makes no slh-dsa-sha2-128s key: it was built without the feature pq-signatures"
                .to_owned(),
        ))
    }

    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Ed25519(_) => SignatureScheme::Ed25519,
            #[cfg(feature = "pq-signatures")]
            Self::SlhDsa(_) => SignatureScheme::SlhDsaSha2_128s,
        }
    }

    fn public_key_bytes(&self) -> [u8; 32] {
        match self {
            Self::Ed25519(signer) => signer.public_key_bytes(),
            #[cfg(feature = "pq-signatures")]
            Self::SlhDsa(signer) => signer.public_key_bytes(),
        }
    }

    fn write_secret(&self, path: &Path) -> Result<(), DevnetError> {
        match self {
            Self::Ed25519(signer) => keyfile::write_new_secret(path, signer),
            #[cfg(feature = "pq-signatures")]
            Self::SlhDsa(signer) => keyfile::write_new_slh_dsa_secret(path, signer),
        }
        .map_err(|_| DevnetError::Key("cannot be written"))
    }
}

/// Makes the chain in `chain_path` and writes the genesis on it: the
/// parameter output, the topics and the registrations of the nodes and the
/// ghosts. Returns the parameters and the topics.
fn genesis(
    chain_path: &Path,
    wall: &Arc<dyn WallClock>,
    spec: &DevnetSpec,
    devnet_id: &[u8; 16],
    keys: &Keys,
) -> Result<(ParametersDatum, Vec<ManifestTopic>), DevnetError> {
    let operator = operator(devnet_id);
    let topics = spec.topics();
    let Keys {
        nodes,
        ghosts,
        publishers,
    } = keys;
    let start = wall.now_unix_ms();
    DevnetChain::init(
        chain_path,
        &DevnetGenesis {
            system_start_unix_ms: start,
            slot_length_ms: spec.slot_ms,
        },
    )?;
    // Every record of the genesis is written at the slot of its start,
    // however long the writing takes: a clock that moved meanwhile would
    // put the last entries after the first epoch's cutoff.
    let mut chain = DevnetChain::open(
        chain_path,
        Arc::new(crate::epoch::ManualClock::new(start)),
        Durability::Sync,
    )?;
    let s0 = Slot(0);
    let parameters = genesis_parameters(devnet_id, s0, spec.epoch_slots);
    let parameter_script = script_hash(devnet_id, "parameter");
    let submit = |chain: &mut DevnetChain, payment: Hash28, lovelace: u64, datum: Vec<u8>| {
        submit_genesis(chain, devnet_id, operator, payment, lovelace, datum)
    };
    submit(
        &mut chain,
        parameter_script,
        2,
        encode_parameters(&parameters),
    )?;

    let mut manifest_topics = Vec::new();
    let mut topic_ids = BTreeSet::new();
    for topic in &topics {
        let policy = match topic.policy {
            PolicyKind::Open => DatumPolicy::Open,
            PolicyKind::Restricted => DatumPolicy::restricted(
                publishers
                    .iter()
                    .filter(|(publisher, _)| publisher.topic == topic.alias)
                    .map(|(_, key)| (key.scheme(), key.public_key_bytes())),
            ),
        };
        // The topic's identifier is derived from the transaction's only
        // input, which is not known before it is chosen.
        let fuel = next_fuel(&mut chain, devnet_id)?;
        let id = topic_id::derive(&fuel);
        let datum = TopicDatum {
            topic_id: id,
            authority: TopicAuthority::Key(operator),
            policy,
            quorum: 1,
            retention: spec.retention,
            state: TopicEntryState::Live,
            pending: None,
            seq: 0,
        };
        let used = submit(
            &mut chain,
            parameters.topic_registry,
            2,
            encode_topic(&datum),
        )?;
        debug_assert_eq!(used, fuel);
        topic_ids.insert(id);
        manifest_topics.push(ManifestTopic {
            alias: topic.alias.clone(),
            id: hex::encode(id),
            policy: topic.policy,
        });
    }

    let registered = nodes
        .iter()
        .zip(0_u16..)
        .map(|(signer, i)| (signer, endpoint(spec.base_port, i)))
        .chain(ghosts.iter().map(|signer| (signer, None)));
    for (signer, endpoint) in registered {
        let datum = NodeDatum {
            node_id: signer.public_key_bytes(),
            operator: Credential::Key(operator),
            topics: topic_ids.clone(),
            endpoints: endpoint.into_iter().collect(),
            deposit: DEPOSIT,
            registered_epoch: EpochIndex::ZERO,
            state: NodeEntryState::Active,
            proof: registration::sign_proof(signer, &operator)
                .ok_or(DevnetError::Key("the node key signs no proof"))?,
            pq_root: None,
            seq: 0,
        };
        submit(
            &mut chain,
            parameters.node_registry,
            DEPOSIT,
            encode_node(&datum),
        )?;
    }

    Ok((parameters, manifest_topics))
}

/// Appends one transaction of the genesis: from a fresh fuel input, one
/// output, signed by the operator. Returns the fuel input it spent.
fn submit_genesis(
    chain: &mut DevnetChain,
    devnet_id: &[u8; 16],
    operator: Hash28,
    payment: Hash28,
    lovelace: u64,
    datum: Vec<u8>,
) -> Result<OutputRef, DevnetError> {
    let fuel = next_fuel(chain, devnet_id)?;
    let tx = DevnetTx {
        inputs: vec![fuel],
        outputs: vec![DevnetOutput {
            payment,
            lovelace,
            tokens: Vec::new(),
            inline_datum: Some(datum),
        }],
        signers: vec![operator],
    };
    let height = chain.submit(tx)?;
    if chain.took_effect(height)? {
        Ok(fuel)
    } else {
        Err(DevnetError::Chain(
            "a transaction of the genesis took no effect".to_owned(),
        ))
    }
}

/// Writes the key files and the nodes' configurations. Returns the nodes
/// and the publisher keys of the manifest.
fn write_files(
    dir: &Path,
    spec: &DevnetSpec,
    keys: &Keys,
    parameter_script: &Hash28,
) -> Result<(Vec<ManifestNode>, Vec<ManifestPublisher>), DevnetError> {
    let io = |what: &'static str| move |source| DevnetError::Io { what, source };
    let Keys {
        nodes,
        ghosts,
        publishers,
    } = keys;
    let write_secret = |path: &Path, signer: &Ed25519Signer| {
        keyfile::write_new_secret(path, signer).map_err(|_| DevnetError::Key("cannot be written"))
    };
    for (signer, i) in ghosts.iter().zip(0_u16..) {
        write_secret(&dir.join(format!("keys/ghost-{i}.sk")), signer)?;
    }
    let mut manifest_publishers = Vec::new();
    for (publisher, key) in publishers {
        let key_file = publisher.key_file();
        key.write_secret(&dir.join(&key_file))?;
        manifest_publishers.push(ManifestPublisher {
            alias: publisher.topic.clone(),
            public: hex::encode(key.public_key_bytes()),
            scheme: key.scheme().name().to_owned(),
            key_file,
            held_by: publisher.holder,
        });
    }
    let mut manifest_nodes = Vec::new();
    for (signer, i) in nodes.iter().zip(0_u16..) {
        let node_dir = dir.join(format!("node-{i}"));
        fs::create_dir(&node_dir).map_err(io("a node's directory cannot be created"))?;
        write_secret(&node_dir.join("node.sk"), signer)?;
        let public = signer.public_key_bytes();
        keyfile::write_public(
            &node_dir.join("node.pub"),
            &PublicKey::from(public.to_vec()),
        )
        .map_err(|_| DevnetError::Key("cannot be written"))?;
        let held: Vec<&ManifestPublisher> = manifest_publishers
            .iter()
            .filter(|publisher| publisher.held_by == i)
            .collect();
        let text = node_toml(spec, parameter_script, i, &held);
        config::parse(&text, &node_dir).map_err(|error| DevnetError::Config {
            node: i,
            reason: error.to_string(),
        })?;
        fs::write(node_dir.join("node.toml"), &text)
            .map_err(io("a node's configuration cannot be written"))?;
        manifest_nodes.push(ManifestNode {
            index: i,
            id: hex::encode(public),
            bech32: crate::cip::bech32::encode_public_key(&public),
            config: format!("node-{i}/node.toml"),
            control: format!("unix:node-{i}/data/control.sock"),
            listen: listen(spec.base_port, i),
        });
    }

    Ok((manifest_nodes, manifest_publishers))
}

/// Where node `i` listens.
fn listen(base_port: u16, i: u16) -> String {
    if base_port == 0 {
        "127.0.0.1:0".to_owned()
    } else {
        format!("127.0.0.1:{}", base_port + i)
    }
}

/// The endpoint node `i` registers: none with a port of the system's
/// choosing.
fn endpoint(base_port: u16, i: u16) -> Option<Endpoint> {
    (base_port != 0).then(|| Endpoint {
        host: HostAddr::V4([127, 0, 0, 1]),
        port: base_port + i,
    })
}

/// The tick-denominated keys of `[recovery]` and their defaults, which
/// assume a tick of one second.
const RECOVERY_TICKS: [(&str, u64); 7] = [
    ("gap_grace_ticks", 2),
    ("request_timeout_ticks", 10),
    ("retry_ticks", 60),
    ("reask_ticks", 1800),
    ("catchup_fallback_ticks", 5),
    ("catchup_refresh_ticks", 600),
    ("snapshot_interval_ticks", 30),
];

/// The configuration of node `i`.
fn node_toml(
    spec: &DevnetSpec,
    parameter_script: &Hash28,
    i: u16,
    held: &[&ManifestPublisher],
) -> String {
    let nodes = u64::from(spec.nodes);
    let clock = match spec.clock {
        DevnetClockKind::System => "system",
        DevnetClockKind::ChainLog => "chain-log",
    };
    let poll = match spec.clock {
        DevnetClockKind::System => 200,
        DevnetClockKind::ChainLog => 20,
    };
    let population_max = (u64::from(spec.nodes) + u64::from(spec.ghosts)).max(40);
    let mut text = format!(
        r#"# Node {i} of a local devnet, written by `pubsub-node devnet init`.
# Relative paths are resolved against the directory of this file.

[node]
key_file = "node.sk"
data_dir = "data"
worker_threads = 2

[deployment]
parameter_script_hash = "{script}"

[chain]
source = "devnet"
devnet_dir = "../{CHAIN_DIR}"
devnet_clock = "{clock}"
poll_interval_ms = {poll}

[transport]
listen = "{listen}"
allow_private_addresses = true

# Every node of the devnet connects from this one host.
[transport.limits]
max_pending_per_source = {pending}
accept_rate_per_source = [{burst}, {rate}]

[profile]
pick_count = {pick_count}
admission_budget = {admission_budget}
adversarial_fraction = "1/5"
failure_target = "1/10000"
honest_downtime = "0/1"
adversary_identities = "all"
confirmation_depth = 0
population_min = 1
population_max = {population_max}
beacon_bias_bits = 0
"#,
        script = hex::encode(parameter_script),
        listen = listen(spec.base_port, i),
        pending = 4 * (nodes + 1),
        burst = 16 * nodes,
        rate = 2 * nodes,
        pick_count = spec.pick_count,
        admission_budget = spec.admission_budget,
    );
    let scaled = spec.slot_ms != 1000;
    if scaled || spec.nodes == 1 {
        text.push_str("\n[recovery]\n");
        if scaled {
            for (key, default) in RECOVERY_TICKS {
                let ticks = (default * 1000).div_ceil(spec.slot_ms);
                let _ = writeln!(text, "{key} = {ticks}");
            }
        }
        if spec.nodes == 1 {
            text.push_str("fresh_start = true\n");
        }
    }
    for publisher in held {
        let _ = write!(
            text,
            "\n[[publisher]]\nkey_file = \"../{}\"\n",
            publisher.key_file
        );
    }
    text
}

/// The registries of the devnet in `dir` as its chain holds them now.
pub fn ledger(dir: &Path, manifest: &Manifest) -> Result<DevnetLedger, DevnetError> {
    let mut chain = DevnetChain::open(
        &chain_dir(dir, manifest),
        Arc::new(crate::epoch::ManualClock::new(0)),
        Durability::NoSync,
    )?;
    DevnetLedger::scan(&mut chain, manifest)
}

#[cfg(test)]
mod tests;
