use std::path::PathBuf;

use crate::crypto::PublicKey;
use crate::peer::PeerId;
use crate::profile::ProfileError;
use crate::wire::WireError;

/// Failure modes returned by the readers of TOML files: the loaders of the
/// in-memory registries
/// ([`InMemorySubscriptionRegistry::from_file`](crate::InMemorySubscriptionRegistry::from_file),
/// [`InMemoryTopicRegistry::from_file`](crate::InMemoryTopicRegistry::from_file))
/// and the reader of a node's configuration file
/// ([`config::load`](crate::config::load)).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The configuration file could not be read from disk.
    #[error("failed to read config file {path:?}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The contents of a registry file could not be parsed as TOML
    /// matching its schema. The error's `Display` chain includes line and
    /// column, and the line of the file the parser stopped at.
    ///
    /// A node's configuration file is never refused with this variant,
    /// which repeats what the file holds: see [`Syntax`](Self::Syntax).
    /// The `prototype` command, which is handed any file as a registry
    /// file, prints such a refusal as a `Syntax` too, and not as it is.
    #[error("failed to parse TOML config {path:?}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },

    /// The text of a node's configuration file is not a configuration: it
    /// is not TOML, a table has a key it does not take or lacks one it
    /// needs, or a value is not of the type of its key. A command also
    /// prints the [`Parse`](Self::Parse) of a registry file in this form.
    ///
    /// Nothing the file holds as a value is in the error, neither in its
    /// message nor in its debug form: what is handed to a node as its
    /// configuration may be a key file or a token file, and a secret may
    /// have been written where a file's name belongs. A key that no table
    /// takes is named, and so is one that is missing or stated twice.
    #[error("failed to parse TOML config {path:?}{}: {message}", at_line(*.at))]
    Syntax {
        /// The file.
        path: PathBuf,
        /// The line and the column the parser stopped at, each counted
        /// from 1, the column in characters. `None` where the parser
        /// names no place.
        at: Option<(usize, usize)>,
        /// What is wrong there, without a value of the file.
        message: String,
    },

    /// A subscription-list entry parsed successfully but its `node_id` failed
    /// the [`PeerId`] validation rules.
    #[error("invalid node id in subscription-list file: {0}")]
    InvalidPeer(String),

    /// An entry parsed successfully but a topic value — a subscription-list
    /// `topics` element or a topic-registry `id` — failed the
    /// [`TopicId`](crate::TopicId) validation rules.
    #[error("invalid topic id: {0}")]
    InvalidTopic(String),

    /// Two entries in a subscription-list file declared the same `node_id`.
    #[error("duplicate subscription-list entry for node id {0}")]
    DuplicateSubscriptionEntry(String),

    /// Two entries in a topic-registry file declared the same topic `id`.
    #[error("duplicate topic-registry entry for topic id {0}")]
    DuplicateTopicEntry(String),

    /// A `publishers` entry in a topic-registry file was not valid lowercase
    /// hex decoding to public-key bytes.
    #[error("invalid publisher key in topic-registry file: {0}")]
    InvalidPublisherKey(String),

    /// A setting of a node's configuration file has a value it does not
    /// take. `key` is the setting as the file writes it, table first.
    #[error("{key}: {reason}")]
    Invalid {
        /// The setting.
        key: &'static str,
        /// What the setting takes.
        reason: String,
    },

    /// A setting that the chain source of a node's configuration file
    /// needs is not stated.
    #[error("{key} is required when chain.source = \"{source_kind}\"")]
    MissingFor {
        /// The setting.
        key: &'static str,
        /// The chain source, as the file names it.
        source_kind: &'static str,
    },

    /// A setting is stated that the chain source of a node's configuration
    /// file does not take.
    #[error("{key} is not allowed when chain.source = \"{source_kind}\"")]
    NotAllowedFor {
        /// The setting.
        key: &'static str,
        /// The chain source, as the file names it.
        source_kind: &'static str,
    },

    /// A node's configuration file names the indexer, and this build
    /// cannot read one.
    #[error("this build has no indexer support; rebuild with the `indexer` feature to use chain.source = \"koios\"")]
    IndexerNotBuilt,

    /// A node's configuration file is longer than a configuration file
    /// may be. It was not parsed.
    #[error("config file {path:?} is longer than {limit} bytes")]
    FileTooLarge {
        /// The file.
        path: PathBuf,
        /// The most bytes a configuration file may have.
        limit: usize,
    },
}

/// " at line L, column C", or nothing for no place.
fn at_line(at: Option<(usize, usize)>) -> String {
    at.map_or_else(String::new, |(line, column)| {
        format!(" at line {line}, column {column}")
    })
}

/// Failure modes returned by [`Network`](crate::Network) implementations.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// Two peers attempted to register the same id on the same network.
    #[error("peer id {0} is already registered on this network")]
    DuplicateRegistration(PeerId),

    /// The message has no encoding a network that sends bytes could give
    /// it: it is a value of the prototype profile, or its payload is above
    /// the limit.
    #[error("message has no wire encoding: {0}")]
    NotEncodable(WireError),

    /// The network has shut down: it sends and delivers nothing more.
    #[error("the network has shut down")]
    Closed,

    /// The identity a node registers under is not the key its network
    /// signs its sessions with. Every session the network opened would
    /// prove another identity than the node's.
    #[error("node identity {0} does not match the transport's signing key")]
    IdentityMismatch(PeerId),
}

/// Failure modes from [`Node`](crate::Node) construction and sends.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Network(#[from] NetworkError),

    /// The node's identifier does not match its signing key — the configured
    /// identity and the signer disagree, so every control message the node
    /// emitted would be rejected by its peers. Surfaced at construction before
    /// any registration or background activity.
    #[error("node identity {0} does not match its signing key")]
    IdentityMismatch(PeerId),

    /// A link strategy handed to a node of the CIP profile was built for
    /// another identity than the node's. It would gate the links the node
    /// asks for and admits by that other identity, and the node's peers,
    /// which check the node's own key, would refuse what it asks for.
    #[error("the link strategies of node {0} were built for another identity")]
    StrategyIdentityMismatch(PeerId),

    /// The node cannot be put in the CIP profile: its strategies, its
    /// identity or its recovery settings are not what that profile
    /// requires.
    #[error(transparent)]
    Profile(#[from] ProfileError),

    /// The signer handed to a node of the CIP profile does not sign as
    /// that profile's identities do: its signature does not verify as an
    /// Ed25519 signature of the node's identity key. Every message the
    /// node signed would be dropped by its peers.
    #[error("the node's signer does not produce Ed25519 signatures of the node's identity key")]
    SignerNotEd25519,

    /// The verifier handed to a node of the CIP profile does not verify
    /// Ed25519 signatures: it refuses a valid one, or takes one over other
    /// bytes than were signed. The node would accept messages nobody
    /// signed, or none at all.
    #[error("the node's verifier does not verify Ed25519 signatures")]
    VerifierNotEd25519,

    /// A signer handed to a node of the CIP profile for a publisher key
    /// does not sign as that profile's keys do: its signature does not
    /// verify as an Ed25519 signature of the key it names. The node would
    /// refuse every publication under that key.
    #[error("the signer of publisher key {0} does not produce Ed25519 signatures of that key")]
    LocalSignerNotEd25519(PublicKey),

    /// A signer handed to a node of the CIP profile for a publisher key of
    /// another scheme than Ed25519 does not sign as the scheme's keys do:
    /// its signature does not verify under the scheme as a signature of
    /// the key it names.
    #[error("the signer of publisher key {key} does not produce {scheme} signatures of that key")]
    LocalSignerNotOfItsScheme {
        /// The key the signer names.
        key: PublicKey,
        /// The scheme it says it signs under.
        scheme: crate::crypto::scheme::SignatureScheme,
    },
}
