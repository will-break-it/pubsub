use std::path::PathBuf;

use crate::crypto::PublicKey;
use crate::peer::PeerId;
use crate::profile::ProfileError;
use crate::wire::WireError;

/// Failure modes returned by the TOML file loaders of the in-memory
/// registries ([`InMemorySubscriptionRegistry::from_file`](crate::InMemorySubscriptionRegistry::from_file),
/// [`InMemoryTopicRegistry::from_file`](crate::InMemoryTopicRegistry::from_file)).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The configuration file could not be read from disk.
    #[error("failed to read config file {path:?}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The file's contents could not be parsed as TOML matching the
    /// node-config schema. The error's `Display` chain includes line and
    /// column.
    #[error("failed to parse TOML config {path:?}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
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
}
