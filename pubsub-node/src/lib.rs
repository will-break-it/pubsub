#![forbid(unsafe_code)]
//! `pubsub_node` — minimal scaffold for a decentralized pub/sub node.
//!
//! The crate exposes:
//!
//! - [`Node`] — a network participant that originates and observes messages.
//!   [`Node::new`] builds a node of the prototype profile, which follows two
//!   registry streams. [`Node::from_parts`] builds a node of the CIP profile
//!   from its [`NodeParts`]: the reference implementation's node, which is
//!   handed its epochs by two producers the caller attaches,
//!   [`epoch::slot_ticker`] and [`chain::follower_loop`].
//! - [`Network`], [`InMemoryNetwork`], [`NetworkHandle`] — the routing layer
//!   that connects nodes within a single process.
//! - [`PeerId`] — the identity type for addressing peers: an alias-derived
//!   mock key in the prototype profile, a raw Ed25519 public key in the CIP
//!   profile ([`PeerId::from_ed25519`], [`PeerId::from_bech32`]).
//! - [`TopicId`] — the topic carried on every [`Message`]: a name, or a
//!   32-byte identifier.
//! - [`Message`], [`SignedMessage`], [`PlainMessage`], [`MessagePayload`] —
//!   the protocol-message hierarchy. [`Message`] is a `#[non_exhaustive]` enum;
//!   [`Message::Dissemination`] carries a [`SignedMessage`] (signed-over
//!   [`PlainMessage`] content plus a signature, with a [`TopicId`], a
//!   [`PublisherId`], and a [`MessagePayload`] body — a
//!   [`MessagePayload::Ping`] or application bytes,
//!   [`MessagePayload::Opaque`]), and one connection variant per
//!   [`HandshakeKind`] ([`Message::RelayConnection`] /
//!   [`Message::PublisherConnection`] / [`Message::SymmetricConnection`])
//!   carries a [`ConnectionMessage`] (a signed [`PlainConnection`] — the
//!   carried emitter plus a [`ConnectionAction`]; the handshake kind is bound
//!   into the preimage). Those three are the prototype profile's handshakes.
//!   The CIP profile has one, [`Message::Link`], carrying a [`LinkMessage`]
//!   (a signed [`PlainLink`]: the emitter, a [`ConnectionAction`] and the
//!   epoch index, signed for one recipient in one deployment), and one
//!   more variant, [`Message::Recovery`], for the recovery exchange.
//! - [`LinkKind`], [`LinkKey`], [`LinkState`],
//!   [`ConnectionStrategy`], [`Selection`],
//!   [`ConnectionAcceptanceStrategy`], [`UnifiedAcceptance`] —
//!   the logical-link vocabulary: a node holds per-`(topic, peer, kind)` links
//!   in two directions (upstream sources, downstream targets); injected
//!   selection strategies dial relay and publisher links on a dial event, and
//!   injected acceptance strategies decide which inbound requests to accept.
//!   Read the topology per class via [`Node::upstream_relays`] /
//!   [`Node::downstream_relays`] / [`Node::upstream_publishers`] /
//!   [`Node::downstream_publishers`].
//! - [`NodeStrategies`], [`BucketRule`], [`PickRule`], [`CapRule`],
//!   [`CipStrategyParams`] — the strategy set a node is built with. A seam's
//!   bucket count, pick count and admission budget are each a fixed value or
//!   looked up from the topic's population; [`NodeStrategies::cip`] builds
//!   the CIP profile's set, with the CIP's bucket table and small-topic rule.
//! - [`crypto`] — the [`Signer`]/[`Verifier`] trait pair and the byte-newtype
//!   types they operate over ([`PublicKey`], [`PrivateKey`], [`Signature`],
//!   [`MessageHash`], [`Timestamp`]); [`crypto::mock`] holds the prototype
//!   profile's mock pair, [`crypto::ed25519`] the CIP profile's
//!   [`Ed25519Signer`] and [`Ed25519Verifier`] with [`parse_public_key`], the
//!   one way untrusted bytes become a key, and [`crypto::keyfile`] the key
//!   files.
//! - [`cip`] — the CIP's byte constructions as pure functions over raw bytes:
//!   the domain tags, the length prefix, the published message (signature
//!   input, hash, CBOR form), the relay gate, the bucket table with the
//!   small-topic rule, the topic identifier derivation, the link handshake's
//!   signature input, the registration proof, and the Bech32 text form of a
//!   key. None of the prototype profile's protocol bytes pass through them.
//! - [`chain`] — what the node reads from a Cardano chain, as values and pure
//!   functions with no I/O: positions on the chain and the parts of a
//!   transaction the registry reader looks at; Plutus Data, the value an
//!   inline datum holds, with a decoder that bounds what untrusted bytes can
//!   make it do; the three datums (the parameters, a node registration, a
//!   topic registration) decoded against their layouts; and the digest of a
//!   registry snapshot, with the fold of the publication policies confirmed
//!   after an epoch's cutoff into what they leave permitted. Beside them,
//!   and the one part that reads and writes files: the chain of a devnet
//!   ([`chain::DevnetChain`]), a log that every process of the devnet reads
//!   by the same rules and any of them may append to. With the `indexer`
//!   feature there is a second part that performs I/O: `chain::koios`, the
//!   chain of a Cardano network read over HTTP from a Koios indexer. Over
//!   those, the follower ([`chain::FollowerCore`]): polled, it reads the
//!   confirmed part of a chain and gives the inputs of each epoch, the
//!   narrowings and the endpoints of the registered nodes; the loop that
//!   polls it for a node ([`chain::follower_loop`]); and the address book
//!   ([`chain::AddressBook`]), where the transport asks what was read.
//! - [`PeerDirectory`] — the two questions the transport has about a peer
//!   before it spends anything on it: where the registry says the peer can
//!   be reached, and whether it is registered at all.
//! - [`TcpNetwork`] — the network of a node of the CIP profile: one
//!   authenticated session with each peer the node's state addresses and
//!   with each registered peer that addresses it, over TCP, carrying the
//!   protocol messages of [`wire`] in frames that are authenticated one by
//!   one. It is made with a [`TcpConfig`], whose [`TransportLimits`] bound
//!   what a peer or a stranger can make it hold or wait for, and reports
//!   what it has counted as [`TransportStats`]. It keeps one session with
//!   a peer, tells the node when a session it held ended, writes the link
//!   messages ahead of everything else, and writes what waits before a
//!   node that shuts down closes. What a peer may send in a given time
//!   is bounded, and a peer of which nothing is heard loses its session.
//!   The sessions it holds are bounded in number, and one more takes the
//!   place of one that carries no link; a registered peer the node has no
//!   use for is not answered; and what a dial did not reach is left alone
//!   for a time that doubles. No node is run on it yet.
//! - [`EpochContext`], [`EpochIndex`], [`EpochRandomness`] — the dissemination
//!   epoch a node is in: its index and the randomness the gate and the pick
//!   draw hash. A prototype-profile node's `u64` epoch nonce is the randomness
//!   made of the nonce's eight little-endian bytes, at index zero.
//! - [`epoch`] — beside those three: the schedule that says which slots each
//!   epoch covers and where its registration cutoff lies, the two sources of
//!   epoch randomness (a deterministic one for a devnet, the ledger epoch
//!   nonce for a Cardano network) with the derivation of the randomness,
//!   the wall clock with the slot a time falls in, the ticker that tells a
//!   node each slot ([`epoch::slot_ticker`]), and the values the chain
//!   reader hands to the node's state: the registry snapshot an epoch is
//!   derived from, the inputs of one epoch, and what the chain has confirmed
//!   since.
//! - [`Profile`], [`CipProfile`], [`DeploymentId`] — the byte constructions a
//!   node speaks: the prototype's own, which the experiments run on, or the
//!   CIP's, bound to one deployment. [`Profile::message_hash`] and
//!   [`Profile::sign_message`] hash and sign a [`PlainMessage`] under either.
//! - [`recovery`] — the values of message recovery: a stream
//!   ([`StreamKey`]), a range of sequence numbers ([`SeqRange`]), what the
//!   application is told ([`AppNotification`], through a
//!   [`NotificationSink`]), the settings ([`RecoveryConfig`]), and the
//!   exchange by which a node asks a linked peer for messages it missed
//!   ([`RecoveryMessage`]: a [`CatchUpRequest`] or a [`RangeRequest`], and
//!   the [`CatchUpResponse`] or [`RangeResponse`] that answers it). A node
//!   in the CIP profile answers the requests of its linked peers from its
//!   store, within an allowance for each peer and one for itself.
//! - [`wire`] — the bytes of one protocol message as a session between two
//!   nodes carries it: a deterministic CBOR array of a kind and a body, with
//!   a strict decoder for bytes that come from a peer. A published message
//!   is the CIP's message array; a link handshake message and the four
//!   messages of the recovery exchange have bodies of their own; a kind
//!   the code does not know is skipped.
//! - [`Event`], [`EventQueue`] — the node's single event queue. Producers push
//!   [`Event`]s via a cloned [`EventQueue`]; the node drains them in one loop.
//! - [`ReceivedDelivery`] — one observed delivery returned by
//!   [`Node::received_messages`].
//! - [`DropCause`] — why the node dropped a message: the check of the
//!   message path or of the link handshake that refused it.
//! - [`EpochConfig`], [`EpochPhase`], [`EpochStatus`] — the epoch engine of
//!   the CIP profile: its settings, where a node stands with respect to its
//!   epochs, and what it reports of the epoch it installed. The engine is
//!   fed by [`Event::SlotTick`] and [`Event::EpochInputs`], and by the
//!   chain reader's [`Event::TipView`] and [`Event::ChainStatus`]. A node
//!   reports it through [`Node::epoch_status`] and [`Node::epoch_context`].
//! - [`ConfigError`], [`NetworkError`], [`NodeError`], [`PeerIdError`],
//!   [`TopicIdError`], [`ProfileError`] — typed failure modes.
//! - [`config`], [`NodeConfig`] — the configuration file of a node of the
//!   reference implementation: one TOML file, read once
//!   ([`config::load`]), in which a key the format does not know is an
//!   error, the deployment's published profile has no default, and the
//!   profile's digest ([`config::ProfileSection::digest`]) is one value
//!   that operators of a deployment can compare.
//! - [`cli`] — the commands of the `pubsub-node` binary, as functions the
//!   binary's `main` dispatches to: `key` (`generate`, `show` and
//!   `registration-proof`: a new secret key file, the public key of one,
//!   and the proof that binds a key to an operator credential), `run` (a
//!   node from its configuration file, until it is asked to stop), and
//!   `prototype`, the single-process command of the prototype profile
//!   with the flags it always had.
//! - [`runtime`] — what the process around a node of the reference
//!   implementation is assembled from: [`runtime::start`] builds a node
//!   from its configuration and returns it running, its local interface
//!   bound, and [`runtime::RunningNode::shutdown`] stops it with a
//!   `Terminated` notice on every link. [`runtime::NotificationHub`] is the
//!   [`NotificationSink`] of a node with a local interface: a ring of the
//!   latest notifications, each with a cursor, that the node's loop never
//!   waits on.
//! - [`control`] — the local interface, protocol 1: lines of JSON over a
//!   Unix socket or a loopback TCP socket, by which an application on the
//!   node's machine publishes, reads the node's notifications and status,
//!   and asks what the node holds of a stream.
//!   [`control::ControlServer`] is the node's side, answered through a
//!   [`NodeHandle`]; [`control::ControlClient`] the application's.

pub mod chain;
pub mod cip;
pub mod cli;
pub mod config;
mod connection_state;
pub mod control;
pub mod crypto;
pub mod devnet;
pub mod epoch;
mod error;
mod event;
#[cfg(feature = "experiments")]
pub mod experiments;
mod message;
mod network;
mod node;
mod peer;
mod profile;
mod received;
pub mod recovery;
pub mod runtime;
mod state;
mod strategies;
mod subscription_registry;
mod topic;
mod topic_registry;
pub mod wire;

pub use config::NodeConfig;
pub use connection_state::{LinkKey, LinkKind, LinkState};
pub use crypto::ed25519::{parse_public_key, Ed25519KeyError, Ed25519Signer, Ed25519Verifier};
pub use crypto::mock::{derive_public, KeyPair, MockCryptoScheme, TestSigner, TestVerifier};
pub use crypto::scheme::SignatureScheme;
pub use crypto::{
    MessageHash, PrivateKey, PublicKey, Signature, Signer, Timestamp, Verifier, VerifyError,
};
pub use epoch::{EpochContext, EpochIndex, EpochRandomness};
pub use error::{ConfigError, NetworkError, NodeError};
pub use event::{Event, EventQueue, SignedBack};
pub use message::{
    ConnectionAction, ConnectionMessage, HandshakeKind, LinkMessage, Message, MessagePayload,
    PlainConnection, PlainLink, PlainMessage, PublisherId, SignedMessage,
};
pub use network::{
    InMemoryNetwork, Network, NetworkHandle, PeerDirectory, QueueBound, Rate, SessionFlow,
    SessionPolicy, TcpConfig, TcpNetwork, TopicFlow, TransportError, TransportLimits,
    TransportStats,
};
pub use node::{Node, NodeHandle, NodeParts};
pub use peer::{PeerId, PeerIdError};
pub use profile::{CipProfile, DeploymentId, DeploymentIdError, Profile, ProfileError};
pub use received::{Origin, ReceivedDelivery};
pub use recovery::{
    AppNotification, CatchUpRequest, CatchUpResponse, ChainCheck, Delivery, DeliveryRecord,
    DeliverySource, EquivocationEvidence, GapEntry, NotificationSink, PersistenceMode,
    PublishBlocked, RangeRequest, RangeResponse, RecoveryConfig, RecoveryConfigError,
    RecoveryMessage, RecoveryStatus, ResponseStatus, SeqRange, StreamKey, UnrecoverableReason,
};
pub use state::{
    CoreStatus, DropCause, EpochConfig, EpochPhase, EpochPin, EpochStatus, EpochView, FrozenStatus,
    LinkStatus, PolicyKind, PopulationRange, PublishOutcome, PublishRejection, RetainedPage,
    TopicStatus, MAX_REVOKED_SHOWN,
};
pub use strategies::acceptance::{Admission, ConnectionAcceptanceStrategy, UnifiedAcceptance};
pub use strategies::config::{
    selection_seed_bytes, AcceptanceParams, CipStrategyParams, NodeStrategies, SelectionParams,
    StrategyConfigError,
};
pub use strategies::connection::{ConnectionStrategy, Selection};
pub use strategies::edge::{is_valid_edge, is_valid_edge_publisher, is_valid_edge_sym};
pub use strategies::fanout::{
    FanoutStrategy, FanoutStrategyKind, ForwardToAll, ForwardToRelays, UnknownFanoutStrategy,
};
pub use strategies::rules::{BucketRule, CapRule, PickRule};
pub use strategies::view::NodeView;
pub use subscription_registry::{
    InMemorySubscriptionRegistry, MembershipEvent, MembershipSnapshot, MembershipWatch,
    SubscriptionRegistry, SubscriptionRegistryControl, SubscriptionRegistryError,
};
pub use topic::{TopicId, TopicIdError};
pub use topic_registry::{
    InMemoryTopicRegistry, OpenRule, PublicationPolicy, TopicRegistry, TopicRegistryControl,
    TopicRegistryError, TopicRegistryEvent, TopicRegistryWatch, TopicSnapshot,
};
