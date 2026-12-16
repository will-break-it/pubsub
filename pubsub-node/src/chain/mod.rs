//! Reading the registries from the chain.
//!
//! The node's registries and its parameters are outputs on a Cardano chain,
//! each with its content in an inline datum. This module holds what is
//! needed to read them, from the bytes up:
//!
//! - [`types`]: positions on the chain and the parts of a transaction the
//!   reader looks at.
//! - [`plutus_data`]: Plutus Data, the value an inline datum holds, with a
//!   bounded decoder for untrusted bytes and an encoder.
//! - [`datum`]: the three datums (the parameters, a node registration, a
//!   topic registration) as typed values, each decoded from Plutus Data
//!   against its layout and encoded to it.
//! - [`source`]: the questions the reader asks of whatever the chain is read
//!   from, and the error such a source answers with.
//! - [`memory`]: a chain held in memory, written by calls, with rollbacks.
//! - [`devnet`]: a devnet's chain, kept in a file that every process of
//!   the devnet reads by the same rules and any of them may append to.
//! - `koios`: a Cardano network's chain, read over HTTP from a Koios
//!   indexer. Compiled only with the `indexer` feature, which adds the
//!   HTTP client and a TLS stack.
//! - [`index`]: the registries as the chain's transactions leave them, and
//!   the rules by which an output at a registry counts as an entry.
//! - [`snapshot`]: the snapshot an epoch is derived from, built from the
//!   registries at its cutoff; the snapshot's digest; and the fold of the
//!   policy states confirmed after the cutoff into the epoch's narrowings.
//! - [`follower`]: what turns a source into the inputs of epochs, poll by
//!   poll: the confirmed horizon, the registries at each registration
//!   cutoff, the narrowings, the endpoints, and what is said when the
//!   chain cannot be read or its confirmed history changes. And the loop
//!   that polls it for a node and hands the node what each poll gave.
//! - [`address_book`]: what the follower last read about who is registered
//!   and where each node can be reached, held where the transport can ask.
//!
//! Nothing here knows the node's state, and only two parts perform I/O:
//! [`devnet`] reads and writes the files of a devnet's chain, and `koios`
//! asks an indexer. The rest is values and functions over them; the
//! follower asks its questions of whatever source it is handed and keeps
//! no time of its own. One function knows the node's event queue and
//! waits: [`follower_loop`], which a node runs as one of its producers.

pub mod address_book;
pub mod cross_check;
pub mod datum;
pub mod devnet;
pub mod follower;
pub mod index;
#[cfg(feature = "indexer")]
pub mod koios;
pub mod memory;
pub mod plutus_data;
pub mod snapshot;
pub mod source;
pub mod types;

pub use address_book::AddressBook;
pub use cross_check::CrossChecked;
pub use datum::{
    decode_node, decode_parameters, decode_topic, encode_node, encode_parameters, encode_topic,
    Authority, BeaconSource, Credential, DatumError, DatumPolicy, Endpoint, HandOver, HostAddr,
    NodeDatum, NodeEntryState, ParametersDatum, PendingChange, PqRoot, PublisherEntry,
    TopicAuthority, TopicDatum, TopicEntryState, MAX_ENDPOINTS,
};
pub use devnet::{
    devnet_tx_hash, DevnetChain, DevnetGenesis, DevnetOutput, DevnetTx, Durability, Held,
};
pub use follower::{follower_loop, FollowerConfig, FollowerCore, FollowerOutput};
pub use index::{
    Applied, CipRules, DeploymentConfig, OutOfOrder, RegistryIndex, RegistryRules, RegistryView,
    ViewError,
};
#[cfg(feature = "indexer")]
pub use koios::{KoiosClient, KoiosConfig, KoiosConfigError, KoiosGenesis, KoiosTip};
pub use memory::{MemoryChain, MemoryOutput, MemoryTx};
pub use plutus_data::{CborFault, PlutusData};
pub use snapshot::{
    build_snapshot, publication_policy, snapshot_digest, snapshot_from_layout, snapshot_layout,
    NarrowingAccumulator, SnapshotError,
};
pub use source::{ChainError, ChainSource};
pub use types::{
    BlockRef, ChainTx, ClockAnchor, Hash28, Hash32, NetworkKind, OutputRef, Slot, Token, TxOutput,
    TxPosition,
};
