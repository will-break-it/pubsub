//! What the transport asks about a peer before it spends anything on it.
//!
//! A node learns who its peers are from the node registry, not from
//! whoever connects to it. [`PeerDirectory`] is the two questions the
//! transport has about an identity, answered from what the chain reader
//! last read: where the peer can be reached, and whether it is registered
//! at all.
//!
//! The answers are read at the confirmed tip and not from an epoch's
//! snapshot, because reachability is not something the topology is derived
//! from: a node that changes its address is found again as soon as the
//! change is confirmed (CIP, "Address resolution" and "Lifecycle and the
//! registration cutoff").

use crate::chain::Endpoint;
use crate::peer::PeerId;

/// The registry's answers about one peer, for the transport.
///
/// Both answers come from memory: an implementation never waits on the
/// chain, a file or the network to give them.
pub trait PeerDirectory: Send + Sync + 'static {
    /// Where `peer` can be reached, as its registry entry at the confirmed
    /// tip lists it, most preferred first.
    ///
    /// Empty for a peer with no entry there and for one whose entry lists
    /// no endpoint. A peer that cannot be found is treated as one that
    /// does not answer.
    ///
    /// An endpoint is what the entry's operator wrote: any host name, any
    /// address. Whether an address may be dialled is decided by whoever
    /// dials, on each address a name resolves to.
    fn endpoints(&self, peer: &PeerId) -> Vec<Endpoint>;

    /// Whether `peer` has a node entry in a registry snapshot in use or at
    /// the confirmed tip.
    ///
    /// Either is enough. A node that retired after an epoch's cutoff still
    /// serves that epoch, so its key stays known for as long as the
    /// snapshot is in use; a node that registered after the cutoff may
    /// open a session before a snapshot holds it, and has no links until
    /// one does.
    ///
    /// This is a guard on what a stranger can make the transport do, and
    /// not the membership check of a link, which the node's state makes
    /// against the epoch's snapshot on every request.
    fn is_registered(&self, peer: &PeerId) -> bool;
}
