//! What the transport asks about a peer before it spends anything on it.
//!
//! A node learns who its peers are from the node registry, not from
//! whoever connects to it. [`PeerDirectory`] is the two questions the
//! transport has about an identity, answered from what the chain reader
//! last read: where the peer can be reached, and whether it is registered
//! at all.
//!
//! [`SessionPolicy`] is the two questions it has for the node itself:
//! whether a session with a peer has any use to the node as it stands,
//! and which peers the node holds links with. The first is asked before a
//! peer that opens a connection is answered; the second before a session
//! is closed to make room for another.
//!
//! It also says how much of a topic's messages goes over a session.
//!
//! The answers are read at the confirmed tip and not from an epoch's
//! snapshot, because reachability is not something the topology is derived
//! from: a node that changes its address is found again as soon as the
//! change is confirmed (CIP, "Address resolution" and "Lifecycle and the
//! registration cutoff").

use std::collections::BTreeSet;

use crate::chain::Endpoint;
use crate::peer::PeerId;
use crate::topic::TopicId;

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

/// The node's answers about its peers, for the transport: what a
/// registered identity needs beside its registration to hold a session,
/// and whose session is never closed for want of room.
///
/// The node's shell implements it over the node's state and answers from
/// the state as its last transition left it, not from a copy. Both answers
/// come from memory. Neither decides anything about a link: the node's
/// state puts every request to the checks of the link handshake, whatever
/// was answered here.
///
/// It answers two questions more, on how much of a topic is written and
/// taken; they have an answer that sets no bound.
pub trait SessionPolicy: Send + Sync + 'static {
    /// Whether a session with `peer` has any use to the node now: the
    /// node holds a link with it or is dialling it, the two share a topic
    /// on which their pair passes the gate, or both are members of a topic
    /// in an epoch the node has prepared and not entered yet.
    ///
    /// A registered peer for which this does not hold is not answered.
    fn admissible(&self, peer: &PeerId) -> bool;

    /// The peers the node holds a link with, in either direction and any
    /// state, a dial that is pending among them. The session of a peer
    /// named here is never closed to make room for another, and such a
    /// peer is never told that the node has no room.
    fn linked(&self) -> BTreeSet<PeerId>;

    /// How the messages of `topic` are written to a peer; `None` if the
    /// node has no budget for its topics, and they are written as they
    /// come.
    fn topic_flow(&self, _topic: &TopicId) -> Option<TopicFlow> {
        None
    }

    /// What the node lets `peer` send of published messages in all: what
    /// it may take of the topics it holds a link with it on, added up.
    /// `None` if it holds none, or has no budget for its topics.
    fn session_flow(&self, _peer: &PeerId) -> Option<SessionFlow> {
        None
    }
}

/// What a node may take of one topic, as the transport paces it: the
/// topic's budget with what is kept beside it for single publishers and
/// for recovery (ADR 0074).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopicFlow {
    /// The bytes a second.
    pub rate: u64,
    /// The bytes at once.
    pub burst: u64,
    /// Whether the topic lists its publishers. The first messages of such
    /// a topic in a second are written before all others.
    pub restricted: bool,
}

/// What a node may take of the topics one session carries, added up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionFlow {
    /// The bytes a second.
    pub rate: u64,
    /// The bytes at once.
    pub burst: u64,
}
