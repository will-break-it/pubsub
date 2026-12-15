//! The connection-selection strategy seam.
//!
//! A node holds logical, per-`(peer, topic)` upstream connections (message
//! sources it dials). This module owns the [`ConnectionStrategy`] trait the node
//! consults to decide which upstreams it expects to hold; the upstream-state
//! vocabulary itself is core domain state in [`crate::connection_state`].
//!
//! The trait lives here; the one concrete policy is [`Selection`] in
//! [`selection`] — the unified selection plane over two knobs (the bucket
//! count and the pick count), whose coordinate points cover every behaviour
//! the seam previously offered as named strategy kinds.

use std::collections::BTreeSet;

use crate::epoch::EpochIndex;
use crate::peer::PeerId;
use crate::strategies::view::NodeView;
use crate::topic::TopicId;

mod selection;

pub use selection::Selection;

/// The link-selection policy a node consults on a dial event.
///
/// `expected_links` is **pure and synchronous**: given the node's current
/// view (the topics it is a member of and the per-topic candidate peers it has
/// discovered), it returns the set of `(peer, topic)` links the node should
/// have dialed. Which direction the resulting links run is the *instance's*
/// role, not the trait's: the relay instance's picks are dialed as upstream
/// message sources; the publisher instance's picks as standing downstream
/// targets for the node's own publications. The node applies the result as a
/// diff — it dials every expected pair it does not already hold `Active`, and
/// never removes an entry on the strength of the strategy alone (selection
/// only adds).
///
/// The trait is the seam future iterations vary (peer sampling, topology
/// policies) and the experiments framework injects through; the crate's
/// implementor is [`Selection`].
pub trait ConnectionStrategy: Send + Sync {
    /// The expected dialed-link set given the node's read-only [`NodeView`].
    ///
    /// Reads `view.subscriptions` (the membership-derived topic set — not the
    /// registration-gated effective filter, mirroring the acceptance rule),
    /// the per-topic candidate accessors ([`NodeView::candidates_for`] /
    /// [`NodeView::candidates_len`] — the node's own id excluded at read
    /// time), and `view.epoch` (the randomness context for the edge
    /// predicate and the pick draw).
    fn expected_links(&self, view: &NodeView<'_>) -> BTreeSet<(PeerId, TopicId)>;

    /// The identity the policy was built for, if it holds one of its own
    /// and gates an edge or draws its picks with it.
    ///
    /// A node of the CIP profile is not built with a policy that answers
    /// another identity than the node's
    /// ([`Node::from_parts`](crate::Node::from_parts)). `None` unless a
    /// policy says otherwise: such a policy reads the node's identity
    /// from the view alone, or none.
    fn built_for(&self) -> Option<&PeerId> {
        None
    }

    /// Where a node of the CIP profile begins among the peers it holds a
    /// link with on `topic` when it asks them what they hold: a number no
    /// other node can predict, for the catch-up round numbered `round` of
    /// the dissemination epoch `epoch`. The node walks its peers on the
    /// topic, in the order of their keys, from the peer at this number
    /// modulo their count.
    ///
    /// The number comes from the secret the policy draws its picks with,
    /// which is why the policy is asked: the secret stays where it is
    /// held. `None` unless a policy says otherwise: such a policy holds no
    /// secret, or has no draw for the topic, and its node begins at the
    /// peer with the lowest key.
    fn catch_up_offset(&self, topic: &TopicId, epoch: EpochIndex, round: u64) -> Option<u64> {
        let _ = (topic, epoch, round);
        None
    }
}
