//! Recovery: the message cache and what is built on it.
//!
//! The CIP has a node cache the messages it accepts for a retention window
//! counted in epochs, and makes that one cache serve duplicate suppression,
//! the two-content ceiling on conflicting publications, and the recovery of
//! messages a node missed. This module holds the parts of that which need no
//! access to the node's state:
//!
//! - [`types`]: what names a stream ([`StreamKey`]), a range of sequence
//!   numbers ([`SeqRange`]), and what the application is told
//!   ([`AppNotification`], through a [`NotificationSink`]).
//! - [`config`]: [`RecoveryConfig`], every setting with its default and the
//!   bounds [`RecoveryConfig::validate`] enforces.
//! - `store`: the message store. Bodies by hash; per stream and sequence
//!   number at most two contents; expiry by epoch; byte bounds per stream and
//!   per topic.
//! - `tracker`: what a node knows of each stream beyond the bodies it
//!   holds. Which positions it accepted, which are missing, which it gave
//!   up; the contents accepted at a few positions whose bodies are gone;
//!   the stream's acceptance allowance.
//! - `chain`: the parent-hash checks between a message and its
//!   neighbours in the store.
//! - `serve`: what a node answers a request with from its store, and the
//!   allowance a peer draws on when it asks.
//! - [`wire`]: the recovery exchange, the two requests a node sends a
//!   linked peer for messages it missed and the answer to each
//!   ([`RecoveryMessage`]), and their bodies as a session carries them.
//! - `Recovery`: what a node in the CIP profile holds of all this, its
//!   settings, its store, its tracks, what it may still serve and the
//!   last tick it was told. The acceptance point that reads and writes
//!   it, and the handler that answers a peer's request, are part of the
//!   node's state transitions.
//!
//! The constants below are part of the recovery exchange: both ends respect
//! them, so they are not configuration.

mod chain;
pub mod config;
mod serve;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "six readers of the store have no caller yet: first_epoch, min_first_epoch, len, bytes, topic_bytes and stream_bytes are read by the status report and persistence"
    )
)]
mod store;
mod tracker;
pub mod types;
pub mod wire;

use crate::cip::message::MAX_ENCODED_LEN;

pub(crate) use chain::check_edges;
pub use config::{DeliveryRecord, PersistenceMode, RecoveryConfig, RecoveryConfigError};
pub(crate) use serve::{
    catch_up_response_bytes, range_response_bytes, serve_heads, serve_range, Charge, PeerClass,
    ServeBudget, ServeLimits,
};
pub(crate) use store::{accounted_size, MessageStore};
pub(crate) use tracker::{Contents, SlotClass, StreamTrack, TrackEvent, TrackLimits, Tracks};
pub use types::{
    AppNotification, ChainCheck, Delivery, DeliverySource, EquivocationEvidence, GapEntry,
    NotificationSink, RecoveryStatus, SeqRange, StreamKey, Tick, UnrecoverableReason,
};
pub use wire::{
    CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, RecoveryMessage, ResponseStatus,
};

/// The most sequence numbers one range request may cover.
pub const MAX_RANGE_LEN: u64 = 64;

/// The most messages in the run of a range response, and in its list of
/// conflicting messages.
pub const MAX_RUN_MESSAGES: usize = 64;

/// The most publishers one catch-up response covers. Each may have two
/// conflicting heads, so a response holds at most twice as many messages.
pub const MAX_HEAD_PUBLISHERS: usize = 64;

/// The most messages in one catch-up response: two for each publisher it
/// covers.
pub const MAX_HEAD_MESSAGES: usize = 2 * MAX_HEAD_PUBLISHERS;

/// The most bytes of messages in one response: the sum of the sizes of the
/// messages it carries.
pub const MAX_RESPONSE_BYTES: usize = 262_144;

// A responder must supply both of two conflicting heads, so two messages of
// the largest encoded size have to fit one response. Checked when the crate
// is compiled.
const _: () = assert!(2 * MAX_ENCODED_LEN <= MAX_RESPONSE_BYTES);

/// What a request costs the peer that sends it, in bytes of its serving
/// allowance, before any message is served.
pub const REQUEST_COST_BYTES: u64 = 512;

/// What a stored message counts for beyond its payload, in bytes: the store
/// accounts a message as its payload length plus this.
pub const STORED_OVERHEAD_BYTES: u64 = 256;

/// The most bytes of messages one publisher can have accepted on one topic
/// in a burst: the capacity of the stream's acceptance allowance. A message
/// counts as it does in the store, its payload length plus
/// [`STORED_OVERHEAD_BYTES`]. A constant of the implementation, not a
/// setting.
pub const ACCEPT_BUCKET_CAPACITY: u64 = 1_048_576;

/// The bytes a stream's acceptance allowance regains per tick: one message
/// of the largest payload.
pub const ACCEPT_BUCKET_REFILL: u64 = 65_792;

/// The part of a stream's acceptance allowance that is kept from what the
/// node knows to be the stream's past: half of it. A message for a gap the
/// application was told of, for a position the node gave up, or with a
/// second content for an accepted position is accepted only if the
/// allowance covers it and this much more. A message above the stream's
/// head, and one for a gap still in its grace period, may use all of it.
/// A constant of the implementation, not a setting.
pub const ACCEPT_HEAD_RESERVE: u64 = ACCEPT_BUCKET_CAPACITY / 2;

/// The recovery state of a node: its settings, the message store they
/// bound, and what it tracks of each stream. A node in the CIP profile has
/// one; a node in the prototype profile has none and keeps its set of
/// message hashes.
pub(crate) struct Recovery {
    /// The settings, as validated when the node entered the CIP profile.
    pub(crate) config: RecoveryConfig,
    /// The messages the node has accepted and still holds.
    pub(crate) store: MessageStore,
    /// The streams the node tracks, by topic and publisher.
    pub(crate) tracks: Tracks,
    /// What the node may still serve its peers in this epoch.
    pub(crate) serve: ServeBudget,
    /// The latest tick the slot clock told the node. It never goes back.
    pub(crate) now: Tick,
}

impl Recovery {
    /// The recovery state of a node that has accepted nothing, with a store
    /// bounded as `config` says.
    pub(crate) fn new(config: RecoveryConfig) -> Self {
        let store = MessageStore::new(config.store_max_bytes, config.stream_max_bytes);
        let serve = ServeBudget::new(ServeLimits::of(&config));
        Self {
            config,
            store,
            tracks: Tracks::default(),
            serve,
            now: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_HEAD_PUBLISHERS, MAX_RANGE_LEN, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
        REQUEST_COST_BYTES, STORED_OVERHEAD_BYTES,
    };
    use crate::cip::message::MAX_ENCODED_LEN;

    // Both ends of an exchange must hold the same values, so they are
    // written out here a second time.
    #[test]
    fn the_exchange_constants_have_their_values() {
        assert_eq!(MAX_RANGE_LEN, 64);
        assert_eq!(MAX_RUN_MESSAGES, 64);
        assert_eq!(MAX_HEAD_PUBLISHERS, 64);
        assert_eq!(MAX_RESPONSE_BYTES, 262_144);
        assert_eq!(REQUEST_COST_BYTES, 512);
        assert_eq!(STORED_OVERHEAD_BYTES, 256);
    }

    // A run can name as many messages as a request can name sequence
    // numbers, and the largest encoded message is the size the response
    // bound was chosen against.
    #[test]
    fn a_run_covers_a_whole_range_and_the_largest_message_is_65_728_bytes() {
        assert_eq!(u64::try_from(MAX_RUN_MESSAGES), Ok(MAX_RANGE_LEN));
        assert_eq!(MAX_ENCODED_LEN, 65_728);
    }
}
