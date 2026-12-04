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
//!
//! The constants below are part of the recovery exchange: both ends respect
//! them, so they are not configuration.

pub mod config;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the store has no caller until the acceptance point exists"
    )
)]
mod store;
pub mod types;

use crate::cip::message::MAX_ENCODED_LEN;

pub use config::{DeliveryRecord, PersistenceMode, RecoveryConfig, RecoveryConfigError};
pub use types::{
    AppNotification, ChainCheck, Delivery, DeliverySource, EquivocationEvidence, GapEntry,
    NotificationSink, RecoveryStatus, SeqRange, StreamKey, Tick, UnrecoverableReason,
};

/// The most sequence numbers one range request may cover.
pub const MAX_RANGE_LEN: u64 = 64;

/// The most messages in the run of a range response, and in its list of
/// conflicting messages.
pub const MAX_RUN_MESSAGES: usize = 64;

/// The most publishers one catch-up response covers. Each may have two
/// conflicting heads, so a response holds at most twice as many messages.
pub const MAX_HEAD_PUBLISHERS: usize = 64;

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
