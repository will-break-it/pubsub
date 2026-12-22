//! The settings of recovery, their defaults and their bounds.
//!
//! Times are in ticks ([`Tick`](super::Tick)), sizes in bytes, retention in
//! complete epochs. The type carries no file format: the configuration layer
//! reads its own structure and builds this one.

use super::budget::BucketRate;
use super::{LARGEST_ACCOUNTED_BYTES, MAX_RESPONSE_BYTES, PRIORITY_RATE_BYTES, REQUEST_COST_BYTES};

/// Whether accepted messages are also kept in the node's list of received
/// deliveries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryRecord {
    /// Notify the application and append to the list of received deliveries,
    /// which grows for as long as the node runs.
    Both,
    /// Notify the application only.
    NotificationsOnly,
}

/// What recovery writes to disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceMode {
    /// Nothing. After a restart every stream is new.
    Off,
    /// The sequence tracking, the node's own publication positions and the
    /// evidence of conflicting publications, not the messages.
    TrackerOnly,
    /// The above and the cached messages with their first-acceptance epochs.
    TrackerAndBodies,
}

/// The settings of recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryConfig {
    /// How long a gap revealed by a live message may stay open before the
    /// application is told and recovery starts, in ticks. Zero declares at
    /// once.
    pub gap_grace_ticks: u64,
    /// How long a peer has to answer a request, in ticks. A busy peer is
    /// asked again after two ticks at the least, whatever this is. A peer
    /// that lets a request run out is asked for no missing range for this
    /// long, and for twice as long each time it happens again.
    pub request_timeout_ticks: u64,
    /// How many peers are asked for a missing range, one after the other,
    /// before the range is reported as not recovered and rests.
    pub range_peers_per_pass: u8,
    /// How long a range that the peers asked did not have rests before it
    /// is asked for again, and how long a catch-up round that did not
    /// open the node's numbering rests before the next begins, in ticks.
    /// A round that found no peer to ask does not rest, and neither does
    /// a range: either goes on when a peer is there.
    pub retry_ticks: u64,
    /// The longest a peer or a range is left alone after repeated failures,
    /// in ticks: a peer that keeps letting requests run out, and a range
    /// that every linked peer was asked for. A range is not left alone so
    /// while the links of its epoch are forming (`catchup_fallback_ticks`).
    pub reask_ticks: u64,
    /// How many peers a catch-up round asks.
    pub catchup_peers: u8,
    /// How many peers a catch-up round asks at most, when answers are
    /// missing. A peer that only said that it is busy is not one of them;
    /// with those, a round turns to twice as many peers at most.
    pub catchup_peers_max: u8,
    /// How long a catch-up round asks only the peers the node selected
    /// itself before it asks others, in ticks. A round that no peer has
    /// answered does not end before this and `request_timeout_ticks` have
    /// passed since it began. That is the time the links of an epoch are
    /// given to form: until it has passed since the install, a node
    /// without a link does not report that it has nobody to ask for a
    /// missing range, and a range that every linked peer was asked for is
    /// not left alone but asked for at the first tick with another link.
    /// A range for which `range_peers_per_pass` peers were asked is the
    /// exception: its pass ends at that tick, and the peer that linked
    /// since is asked when the range has rested for `retry_ticks`.
    pub catchup_fallback_ticks: u64,
    /// How long after a catch-up round that opened the node's numbering
    /// the next begins, which asks one peer, in ticks. Zero: never.
    pub catchup_refresh_ticks: u64,
    /// How many further pages of a partial catch-up answer are asked of one
    /// peer: the pages asked for after one that said that there is more.
    /// The request that begins a walk again at the lowest key is not one
    /// of them. A peer whose pages run out before it has said everything
    /// is not counted as having answered.
    ///
    /// The setting also gives a peer's walk its time: the time a peer has
    /// to answer one request, and for each of the pages above, and two
    /// more, the wait for a busy peer and one tick; 784 ticks under the
    /// defaults. A peer that is not through by then is not counted as
    /// having answered either.
    ///
    /// What a peer hands over within the setting depends on the size of
    /// the heads, because a page carries what the peer's serving
    /// allowance pays for and at most the heads of 64 publishers. Under
    /// the defaults on both sides that is the allowance's 4 MiB at once
    /// and about 128 KiB with every page after: the heads of some 16,000
    /// publishers if a head is under 2 KiB, some 8,000 at 4 KiB, some 500
    /// at 64 KiB. The nodes of a topic that holds more are never answered
    /// under the defaults, and a node that has no record of its own
    /// stream there does not publish without `fresh_start`; such a topic
    /// needs a higher setting here and a larger serving allowance at its
    /// peers.
    pub catchup_max_pages: u16,
    /// How many requests for missing ranges may be unanswered at once. The
    /// requests of the catch-up rounds are not counted: a round has its
    /// own bound in `catchup_peers_max`.
    pub max_inflight_total: u8,
    /// How many requests to one peer may be unanswered at once, those for
    /// missing ranges and those of the catch-up rounds together. A
    /// request for a range goes to a peer that has as many where the
    /// range would otherwise be asked of another peer a second time
    /// before it was asked of this one: one such request for a range at
    /// a time, and `max_inflight_total` holds for them.
    pub max_inflight_per_peer: u8,
    /// How far below a stream's head missing positions are asked for, in
    /// sequence numbers.
    pub backfill_window: u64,
    /// How many complete epochs beyond the topic's retention a position may
    /// stay missing before the node stops asking.
    pub gap_horizon_extra_epochs: u64,
    /// How many missing ranges are tracked per stream.
    pub max_gaps_per_stream: usize,
    /// How many streams are tracked per topic.
    pub max_streams_per_topic: usize,
    /// The bytes of one topic's messages the node accepts from its peers
    /// per tick, over all publishers (ADR 0074). A message counts as it
    /// does in the store. A quarter of it is allowed beside it for what
    /// the node asks its peers for. The transport writes the messages of a
    /// topic to a peer at both together a second, and lets a peer send at
    /// a rate that follows from that.
    pub topic_rate_bytes: u64,
    /// The bytes of one topic's messages the node accepts from its peers
    /// at once, over all publishers: `topic_rate_bytes` or more. Beside it
    /// are a quarter of it, and the largest answer of a peer at least, for
    /// what the node asks for, and on a restricted topic one message of
    /// the largest size for each publisher.
    pub topic_burst_bytes: u64,
    /// The retention, in complete epochs, of a topic whose registry entry
    /// states none.
    pub default_retention_epochs: u64,
    /// The longest retention the node honours, in complete epochs. A topic
    /// that asks for more is kept this long.
    pub max_retention_epochs: u64,
    /// The most bytes of messages the store holds, divided equally among the
    /// subscribed topics.
    pub store_max_bytes: u64,
    /// The most bytes of messages the store holds for one publisher on one
    /// topic.
    pub stream_max_bytes: u64,
    /// The most bytes one peer can be served in a burst.
    pub serve_peer_capacity_bytes: u64,
    /// The bytes one peer's serving allowance regains per tick.
    pub serve_peer_refill_bytes: u64,
    /// The most bytes all peers together can be served in a burst.
    pub serve_global_capacity_bytes: u64,
    /// The bytes the serving allowance of all peers together regains per
    /// tick.
    pub serve_global_refill_bytes: u64,
    /// Whether accepted messages are also kept in the list of received
    /// deliveries.
    pub delivery_record: DeliveryRecord,
    /// What is written to disk.
    pub persistence: PersistenceMode,
    /// How often the sequence tracking is written while it has changed, in
    /// ticks.
    pub snapshot_interval_ticks: u64,
    /// The operator's statement that the node's keys have never published in
    /// this deployment. With it a node that knows no earlier publication of
    /// its own starts at sequence number zero once a catch-up round on the
    /// topic has ended without having sufficed; without it such a node does
    /// not publish until a round has.
    ///
    /// A round suffices when the peers the node selected itself stand
    /// behind it and enough peers answered it; the catch-up rounds'
    /// documentation has the rule. A round can therefore end with answers
    /// and without having sufficed: beside a peer that was never heard, or
    /// with the answers of none but peers the node did not select. The
    /// setting is read then too, and a node without it stays closed
    /// although peers answered. Before a round has ended the node does not
    /// publish either way, and once a round has sufficed the setting is
    /// not read.
    pub fresh_start: bool,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            gap_grace_ticks: 2,
            request_timeout_ticks: 10,
            range_peers_per_pass: 3,
            retry_ticks: 60,
            reask_ticks: 1800,
            catchup_peers: 3,
            catchup_peers_max: 6,
            catchup_fallback_ticks: 5,
            catchup_refresh_ticks: 600,
            catchup_max_pages: 256,
            max_inflight_total: 8,
            max_inflight_per_peer: 2,
            backfill_window: 1024,
            gap_horizon_extra_epochs: 1,
            max_gaps_per_stream: 64,
            max_streams_per_topic: 65_536,
            topic_rate_bytes: 262_144,
            topic_burst_bytes: 1_048_576,
            default_retention_epochs: 2,
            max_retention_epochs: 64,
            store_max_bytes: 536_870_912,
            stream_max_bytes: 16_777_216,
            serve_peer_capacity_bytes: 4_194_304,
            serve_peer_refill_bytes: 65_536,
            serve_global_capacity_bytes: 16_777_216,
            serve_global_refill_bytes: 1_048_576,
            delivery_record: DeliveryRecord::Both,
            persistence: PersistenceMode::Off,
            snapshot_interval_ticks: 30,
            fresh_start: false,
        }
    }
}

/// Why a [`RecoveryConfig`] was refused.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum RecoveryConfigError {
    /// A setting is below its minimum.
    #[error("{name} must be at least {min}")]
    TooSmall {
        /// The setting, by its field name.
        name: &'static str,
        /// The smallest value it may take.
        min: u64,
    },
    /// A setting is above its maximum.
    #[error("{name} must be at most {max}")]
    TooLarge {
        /// The setting, by its field name.
        name: &'static str,
        /// The largest value it may take.
        max: u64,
    },
    /// A topic is allowed more bytes a tick than at once: the budget never
    /// holds more than the latter, and the rest would have no effect.
    #[error("topic_rate_bytes must not exceed topic_burst_bytes")]
    RateExceedsBurst,
    /// One stream is allowed more bytes than the whole store.
    #[error("stream_max_bytes must not exceed store_max_bytes")]
    StreamExceedsStore,
    /// A catch-up round may ask fewer peers at most than it asks to begin
    /// with.
    #[error("catchup_peers_max must be at least catchup_peers")]
    CatchUpPeerBounds,
}

/// The smallest `stream_max_bytes`: two of the largest messages, so that a
/// stream can hold both of two conflicting publications, of either version.
pub const MIN_STREAM_MAX_BYTES: u64 = 2 * LARGEST_ACCOUNTED_BYTES;

/// The smallest `topic_rate_bytes`: twice what a restricted topic has
/// written first ([`PRIORITY_RATE_BYTES`]), so that a peer's session
/// allowance, which follows from the topics' rates, covers both.
pub const MIN_TOPIC_RATE_BYTES: u64 = 2 * PRIORITY_RATE_BYTES;

/// The largest `topic_rate_bytes`: 64 MiB.
pub const MAX_TOPIC_RATE_BYTES: u64 = 67_108_864;

/// The smallest `topic_burst_bytes`: what the publishers of a restricted
/// topic have in common is half of it, and holds one message of the
/// largest size.
pub const MIN_TOPIC_BURST_BYTES: u64 = 2 * LARGEST_ACCOUNTED_BYTES;

/// The largest `topic_burst_bytes`: 256 MiB.
pub const MAX_TOPIC_BURST_BYTES: u64 = 268_435_456;

/// The smallest `serve_peer_capacity_bytes`: one request with the largest
/// response.
pub const MIN_SERVE_PEER_CAPACITY_BYTES: u64 = MAX_RESPONSE_BYTES as u64 + REQUEST_COST_BYTES;

/// The smallest `serve_global_capacity_bytes`: twice the smallest capacity
/// of one peer, because the allowance of all peers together is divided in
/// two halves, one for the peers the node selected itself and one for the
/// peers it admitted, and each half must cover one request with the largest
/// response.
pub const MIN_SERVE_GLOBAL_CAPACITY_BYTES: u64 = 2 * MIN_SERVE_PEER_CAPACITY_BYTES;

impl RecoveryConfig {
    /// Check every bound. The first setting found out of bounds, in the
    /// order of the fields, is the one reported; the three relations
    /// between settings are checked after the bounds of each.
    ///
    /// At least 1: `request_timeout_ticks`, `range_peers_per_pass`,
    /// `retry_ticks`, `reask_ticks`, `catchup_peers`, `max_inflight_total`,
    /// `max_inflight_per_peer`, `backfill_window`, `max_gaps_per_stream`,
    /// `max_streams_per_topic`, `default_retention_epochs`,
    /// `max_retention_epochs`. `stream_max_bytes` at least
    /// [`MIN_STREAM_MAX_BYTES`], `topic_rate_bytes` from
    /// [`MIN_TOPIC_RATE_BYTES`] to [`MAX_TOPIC_RATE_BYTES`],
    /// `topic_burst_bytes` from [`MIN_TOPIC_BURST_BYTES`] to
    /// [`MAX_TOPIC_BURST_BYTES`], `serve_peer_capacity_bytes` at least
    /// [`MIN_SERVE_PEER_CAPACITY_BYTES`], `serve_global_capacity_bytes` at
    /// least [`MIN_SERVE_GLOBAL_CAPACITY_BYTES`]. `topic_rate_bytes` at most
    /// `topic_burst_bytes`; `stream_max_bytes` at most `store_max_bytes`;
    /// `catchup_peers_max` at least `catchup_peers`.
    pub fn validate(&self) -> Result<(), RecoveryConfigError> {
        let minimums: [(&'static str, u64, u64); 17] = [
            ("request_timeout_ticks", self.request_timeout_ticks, 1),
            (
                "range_peers_per_pass",
                u64::from(self.range_peers_per_pass),
                1,
            ),
            ("retry_ticks", self.retry_ticks, 1),
            ("reask_ticks", self.reask_ticks, 1),
            ("catchup_peers", u64::from(self.catchup_peers), 1),
            ("max_inflight_total", u64::from(self.max_inflight_total), 1),
            (
                "max_inflight_per_peer",
                u64::from(self.max_inflight_per_peer),
                1,
            ),
            ("backfill_window", self.backfill_window, 1),
            (
                "max_gaps_per_stream",
                saturating_u64(self.max_gaps_per_stream),
                1,
            ),
            (
                "max_streams_per_topic",
                saturating_u64(self.max_streams_per_topic),
                1,
            ),
            (
                "topic_rate_bytes",
                self.topic_rate_bytes,
                MIN_TOPIC_RATE_BYTES,
            ),
            (
                "topic_burst_bytes",
                self.topic_burst_bytes,
                MIN_TOPIC_BURST_BYTES,
            ),
            ("default_retention_epochs", self.default_retention_epochs, 1),
            ("max_retention_epochs", self.max_retention_epochs, 1),
            (
                "stream_max_bytes",
                self.stream_max_bytes,
                MIN_STREAM_MAX_BYTES,
            ),
            (
                "serve_peer_capacity_bytes",
                self.serve_peer_capacity_bytes,
                MIN_SERVE_PEER_CAPACITY_BYTES,
            ),
            (
                "serve_global_capacity_bytes",
                self.serve_global_capacity_bytes,
                MIN_SERVE_GLOBAL_CAPACITY_BYTES,
            ),
        ];
        for (name, value, min) in minimums {
            if value < min {
                return Err(RecoveryConfigError::TooSmall { name, min });
            }
        }
        for (name, value, max) in [
            (
                "topic_rate_bytes",
                self.topic_rate_bytes,
                MAX_TOPIC_RATE_BYTES,
            ),
            (
                "topic_burst_bytes",
                self.topic_burst_bytes,
                MAX_TOPIC_BURST_BYTES,
            ),
        ] {
            if value > max {
                return Err(RecoveryConfigError::TooLarge { name, max });
            }
        }
        if self.topic_rate_bytes > self.topic_burst_bytes {
            return Err(RecoveryConfigError::RateExceedsBurst);
        }
        if self.stream_max_bytes > self.store_max_bytes {
            return Err(RecoveryConfigError::StreamExceedsStore);
        }
        if self.catchup_peers_max < self.catchup_peers {
            return Err(RecoveryConfigError::CatchUpPeerBounds);
        }
        Ok(())
    }

    /// The budget of one topic, over all its publishers.
    pub(super) fn topic_budget(&self) -> BucketRate {
        BucketRate {
            capacity: self.topic_burst_bytes,
            refill: self.topic_rate_bytes,
        }
    }

    /// The retention, in complete epochs, of a message on a topic whose
    /// registry entry states `topic_retention`: that value, or
    /// `default_retention_epochs` if the entry states none, held to at least
    /// one epoch and at most `max_retention_epochs`.
    #[must_use]
    pub fn retention_for(&self, topic_retention: Option<u64>) -> u64 {
        let longest = self.max_retention_epochs.max(1);
        topic_retention
            .unwrap_or(self.default_retention_epochs)
            .clamp(1, longest)
    }
}

/// A count as a `u64`; a count no `u64` can say is the largest.
fn saturating_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        DeliveryRecord, PersistenceMode, RecoveryConfig, RecoveryConfigError,
        MIN_SERVE_GLOBAL_CAPACITY_BYTES, MIN_SERVE_PEER_CAPACITY_BYTES, MIN_STREAM_MAX_BYTES,
        MIN_TOPIC_RATE_BYTES,
    };

    // ---- defaults ---------------------------------------------------------

    // Written out a second time: a default is what an operator gets without
    // asking, so a change to one has to be made in two places.
    #[test]
    fn the_defaults_are_the_documented_values() {
        let expected = RecoveryConfig {
            gap_grace_ticks: 2,
            request_timeout_ticks: 10,
            range_peers_per_pass: 3,
            retry_ticks: 60,
            reask_ticks: 1800,
            catchup_peers: 3,
            catchup_peers_max: 6,
            catchup_fallback_ticks: 5,
            catchup_refresh_ticks: 600,
            catchup_max_pages: 256,
            max_inflight_total: 8,
            max_inflight_per_peer: 2,
            backfill_window: 1024,
            gap_horizon_extra_epochs: 1,
            max_gaps_per_stream: 64,
            max_streams_per_topic: 65_536,
            topic_rate_bytes: 256 * 1024,
            topic_burst_bytes: 1024 * 1024,
            default_retention_epochs: 2,
            max_retention_epochs: 64,
            store_max_bytes: 512 * 1024 * 1024,
            stream_max_bytes: 16 * 1024 * 1024,
            serve_peer_capacity_bytes: 4 * 1024 * 1024,
            serve_peer_refill_bytes: 64 * 1024,
            serve_global_capacity_bytes: 16 * 1024 * 1024,
            serve_global_refill_bytes: 1024 * 1024,
            delivery_record: DeliveryRecord::Both,
            persistence: PersistenceMode::Off,
            snapshot_interval_ticks: 30,
            fresh_start: false,
        };
        assert_eq!(RecoveryConfig::default(), expected);
    }

    #[test]
    fn the_default_configuration_is_valid() {
        assert_eq!(RecoveryConfig::default().validate(), Ok(()));
    }

    // ---- minimums ---------------------------------------------------------

    /// Every setting with a minimum: its name, how to set it, the minimum.
    type Setter = fn(&mut RecoveryConfig, u64);

    fn narrow<T: TryFrom<u64>>(value: u64) -> T
    where
        T::Error: std::fmt::Debug,
    {
        T::try_from(value).expect("the test value fits the field")
    }

    const MINIMUMS: [(&str, Setter, u64); 17] = [
        (
            "request_timeout_ticks",
            |c, v| c.request_timeout_ticks = v,
            1,
        ),
        (
            "range_peers_per_pass",
            |c, v| c.range_peers_per_pass = narrow(v),
            1,
        ),
        ("retry_ticks", |c, v| c.retry_ticks = v, 1),
        ("reask_ticks", |c, v| c.reask_ticks = v, 1),
        ("catchup_peers", |c, v| c.catchup_peers = narrow(v), 1),
        (
            "max_inflight_total",
            |c, v| c.max_inflight_total = narrow(v),
            1,
        ),
        (
            "max_inflight_per_peer",
            |c, v| c.max_inflight_per_peer = narrow(v),
            1,
        ),
        ("backfill_window", |c, v| c.backfill_window = v, 1),
        (
            "max_gaps_per_stream",
            |c, v| c.max_gaps_per_stream = narrow(v),
            1,
        ),
        (
            "max_streams_per_topic",
            |c, v| c.max_streams_per_topic = narrow(v),
            1,
        ),
        ("topic_rate_bytes", |c, v| c.topic_rate_bytes = v, 32_768),
        ("topic_burst_bytes", |c, v| c.topic_burst_bytes = v, 147_168),
        (
            "default_retention_epochs",
            |c, v| c.default_retention_epochs = v,
            1,
        ),
        ("max_retention_epochs", |c, v| c.max_retention_epochs = v, 1),
        ("stream_max_bytes", |c, v| c.stream_max_bytes = v, 147_168),
        (
            "serve_peer_capacity_bytes",
            |c, v| c.serve_peer_capacity_bytes = v,
            262_656,
        ),
        (
            "serve_global_capacity_bytes",
            |c, v| c.serve_global_capacity_bytes = v,
            525_312,
        ),
    ];

    #[test]
    fn the_derived_minimums_have_their_values() {
        // Two messages of 65,536 payload bytes with an SLH-DSA signature,
        // each accounted with 256 more and the 7,792 bytes its signature
        // is longer than an Ed25519 one.
        assert_eq!(MIN_STREAM_MAX_BYTES, 2 * (65_536 + 256 + 7_792));
        // One request (512) with the largest response (262,144).
        assert_eq!(MIN_SERVE_PEER_CAPACITY_BYTES, 262_144 + 512);
        // That for each of the two halves of the shared allowance.
        assert_eq!(MIN_SERVE_GLOBAL_CAPACITY_BYTES, 2 * (262_144 + 512));
    }

    #[test]
    fn every_minimum_is_accepted_at_its_value_and_refused_one_below() {
        for (name, set, min) in MINIMUMS {
            // The lowest rate goes with every burst.
            let mut at = RecoveryConfig {
                topic_rate_bytes: MIN_TOPIC_RATE_BYTES,
                ..RecoveryConfig::default()
            };
            set(&mut at, min);
            assert_eq!(at.validate(), Ok(()), "{name} at its minimum {min}");

            let mut below = RecoveryConfig::default();
            set(&mut below, min - 1);
            assert_eq!(
                below.validate(),
                Err(RecoveryConfigError::TooSmall { name, min }),
                "{name} one below its minimum {min}",
            );
        }
    }

    #[test]
    fn the_budget_of_a_topic_has_a_maximum() {
        let maximums: [(&str, Setter, u64); 2] = [
            (
                "topic_rate_bytes",
                |c, v| c.topic_rate_bytes = v,
                64 * 1024 * 1024,
            ),
            (
                "topic_burst_bytes",
                |c, v| c.topic_burst_bytes = v,
                256 * 1024 * 1024,
            ),
        ];
        for (name, set, max) in maximums {
            let mut config = RecoveryConfig {
                topic_burst_bytes: 256 * 1024 * 1024,
                ..RecoveryConfig::default()
            };
            set(&mut config, max);
            assert_eq!(config.validate(), Ok(()), "{name} at its maximum");
            set(&mut config, max + 1);
            assert_eq!(
                config.validate(),
                Err(RecoveryConfigError::TooLarge { name, max })
            );
        }
        assert_eq!(
            RecoveryConfigError::TooLarge {
                name: "topic_rate_bytes",
                max: 67_108_864
            }
            .to_string(),
            "topic_rate_bytes must be at most 67108864"
        );
    }

    #[test]
    fn every_minimum_is_refused_at_zero() {
        for (name, set, min) in MINIMUMS {
            let mut zero = RecoveryConfig::default();
            set(&mut zero, 0);
            assert_eq!(
                zero.validate(),
                Err(RecoveryConfigError::TooSmall { name, min }),
                "{name} at zero",
            );
        }
    }

    // The settings for which zero has a meaning, or that only slow the node
    // down, have no minimum.
    #[test]
    fn the_settings_without_a_minimum_may_be_zero() {
        let config = RecoveryConfig {
            gap_grace_ticks: 0,
            catchup_fallback_ticks: 0,
            catchup_refresh_ticks: 0,
            catchup_max_pages: 0,
            gap_horizon_extra_epochs: 0,
            serve_peer_refill_bytes: 0,
            serve_global_refill_bytes: 0,
            snapshot_interval_ticks: 0,
            ..RecoveryConfig::default()
        };
        assert_eq!(config.validate(), Ok(()));
    }

    #[test]
    fn a_setting_below_its_minimum_is_reported_before_a_later_one() {
        let config = RecoveryConfig {
            retry_ticks: 0,
            backfill_window: 0,
            stream_max_bytes: 0,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            config.validate(),
            Err(RecoveryConfigError::TooSmall {
                name: "retry_ticks",
                min: 1
            }),
        );
    }

    #[test]
    fn a_setting_below_its_minimum_is_reported_before_a_broken_relation() {
        let config = RecoveryConfig {
            max_retention_epochs: 0,
            topic_rate_bytes: 200_001,
            topic_burst_bytes: 200_000,
            store_max_bytes: 200_000,
            stream_max_bytes: 200_001,
            catchup_peers: 4,
            catchup_peers_max: 3,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            config.validate(),
            Err(RecoveryConfigError::TooSmall {
                name: "max_retention_epochs",
                min: 1
            }),
        );
        // And of the three relations, the topic's budget first, and the
        // store's before the peers'.
        let relations_only = RecoveryConfig {
            max_retention_epochs: 1,
            ..config
        };
        assert_eq!(
            relations_only.validate(),
            Err(RecoveryConfigError::RateExceedsBurst)
        );
        let last_two = RecoveryConfig {
            topic_rate_bytes: 200_000,
            ..relations_only
        };
        assert_eq!(
            last_two.validate(),
            Err(RecoveryConfigError::StreamExceedsStore)
        );
    }

    // ---- relations between settings ---------------------------------------

    // A budget never holds more than its burst, so a higher rate would
    // have no effect: whoever sets one is told.
    #[test]
    fn a_topic_is_allowed_no_more_a_tick_than_at_once() {
        let equal = RecoveryConfig {
            topic_rate_bytes: 1_048_576,
            topic_burst_bytes: 1_048_576,
            ..RecoveryConfig::default()
        };
        assert_eq!(equal.validate(), Ok(()));

        let above = RecoveryConfig {
            topic_rate_bytes: 1_048_577,
            ..equal
        };
        assert_eq!(above.validate(), Err(RecoveryConfigError::RateExceedsBurst));
    }

    #[test]
    fn a_stream_may_be_allowed_the_whole_store_and_no_more() {
        let equal = RecoveryConfig {
            store_max_bytes: 200_000,
            stream_max_bytes: 200_000,
            ..RecoveryConfig::default()
        };
        assert_eq!(equal.validate(), Ok(()));

        let above = RecoveryConfig {
            store_max_bytes: 200_000,
            stream_max_bytes: 200_001,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            above.validate(),
            Err(RecoveryConfigError::StreamExceedsStore)
        );
    }

    // A store too small for the smallest stream is refused through the
    // stream bound's two rules: no value of `stream_max_bytes` satisfies both.
    #[test]
    fn a_store_below_the_smallest_stream_cannot_be_configured() {
        let fits_the_store = RecoveryConfig {
            store_max_bytes: MIN_STREAM_MAX_BYTES - 1,
            stream_max_bytes: MIN_STREAM_MAX_BYTES - 1,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            fits_the_store.validate(),
            Err(RecoveryConfigError::TooSmall {
                name: "stream_max_bytes",
                min: MIN_STREAM_MAX_BYTES
            }),
        );
        let large_enough = RecoveryConfig {
            store_max_bytes: MIN_STREAM_MAX_BYTES - 1,
            stream_max_bytes: MIN_STREAM_MAX_BYTES,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            large_enough.validate(),
            Err(RecoveryConfigError::StreamExceedsStore)
        );
    }

    #[test]
    fn a_round_may_ask_as_many_peers_at_most_as_at_first_and_no_fewer() {
        let equal = RecoveryConfig {
            catchup_peers: 4,
            catchup_peers_max: 4,
            ..RecoveryConfig::default()
        };
        assert_eq!(equal.validate(), Ok(()));

        let fewer = RecoveryConfig {
            catchup_peers: 4,
            catchup_peers_max: 3,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            fewer.validate(),
            Err(RecoveryConfigError::CatchUpPeerBounds)
        );
    }

    // ---- messages ---------------------------------------------------------

    #[test]
    fn an_error_names_the_setting_and_its_bound() {
        let too_small = RecoveryConfigError::TooSmall {
            name: "stream_max_bytes",
            min: 147_168,
        };
        assert_eq!(
            too_small.to_string(),
            "stream_max_bytes must be at least 147168"
        );
        assert_eq!(
            RecoveryConfigError::RateExceedsBurst.to_string(),
            "topic_rate_bytes must not exceed topic_burst_bytes",
        );
        assert_eq!(
            RecoveryConfigError::StreamExceedsStore.to_string(),
            "stream_max_bytes must not exceed store_max_bytes",
        );
        assert_eq!(
            RecoveryConfigError::CatchUpPeerBounds.to_string(),
            "catchup_peers_max must be at least catchup_peers",
        );
    }

    // ---- retention --------------------------------------------------------

    #[test]
    fn retention_is_the_topics_or_the_default_held_between_one_and_the_longest() {
        let config = RecoveryConfig::default();
        // No retention stated: the default.
        assert_eq!(config.retention_for(None), 2);
        // Stated and in range: as stated.
        assert_eq!(config.retention_for(Some(1)), 1);
        assert_eq!(config.retention_for(Some(5)), 5);
        assert_eq!(config.retention_for(Some(64)), 64);
        // Below one: one. Above the longest: the longest.
        assert_eq!(config.retention_for(Some(0)), 1);
        assert_eq!(config.retention_for(Some(65)), 64);
        assert_eq!(config.retention_for(Some(u64::MAX)), 64);
    }

    #[test]
    fn the_default_retention_is_held_to_the_longest_too() {
        let config = RecoveryConfig {
            default_retention_epochs: 9,
            max_retention_epochs: 4,
            ..RecoveryConfig::default()
        };
        assert_eq!(config.retention_for(None), 4);
        assert_eq!(config.retention_for(Some(3)), 3);
    }

    // A configuration that was never validated still gives a retention.
    #[test]
    fn a_longest_retention_of_zero_gives_one_epoch() {
        let config = RecoveryConfig {
            default_retention_epochs: 0,
            max_retention_epochs: 0,
            ..RecoveryConfig::default()
        };
        assert_eq!(config.retention_for(None), 1);
        assert_eq!(config.retention_for(Some(7)), 1);
    }

    proptest! {
        #[test]
        fn retention_is_always_at_least_one_and_at_most_the_longest(
            stated in proptest::option::of(prop_oneof![0u64..200, any::<u64>()]),
            default in prop_oneof![0u64..200, any::<u64>()],
            longest in prop_oneof![0u64..200, any::<u64>()],
        ) {
            let config = RecoveryConfig {
                default_retention_epochs: default,
                max_retention_epochs: longest,
                ..RecoveryConfig::default()
            };
            let retention = config.retention_for(stated);
            let wanted = stated.unwrap_or(default);
            prop_assert!(retention >= 1);
            prop_assert!(retention <= longest.max(1));
            if (1..=longest).contains(&wanted) {
                prop_assert_eq!(retention, wanted);
            }
        }

        // Any settings at or above every minimum, with the two relations
        // held, are valid: there is no bound the table above does not list.
        #[test]
        fn settings_at_or_above_every_minimum_are_valid(
            raises in proptest::collection::vec(0u64..1000, 17),
            store_extra in 0u64..1_000_000,
            peers_extra in 0u8..5,
            free in proptest::collection::vec(0u64..10_000, 8),
        ) {
            let mut config = RecoveryConfig::default();
            for ((_, set, min), raise) in MINIMUMS.iter().zip(&raises) {
                // The narrow fields hold a u8: stay inside it.
                set(&mut config, min + raise % 200);
            }
            config.store_max_bytes = config.stream_max_bytes + store_extra;
            config.catchup_peers_max = config.catchup_peers + peers_extra;
            config.gap_grace_ticks = free[0];
            config.catchup_fallback_ticks = free[1];
            config.catchup_refresh_ticks = free[2];
            config.catchup_max_pages = u16::try_from(free[3]).expect("below 10 000");
            config.gap_horizon_extra_epochs = free[4];
            config.serve_peer_refill_bytes = free[5];
            config.serve_global_refill_bytes = free[6];
            config.snapshot_interval_ticks = free[7];
            prop_assert_eq!(config.validate(), Ok(()));
        }
    }
}
