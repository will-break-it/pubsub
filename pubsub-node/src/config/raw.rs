//! The structures the text of a configuration file is parsed into.
//!
//! One structure for each table, with the keys of the file as its fields.
//! Every table refuses a key it has no field for. Nothing here is checked
//! beyond its type: a number is a number that is not negative, a choice is
//! one of its words. [`validate`](super::validate) reads these and nothing
//! else does.

use serde::de::{self, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::Deserialize;

/// Declares the structure of one table: its keys as fields, a refusal of
/// every other key, and, for the tests, the list of the keys.
macro_rules! table {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$field_meta:meta])* $field:ident: $type:ty, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct $name {
            $( $(#[$field_meta])* pub(super) $field: $type, )+
        }

        #[cfg(test)]
        impl $name {
            /// The keys the table takes.
            pub(super) const KEYS: &'static [&'static str] = &[ $( stringify!($field) ),+ ];
        }
    };
}

table! {
    /// The file.
    RawConfig {
        node: RawNode,
        deployment: RawDeployment,
        chain: RawChain,
        #[serde(default)]
        epoch: RawEpoch,
        transport: RawTransport,
        profile: RawProfile,
        #[serde(default)]
        control: RawControl,
        #[serde(default)]
        publisher: Vec<RawPublisher>,
        #[serde(default)]
        recovery: RawRecovery,
        #[serde(default)]
        log: RawLog,
    }
}

table! {
    /// `[node]`.
    RawNode {
        key_file: String,
        data_dir: String,
        worker_threads: Option<u64>,
    }
}

table! {
    /// `[deployment]`.
    RawDeployment {
        parameter_script_hash: String,
        parameter_token: Option<String>,
        network_magic: Option<u32>,
    }
}

table! {
    /// `[chain]`.
    RawChain {
        source: RawSource,
        devnet_dir: Option<String>,
        devnet_clock: Option<RawClock>,
        indexer_url: Option<String>,
        indexer_url_secondary: Option<String>,
        indexer_token_env: Option<String>,
        indexer_token_env_secondary: Option<String>,
        poll_interval_ms: Option<u64>,
    }
}

/// `chain.source`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RawSource {
    Devnet,
    Koios,
}

/// `chain.devnet_clock`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RawClock {
    System,
    ChainLog,
}

table! {
    /// `[epoch]`.
    #[derive(Default)]
    RawEpoch {
        degraded_policy: Option<RawDegraded>,
        redial_interval_slots: Option<u64>,
        max_hold_epochs: Option<u64>,
        pinned_epoch: Option<u64>,
        pinned_snapshot: Option<String>,
    }
}

/// `epoch.degraded_policy`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RawDegraded {
    Hold,
    Stop,
    Freeze,
}

table! {
    /// `[transport]`.
    RawTransport {
        listen: String,
        #[serde(default)]
        allow_private_addresses: bool,
        jitter_seed: Option<u64>,
        #[serde(default)]
        limits: RawLimits,
    }
}

table! {
    /// `[transport.limits]`. A time is in milliseconds and its key ends in
    /// `_ms`; a queue is an array of frames and bytes; a rate is an array
    /// of what may be used at once and what comes back in a second.
    #[derive(Default)]
    RawLimits {
        max_frame_payload: Option<u64>,
        max_pending_inbound: Option<u64>,
        hello_timeout_ms: Option<u64>,
        handshake_timeout_ms: Option<u64>,
        connect_timeout_ms: Option<u64>,
        dns_timeout_ms: Option<u64>,
        max_name_lookups: Option<u64>,
        dial_budget_ms: Option<u64>,
        max_endpoints_per_peer: Option<u64>,
        max_addrs_per_name: Option<u64>,
        write_timeout_ms: Option<u64>,
        close_drain_ms: Option<u64>,
        inbound_window: Option<u64>,
        control_queue: Option<RawPair>,
        data_queue: Option<RawPair>,
        recovery_queue: Option<RawPair>,
        shutdown_flush_ms: Option<u64>,
        dial_queue: Option<RawPair>,
        dial_queue_age_ms: Option<u64>,
        max_sessions: Option<u64>,
        max_inbound_sessions: Option<u64>,
        max_pending_per_source: Option<u64>,
        accept_rate_per_source: Option<RawPair>,
        ping_after_ms: Option<u64>,
        dead_after_ms: Option<u64>,
        unlinked_grace_ms: Option<u64>,
        maintenance_interval_ms: Option<u64>,
        stable_after_ms: Option<u64>,
        violation_cooloff_ms: Option<u64>,
        control_in: Option<RawPair>,
        data_in_frames: Option<RawPair>,
        data_in_bytes: Option<RawPair>,
        recovery_request_in: Option<RawPair>,
        recovery_response_in_frames: Option<RawPair>,
        recovery_response_in_bytes: Option<RawPair>,
        recovery_out_rate: Option<RawPair>,
    }
}

table! {
    /// `[profile]`. Every key is required.
    RawProfile {
        pick_count: u64,
        admission_budget: u64,
        adversarial_fraction: String,
        failure_target: String,
        honest_downtime: String,
        adversary_identities: RawAdversaries,
        confirmation_depth: u64,
        population_min: u64,
        population_max: u64,
        beacon_bias_bits: u64,
    }
}

table! {
    /// `[control]`.
    #[derive(Default)]
    RawControl {
        listen: Option<String>,
        token_file: Option<String>,
        notification_buffer: Option<u64>,
    }
}

table! {
    /// One `[[publisher]]`.
    RawPublisher {
        key_file: String,
    }
}

table! {
    /// `[recovery]`. The keys are the fields of the settings of recovery.
    #[derive(Default)]
    RawRecovery {
        gap_grace_ticks: Option<u64>,
        request_timeout_ticks: Option<u64>,
        range_peers_per_pass: Option<u64>,
        retry_ticks: Option<u64>,
        reask_ticks: Option<u64>,
        catchup_peers: Option<u64>,
        catchup_peers_max: Option<u64>,
        catchup_fallback_ticks: Option<u64>,
        catchup_refresh_ticks: Option<u64>,
        catchup_max_pages: Option<u64>,
        max_inflight_total: Option<u64>,
        max_inflight_per_peer: Option<u64>,
        backfill_window: Option<u64>,
        gap_horizon_extra_epochs: Option<u64>,
        max_gaps_per_stream: Option<u64>,
        max_streams_per_topic: Option<u64>,
        topic_rate_bytes: Option<u64>,
        topic_burst_bytes: Option<u64>,
        default_retention_epochs: Option<u64>,
        max_retention_epochs: Option<u64>,
        store_max_bytes: Option<u64>,
        stream_max_bytes: Option<u64>,
        serve_peer_capacity_bytes: Option<u64>,
        serve_peer_refill_bytes: Option<u64>,
        serve_global_capacity_bytes: Option<u64>,
        serve_global_refill_bytes: Option<u64>,
        persistence: Option<RawPersistence>,
        snapshot_interval_ticks: Option<u64>,
        fresh_start: Option<bool>,
    }
}

/// `recovery.persistence`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RawPersistence {
    Off,
    TrackerOnly,
    TrackerAndBodies,
}

table! {
    /// `[log]`.
    #[derive(Default)]
    RawLog {
        level: Option<RawLevel>,
        format: Option<RawFormat>,
    }
}

/// `log.level`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RawLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// `log.format`.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RawFormat {
    Text,
    Json,
}

/// `profile.adversary_identities`: the word `all`, or a count.
#[derive(Clone, Copy, Debug)]
pub(super) enum RawAdversaries {
    All,
    Count(u64),
}

impl<'de> Deserialize<'de> for RawAdversaries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AllOrCount;

        impl Visitor<'_> for AllOrCount {
            type Value = RawAdversaries;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("\"all\" or a whole number that is not negative")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
                if text == "all" {
                    Ok(RawAdversaries::All)
                } else {
                    Err(E::invalid_value(de::Unexpected::Str(text), &self))
                }
            }

            fn visit_i64<E: de::Error>(self, count: i64) -> Result<Self::Value, E> {
                u64::try_from(count)
                    .map(RawAdversaries::Count)
                    .map_err(|_| E::invalid_value(de::Unexpected::Signed(count), &self))
            }

            fn visit_u64<E: de::Error>(self, count: u64) -> Result<Self::Value, E> {
                Ok(RawAdversaries::Count(count))
            }
        }

        deserializer.deserialize_any(AllOrCount)
    }
}

/// An array of exactly two whole numbers that are not negative.
#[derive(Clone, Copy, Debug)]
pub(super) struct RawPair(pub(super) u64, pub(super) u64);

impl<'de> Deserialize<'de> for RawPair {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Two;

        impl<'de> Visitor<'de> for Two {
            type Value = RawPair;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of two whole numbers that are not negative")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first: u64 = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let second: u64 = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                // Whatever follows is not read into anything, and there
                // must be none of it.
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(3, &self));
                }
                Ok(RawPair(first, second))
            }
        }

        deserializer.deserialize_seq(Two)
    }
}
