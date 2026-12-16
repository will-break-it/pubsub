//! From the text of a file to a [`NodeConfig`]: every value in its range,
//! every relation between two settings held, every path resolved.
//!
//! A refusal names the key as the file writes it (`profile.pick_count`)
//! and says what the key takes. The first setting found wrong, in the
//! order of the tables below, is the one reported.

use std::net::{Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::raw::{
    RawAdversaries, RawChain, RawClock, RawConfig, RawControl, RawDegraded, RawDeployment,
    RawEpoch, RawFormat, RawLevel, RawLimits, RawLog, RawNode, RawPair, RawPersistence, RawProfile,
    RawPublisher, RawRecovery, RawSource, RawTransport,
};
use super::{
    AdversaryIdentities, Build, ChainSection, ControlAddr, ControlSection, DeploymentSection,
    DevnetClockKind, LogFormat, LogSection, NodeConfig, NodeSection, ProfileSection, Ratio,
    TransportSection, MAX_BEACON_BIAS_BITS, MAX_CONFIG_BYTES, MAX_PUBLISHERS, MAX_SETTING_MS,
    MAX_WORKER_THREADS, MIN_CARDANO_CONFIRMATION_DEPTH, MIN_FRAME_PAYLOAD,
    NOTIFICATION_BUFFER_RANGE,
};
use crate::chain::Hash28;
use crate::epoch::{DegradedPolicy, EpochIndex};
use crate::error::ConfigError;
use crate::network::{QueueBound, Rate, TransportLimits, MIN_PING_AFTER};
use crate::recovery::{DeliveryRecord, PersistenceMode, RecoveryConfig};
use crate::state::{EpochConfig, EpochPin, PopulationRange};
use crate::wire::MAX_FRAME_PAYLOAD;

/// How long a devnet's reader waits between two readings, unless the file
/// says.
const DEVNET_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// How long an indexer's reader waits between two readings, unless the
/// file says.
const KOIOS_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How many notifications the local interface keeps, unless the file says.
const DEFAULT_NOTIFICATION_BUFFER: usize = 4_096;

/// The most handshakes or sessions a file may allow at once.
const MAX_SESSION_COUNT: usize = 65_536;

/// The most name lookups a file may allow in flight.
const MAX_NAME_LOOKUPS: usize = 1_024;

/// The most endpoints of a peer, or addresses of a name, a file may have a
/// dial look at.
const MAX_DIAL_TARGETS: usize = 64;

/// The most frames a file may let wait in one queue or window.
const MAX_QUEUE_FRAMES: usize = 1_048_576;

/// The most bytes a file may let wait in one queue: one gibibyte.
const MAX_QUEUE_BYTES: usize = 1_073_741_824;

/// The greatest burst and the greatest pace of a rate.
const MAX_RATE: u64 = 1 << 40;

/// The longest name of an environment variable a file may state.
const MAX_ENV_NAME_LEN: usize = 128;

/// The longest asset name of a token, in bytes.
const MAX_ASSET_NAME_LEN: usize = 32;

/// Parses `text` and checks it. `base` resolves relative paths, `origin`
/// is the file an error names, and `build` says what this build can do.
pub(super) fn parse_at(
    text: &str,
    base: &Path,
    origin: &Path,
    build: Build,
) -> Result<NodeConfig, ConfigError> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: origin.to_path_buf(),
            limit: MAX_CONFIG_BYTES,
        });
    }
    let raw: RawConfig =
        toml::from_str(text).map_err(|error| not_a_configuration(text, origin, &error))?;
    validate(raw, base, build)
}

/// The refusal of text the parser did not read into the tables of a
/// configuration.
///
/// The parser's own error is not kept. It holds the whole text and shows
/// the line it stopped at, and the text of a file that is not a
/// configuration can be a secret: a key file or a token file named by
/// mistake, or a token written under a key of the wrong name or type.
/// What is kept is the place and the parser's sentence without the value
/// it found.
fn not_a_configuration(text: &str, origin: &Path, error: &toml::de::Error) -> ConfigError {
    ConfigError::Syntax {
        path: origin.to_path_buf(),
        at: error.span().map(|span| line_and_column(text, span.start)),
        message: without_values(error.message()),
    }
}

/// A refusal by a reader of a TOML file as it can be written where what
/// the file holds must not be: a terminal, a log.
///
/// The loaders of the prototype profile's registry files refuse text
/// their parser did not read with [`ConfigError::Parse`], which holds the
/// parser's own error and so the text. A command is handed any file as a
/// registry file, a secret key file among them. Such a refusal is given
/// back as [`ConfigError::Syntax`]: the file, the place and the parser's
/// sentence without the value it found, as for a node's configuration.
/// Every other refusal is given back as it is.
pub(crate) fn without_the_text(error: ConfigError) -> ConfigError {
    match error {
        ConfigError::Parse { path, source } => ConfigError::Syntax {
            path,
            at: place_said(&source),
            message: without_values(source.message()),
        },
        other => other,
    }
}

/// The line and the column a parser's error names, each counted from 1.
///
/// The error keeps the text it refused and gives back neither the text
/// nor the line: it gives a place in bytes, and writes the line and the
/// column in the first line of its own text, "TOML parse error at line L,
/// column C". They are read from there. Two numbers are all that is taken
/// from that text; an error that names no place, or one that words the
/// line otherwise, has none.
fn place_said(error: &toml::de::Error) -> Option<(usize, usize)> {
    let said = error.to_string();
    let place = said
        .lines()
        .next()?
        .strip_prefix("TOML parse error at line ")?;
    let (line, column) = place.split_once(", column ")?;
    Some((line.parse().ok()?, column.parse().ok()?))
}

/// The line and the column of the byte at `offset` in `text`, each counted
/// from 1, the column in characters.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let before = text.as_bytes().get(..offset).unwrap_or(text.as_bytes());
    let mut lines = before.split(|byte| *byte == b'\n');
    // What is before the place on its own line. A character is one byte
    // that does not continue another.
    let characters = lines
        .next_back()
        .unwrap_or_default()
        .iter()
        .filter(|byte| **byte & 0xc0 != 0x80)
        .count();
    (
        lines.count().saturating_add(1),
        characters.saturating_add(1),
    )
}

/// The sentences of the parser that repeat the value they refuse: each
/// goes on with the value and ends in what was expected in its place.
const REPEATS_A_VALUE: [&str; 3] = ["invalid type: ", "invalid value: ", "unknown variant `"];

/// A parser's sentence without the value of the file it repeats, on one
/// line.
///
/// Of a sentence that repeats a value only its end is kept, from the last
/// "expected": what a key takes is the program's text, and a value that
/// holds the word itself is before that end. Every other sentence names
/// keys and tables at the most, and is kept.
fn without_values(message: &str) -> String {
    let said = if REPEATS_A_VALUE
        .iter()
        .any(|start| message.starts_with(start))
    {
        message.rsplit_once(", expected ").map_or_else(
            || "a value its key does not take".to_owned(),
            |(_, expected)| format!("expected {expected}"),
        )
    } else {
        message.to_owned()
    };
    said.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

fn validate(raw: RawConfig, base: &Path, build: Build) -> Result<NodeConfig, ConfigError> {
    let node = node_section(&raw.node, base)?;
    let chain = chain_section(raw.chain, base, build)?;
    let deployment = deployment_section(raw.deployment, &chain)?;
    let epoch = epoch_config(&raw.epoch)?;
    let transport = transport_section(&raw.transport)?;
    let profile = profile_section(&raw.profile, &chain)?;
    let control = control_section(raw.control, base, &node.data_dir)?;
    let publishers = publisher_files(raw.publisher, base)?;
    keys_apart(&node, &control, &publishers)?;
    let recovery = recovery_config(&raw.recovery)?;
    let log = log_section(&raw.log);
    Ok(NodeConfig {
        node,
        deployment,
        chain,
        epoch,
        transport,
        profile,
        control,
        publishers,
        recovery,
        log,
    })
}

// ---------------------------------------------------------------------
// What every table uses.

fn invalid(key: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        key,
        reason: reason.into(),
    }
}

/// `value`, if it is between `min` and `max`, both included.
fn within(key: &'static str, value: u64, min: u64, max: u64) -> Result<u64, ConfigError> {
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(invalid(key, format!("must be between {min} and {max}")))
    }
}

/// A count between `min` and `max`, both included.
fn count(key: &'static str, value: u64, min: usize, max: usize) -> Result<usize, ConfigError> {
    usize::try_from(value)
        .ok()
        .filter(|value| (min..=max).contains(value))
        .ok_or_else(|| invalid(key, format!("must be between {min} and {max}")))
}

/// A time stated in milliseconds: one at the least, a day at the most.
fn millis(key: &'static str, value: u64) -> Result<Duration, ConfigError> {
    within(key, value, 1, MAX_SETTING_MS).map(Duration::from_millis)
}

/// A path of the file, resolved against `base` if it is relative.
fn path(key: &'static str, text: &str, base: &Path) -> Result<PathBuf, ConfigError> {
    if text.is_empty() {
        return Err(invalid(key, "the path is empty"));
    }
    if text.contains('\0') {
        return Err(invalid(key, "the path holds a NUL character"));
    }
    Ok(base.join(text))
}

fn missing(key: &'static str, source_kind: &'static str) -> ConfigError {
    ConfigError::MissingFor { key, source_kind }
}

/// Refuses a key that the chain source of the file does not take.
fn forbid(key: &'static str, stated: bool, source_kind: &'static str) -> Result<(), ConfigError> {
    if stated {
        Err(ConfigError::NotAllowedFor { key, source_kind })
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------
// [node]

fn node_section(raw: &RawNode, base: &Path) -> Result<NodeSection, ConfigError> {
    let key_file = path("node.key_file", &raw.key_file, base)?;
    let data_dir = path("node.data_dir", &raw.data_dir, base)?;
    let worker_threads = raw
        .worker_threads
        .map(|threads| count("node.worker_threads", threads, 1, MAX_WORKER_THREADS))
        .transpose()?
        .and_then(NonZeroUsize::new);
    Ok(NodeSection {
        key_file,
        data_dir,
        worker_threads,
    })
}

// ---------------------------------------------------------------------
// [chain]

fn chain_section(raw: RawChain, base: &Path, build: Build) -> Result<ChainSection, ConfigError> {
    let poll_interval = raw
        .poll_interval_ms
        .map(|interval| millis("chain.poll_interval_ms", interval))
        .transpose()?;
    match raw.source {
        RawSource::Devnet => {
            let source = "devnet";
            forbid("chain.indexer_url", raw.indexer_url.is_some(), source)?;
            forbid(
                "chain.indexer_url_secondary",
                raw.indexer_url_secondary.is_some(),
                source,
            )?;
            forbid(
                "chain.indexer_token_env",
                raw.indexer_token_env.is_some(),
                source,
            )?;
            forbid(
                "chain.indexer_token_env_secondary",
                raw.indexer_token_env_secondary.is_some(),
                source,
            )?;
            let dir = raw
                .devnet_dir
                .ok_or_else(|| missing("chain.devnet_dir", source))?;
            Ok(ChainSection::Devnet {
                dir: path("chain.devnet_dir", &dir, base)?,
                clock: match raw.devnet_clock {
                    None | Some(RawClock::System) => DevnetClockKind::System,
                    Some(RawClock::ChainLog) => DevnetClockKind::ChainLog,
                },
                poll_interval: poll_interval.unwrap_or(DEVNET_POLL_INTERVAL),
            })
        }
        RawSource::Koios => {
            let source = "koios";
            // Before anything the indexer's keys say: a build that cannot
            // read an indexer has no use for them.
            if !(build.indexer && cfg!(feature = "indexer")) {
                return Err(ConfigError::IndexerNotBuilt);
            }
            forbid("chain.devnet_dir", raw.devnet_dir.is_some(), source)?;
            forbid("chain.devnet_clock", raw.devnet_clock.is_some(), source)?;
            let url = raw
                .indexer_url
                .ok_or_else(|| missing("chain.indexer_url", source))?;
            let url = indexer_address("chain.indexer_url", &url)?;
            let secondary_url = raw
                .indexer_url_secondary
                .map(|address| indexer_address("chain.indexer_url_secondary", &address))
                .transpose()?;
            if secondary_url
                .as_deref()
                .is_some_and(|secondary| same_endpoint(secondary, &url))
            {
                return Err(invalid(
                    "chain.indexer_url_secondary",
                    "is the address of chain.indexer_url: a second indexer is asked so that the first is checked, and must be another",
                ));
            }
            if let Some(name) = &raw.indexer_token_env {
                check_env_name("chain.indexer_token_env", name)?;
            }
            if let Some(name) = &raw.indexer_token_env_secondary {
                if secondary_url.is_none() {
                    return Err(invalid(
                        "chain.indexer_token_env_secondary",
                        "names the token of a second indexer, and chain.indexer_url_secondary names none",
                    ));
                }
                check_env_name("chain.indexer_token_env_secondary", name)?;
            }
            Ok(ChainSection::Koios {
                url,
                secondary_url,
                token_env: raw.indexer_token_env,
                secondary_token_env: raw.indexer_token_env_secondary,
                poll_interval: poll_interval.unwrap_or(KOIOS_POLL_INTERVAL),
            })
        }
    }
}

/// The indexer's address as the reader takes it, held to the reader's own
/// policy: `https://`, or `http://` to a loopback address written out.
#[cfg(feature = "indexer")]
fn indexer_address(key: &'static str, address: &str) -> Result<String, ConfigError> {
    crate::chain::koios::check_base_url(address).map_err(|error| invalid(key, error.to_string()))
}

/// No address is one this build can read from.
#[cfg(not(feature = "indexer"))]
fn indexer_address(_key: &'static str, _address: &str) -> Result<String, ConfigError> {
    Err(ConfigError::IndexerNotBuilt)
}

/// Whether two indexer addresses, each as [`indexer_address`] returned
/// it, are one address: the same scheme, host, port and path, however
/// they are written.
///
/// A host's name is the same in any letter case, an IPv6 address in any
/// spelling of its groups, and a port that is not written is the port of
/// the scheme. A path is compared as it is written: a server may tell two
/// paths apart by their case.
fn same_endpoint(one: &str, other: &str) -> bool {
    endpoint(one) == endpoint(other)
}

/// The parts of an indexer address that say where it leads: the scheme,
/// the host in one spelling, the port, and the path.
fn endpoint(address: &str) -> (&str, String, Option<u16>, &str) {
    let (scheme, rest) = address.split_once("://").unwrap_or(("", address));
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        // An IPv6 address in brackets, whose colons are not a port's.
        let (inside, after) = bracketed.split_once(']').unwrap_or((bracketed, ""));
        let host = inside.parse::<Ipv6Addr>().map_or_else(
            |_| inside.to_ascii_lowercase(),
            |address| address.to_string(),
        );
        (host, after.strip_prefix(':'))
    } else {
        let (name, port) = match authority.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (authority, None),
        };
        (name.to_ascii_lowercase(), port)
    };
    let port = match port {
        Some(port) => port.parse::<u16>().ok(),
        None => match scheme {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        },
    };
    (scheme, host, port, path)
}

/// A name an environment variable can have: letters, digits and
/// underscores, not beginning with a digit.
fn check_env_name(key: &'static str, name: &str) -> Result<(), ConfigError> {
    let begins = name
        .bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_');
    let plain = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if begins && plain && name.len() <= MAX_ENV_NAME_LEN {
        Ok(())
    } else {
        Err(invalid(
            key,
            format!(
                "must be the name of an environment variable (letters, digits and underscores, not beginning with a digit, at most {MAX_ENV_NAME_LEN} characters); the token itself is never written in this file"
            ),
        ))
    }
}

// ---------------------------------------------------------------------
// [deployment]

fn deployment_section(
    raw: RawDeployment,
    chain: &ChainSection,
) -> Result<DeploymentSection, ConfigError> {
    let parameter_script_hash = hash28(
        "deployment.parameter_script_hash",
        &raw.parameter_script_hash,
    )?;
    let parameter_token = raw
        .parameter_token
        .map(|token| parameter_token("deployment.parameter_token", &token))
        .transpose()?;
    let source = chain.source_name();
    let creation_guard = if chain.is_cardano_network() {
        if raw.network_magic.is_none() {
            return Err(missing("deployment.network_magic", source));
        }
        if parameter_token.is_none() {
            return Err(missing("deployment.parameter_token", source));
        }
        raw.creation_guard.unwrap_or(true)
    } else {
        forbid(
            "deployment.network_magic",
            raw.network_magic.is_some(),
            source,
        )?;
        forbid(
            "deployment.creation_guard",
            raw.creation_guard == Some(true),
            source,
        )?;
        false
    };
    Ok(DeploymentSection {
        parameter_script_hash,
        parameter_token,
        network_magic: raw.network_magic,
        creation_guard,
    })
}

/// A hash of 28 bytes, written as 56 hexadecimal digits.
fn hash28(key: &'static str, text: &str) -> Result<Hash28, ConfigError> {
    let mut hash = [0_u8; 28];
    // Text of another length than a hash's is refused before a digit of it
    // is decoded.
    hex::decode_to_slice(text, &mut hash)
        .map(|()| hash)
        .map_err(|_| invalid(key, "must be 56 hexadecimal digits (28 bytes)"))
}

/// `<policy>.<asset name>`, both in hexadecimal digits: a policy of 28
/// bytes and a name of 32 bytes at most.
fn parameter_token(key: &'static str, text: &str) -> Result<(Hash28, Vec<u8>), ConfigError> {
    let refusal = || {
        invalid(
            key,
            "must be a minting policy of 56 hexadecimal digits, a dot, and an asset name of at most 64 hexadecimal digits",
        )
    };
    let (policy, name) = text.split_once('.').ok_or_else(refusal)?;
    let policy = hash28(key, policy).map_err(|_| refusal())?;
    if name.len() > MAX_ASSET_NAME_LEN.saturating_mul(2) {
        return Err(refusal());
    }
    let name = hex::decode(name).map_err(|_| refusal())?;
    Ok((policy, name))
}

// ---------------------------------------------------------------------
// [epoch]

fn epoch_config(raw: &RawEpoch) -> Result<EpochConfig, ConfigError> {
    let mut epoch = EpochConfig::default();
    if let Some(policy) = raw.degraded_policy {
        epoch.degraded_policy = match policy {
            RawDegraded::Hold => DegradedPolicy::Hold,
            RawDegraded::Stop => DegradedPolicy::Stop,
            RawDegraded::Freeze => DegradedPolicy::Freeze,
        };
    }
    if let Some(slots) = raw.redial_interval_slots {
        if slots == 0 {
            return Err(invalid("epoch.redial_interval_slots", "must be at least 1"));
        }
        epoch.redial_interval_slots = slots;
    }
    if let Some(epochs) = raw.max_hold_epochs {
        epoch.max_hold_epochs = epochs;
    }
    epoch.pin = match (raw.pinned_epoch, raw.pinned_snapshot.as_deref()) {
        (None, None) => None,
        (Some(_), None) => {
            return Err(invalid(
                "epoch.pinned_snapshot",
                "is required with epoch.pinned_epoch: the digest of the pinned epoch's snapshot",
            ))
        }
        (None, Some(_)) => {
            return Err(invalid(
                "epoch.pinned_epoch",
                "is required with epoch.pinned_snapshot: the epoch whose snapshot it is",
            ))
        }
        (Some(pinned), Some(digest)) => {
            if epoch.degraded_policy != DegradedPolicy::Freeze {
                return Err(invalid(
                    "epoch.pinned_epoch",
                    "is taken only with epoch.degraded_policy = \"freeze\"",
                ));
            }
            let mut snapshot = [0_u8; 32];
            hex::decode_to_slice(digest, &mut snapshot)
                .map_err(|_| invalid("epoch.pinned_snapshot", "must be 64 hexadecimal digits"))?;
            Some(EpochPin {
                epoch: EpochIndex::new(pinned),
                snapshot,
            })
        }
    };
    Ok(epoch)
}

// ---------------------------------------------------------------------
// [transport]

fn transport_section(raw: &RawTransport) -> Result<TransportSection, ConfigError> {
    let listen: SocketAddr = raw.listen.parse().map_err(|_| {
        invalid(
            "transport.listen",
            "must be an IP address and a port, such as 127.0.0.1:4100 or [::1]:4100",
        )
    })?;
    Ok(TransportSection {
        listen,
        allow_private_addresses: raw.allow_private_addresses,
        jitter_seed: raw.jitter_seed,
        limits: transport_limits(&raw.limits)?,
    })
}

/// The key of a limit as the file writes it.
macro_rules! limit_key {
    ($key:ident) => {
        concat!("transport.limits.", stringify!($key))
    };
}

/// The limits of the transport: each key the file states, in place of the
/// transport's default.
#[allow(clippy::too_many_lines)] // One statement for each key of the table.
fn transport_limits(raw: &RawLimits) -> Result<TransportLimits, ConfigError> {
    let mut limits = TransportLimits::default();

    /// Sets a field the transport has from a count of the file.
    macro_rules! counted {
        ($key:ident, $max:expr) => {
            if let Some(value) = raw.$key {
                limits.$key = count(limit_key!($key), value, 1, $max)?;
            }
        };
    }
    /// Sets a field the transport has from a time of the file.
    macro_rules! timed {
        ($key:ident, $field:ident) => {
            if let Some(value) = raw.$key {
                limits.$field = millis(limit_key!($key), value)?;
            }
        };
    }

    if let Some(value) = raw.max_frame_payload {
        limits.max_frame_payload = usize::try_from(value)
            .ok()
            .filter(|value| (MIN_FRAME_PAYLOAD..=MAX_FRAME_PAYLOAD).contains(value))
            .ok_or_else(|| {
                invalid(
                    limit_key!(max_frame_payload),
                    format!(
                        "must be between {MIN_FRAME_PAYLOAD} and {MAX_FRAME_PAYLOAD}: a smaller frame could not carry every message the protocol has, and the node would close the session of a peer that sends one"
                    ),
                )
            })?;
    }
    counted!(max_pending_inbound, MAX_SESSION_COUNT);
    timed!(hello_timeout_ms, hello_timeout);
    timed!(handshake_timeout_ms, handshake_timeout);
    timed!(connect_timeout_ms, connect_timeout);
    timed!(dns_timeout_ms, dns_timeout);
    counted!(max_name_lookups, MAX_NAME_LOOKUPS);
    timed!(dial_budget_ms, dial_budget);
    counted!(max_endpoints_per_peer, MAX_DIAL_TARGETS);
    counted!(max_addrs_per_name, MAX_DIAL_TARGETS);
    timed!(write_timeout_ms, write_timeout);
    timed!(close_drain_ms, close_drain);
    counted!(inbound_window, MAX_QUEUE_FRAMES);
    timed!(shutdown_flush_ms, shutdown_flush);
    timed!(dial_queue_age_ms, dial_queue_age);

    // After the frame size, which each queue has to have room for.
    let frame = limits.max_frame_payload;
    /// Sets a queue the transport has from a pair of the file.
    macro_rules! queued {
        ($key:ident) => {
            if let Some(pair) = raw.$key {
                limits.$key = queue(limit_key!($key), pair, frame)?;
            }
        };
    }
    queued!(control_queue);
    queued!(data_queue);
    queued!(recovery_queue);
    queued!(dial_queue);

    // The limits on sessions, on what a session may send, and the
    // keep-alive (DESIGN 13.4), which WP24 gave the transport.
    counted!(max_sessions, MAX_SESSION_COUNT);
    counted!(max_inbound_sessions, MAX_SESSION_COUNT);
    counted!(max_pending_per_source, MAX_SESSION_COUNT);
    timed!(ping_after_ms, ping_after);
    timed!(dead_after_ms, dead_after);
    timed!(unlinked_grace_ms, unlinked_grace);
    timed!(maintenance_interval_ms, maintenance_interval);
    timed!(stable_after_ms, stable_after);
    timed!(violation_cooloff_ms, violation_cooloff);

    /// Sets a rate the transport has from a pair of the file.
    macro_rules! rated {
        ($key:ident) => {
            if let Some(pair) = raw.$key {
                limits.$key = rate(limit_key!($key), pair)?;
            }
        };
    }
    rated!(accept_rate_per_source);
    rated!(control_in);
    rated!(data_in_frames);
    rated!(data_in_bytes);
    rated!(recovery_request_in);
    rated!(recovery_response_in_frames);
    rated!(recovery_response_in_bytes);
    rated!(recovery_out_rate);

    // The two relations, against the value the transport will use, stated
    // or its default. The refusal names a key the file states, and no
    // value the file states: only a default, which is the software's.
    if limits.max_inbound_sessions > limits.max_sessions {
        return Err(out_of_order(
            (
                limit_key!(max_inbound_sessions),
                raw.max_inbound_sessions.is_some(),
                limits.max_inbound_sessions,
            ),
            (
                limit_key!(max_sessions),
                raw.max_sessions.is_some(),
                limits.max_sessions,
            ),
            ("must not be above", "must not be below"),
            "",
        ));
    }
    if limits.dead_after <= limits.ping_after {
        return Err(out_of_order(
            (
                limit_key!(dead_after_ms),
                raw.dead_after_ms.is_some(),
                limits.dead_after.as_millis(),
            ),
            (
                limit_key!(ping_after_ms),
                raw.ping_after_ms.is_some(),
                limits.ping_after.as_millis(),
            ),
            ("must be above", "must be below"),
            ": a session is pinged before it is given up",
        ));
    }
    if limits.ping_after < MIN_PING_AFTER {
        return Err(invalid(
            limit_key!(ping_after_ms),
            format!(
                "must not be below {} ms: a peer on default settings answers one Ping in that \
                 time, and a session that pings sooner is not answered and is given up",
                MIN_PING_AFTER.as_millis()
            ),
        ));
    }
    Ok(limits)
}

/// The refusal of two limits out of order. Each of `first` and `second` is
/// a key, whether the file states it, and the value the transport would
/// use. The refusal names `first` if the file states it, saying how it
/// stands to `second` (`relation.0`), and `second` otherwise (`relation.1`).
/// It gives a value only where that value is a default, never one the
/// file states.
fn out_of_order<T: std::fmt::Display>(
    first: (&'static str, bool, T),
    second: (&'static str, bool, T),
    relation: (&str, &str),
    why: &str,
) -> ConfigError {
    let (first_key, first_stated, first_value) = first;
    let (second_key, second_stated, second_value) = second;
    if first_stated {
        let default = if second_stated {
            String::new()
        } else {
            format!(", whose default is {second_value}")
        };
        invalid(
            first_key,
            format!("{} {second_key}{default}{why}", relation.0),
        )
    } else {
        invalid(
            second_key,
            format!(
                "{} {first_key}, whose default is {first_value}{why}",
                relation.1
            ),
        )
    }
}

/// The bound of a queue: one frame at least, and room in bytes for one
/// frame of the largest size, `frame`.
fn queue(key: &'static str, pair: RawPair, frame: usize) -> Result<QueueBound, ConfigError> {
    let refusal = || {
        invalid(
            key,
            format!(
                "must be [frames, bytes] with 1 to {MAX_QUEUE_FRAMES} frames and {frame} to {MAX_QUEUE_BYTES} bytes: a queue has room for one frame of the largest size"
            ),
        )
    };
    let frames = count(key, pair.0, 1, MAX_QUEUE_FRAMES).map_err(|_| refusal())?;
    let bytes = count(key, pair.1, frame, MAX_QUEUE_BYTES).map_err(|_| refusal())?;
    Ok(QueueBound { frames, bytes })
}

/// A rate: what may be used at once and what comes back in a second, each
/// one at the least.
fn rate(key: &'static str, pair: RawPair) -> Result<Rate, ConfigError> {
    let refusal = |_| {
        invalid(
            key,
            format!("must be [burst, per second], each between 1 and {MAX_RATE}"),
        )
    };
    Ok(Rate::per_second(
        within(key, pair.0, 1, MAX_RATE).map_err(refusal)?,
        within(key, pair.1, 1, MAX_RATE).map_err(refusal)?,
    ))
}

// ---------------------------------------------------------------------
// [profile]

fn profile_section(raw: &RawProfile, chain: &ChainSection) -> Result<ProfileSection, ConfigError> {
    let pick_count = usize::try_from(raw.pick_count)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| invalid("profile.pick_count", "must be at least 1"))?;
    let admission_budget = usize::try_from(raw.admission_budget)
        .map_err(|_| invalid("profile.admission_budget", "is too large"))?;

    let adversarial_fraction = ratio("profile.adversarial_fraction", &raw.adversarial_fraction)?;
    if adversarial_fraction.is_one() {
        return Err(invalid("profile.adversarial_fraction", "must be below 1"));
    }
    let failure_target = ratio("profile.failure_target", &raw.failure_target)?;
    if failure_target.is_zero() {
        return Err(invalid("profile.failure_target", "must be above 0"));
    }
    let honest_downtime = ratio("profile.honest_downtime", &raw.honest_downtime)?;
    if honest_downtime.is_one() {
        return Err(invalid("profile.honest_downtime", "must be below 1"));
    }

    if chain.is_cardano_network() && raw.confirmation_depth < MIN_CARDANO_CONFIRMATION_DEPTH {
        return Err(invalid(
            "profile.confirmation_depth",
            format!(
                "must be at least {MIN_CARDANO_CONFIRMATION_DEPTH} blocks on a Cardano network, whose chain can replace its last blocks"
            ),
        ));
    }
    let population =
        PopulationRange::new(raw.population_min, raw.population_max).ok_or_else(|| {
            invalid(
                "profile.population_min",
                "must not be above profile.population_max",
            )
        })?;
    let beacon_bias_bits = u16::try_from(raw.beacon_bias_bits)
        .ok()
        .filter(|bits| *bits <= MAX_BEACON_BIAS_BITS)
        .ok_or_else(|| {
            invalid(
                "profile.beacon_bias_bits",
                format!("must be at most {MAX_BEACON_BIAS_BITS}, the length of the epoch randomness in bits"),
            )
        })?;

    Ok(ProfileSection {
        pick_count,
        admission_budget,
        adversarial_fraction,
        failure_target,
        honest_downtime,
        adversary_identities: match raw.adversary_identities {
            RawAdversaries::All => AdversaryIdentities::All,
            RawAdversaries::Count(count) => AdversaryIdentities::Count(count),
        },
        confirmation_depth: raw.confirmation_depth,
        population,
        beacon_bias_bits,
    })
}

fn ratio(key: &'static str, text: &str) -> Result<Ratio, ConfigError> {
    text.parse::<Ratio>()
        .map_err(|error| invalid(key, error.to_string()))
}

// ---------------------------------------------------------------------
// [control]

fn control_section(
    raw: RawControl,
    base: &Path,
    data_dir: &Path,
) -> Result<ControlSection, ConfigError> {
    let listen = match &raw.listen {
        None => ControlAddr::Unix(data_dir.join("control.sock")),
        Some(text) => match text.parse::<ControlAddr>() {
            Ok(ControlAddr::Unix(_)) => {
                let socket = text.strip_prefix("unix:").unwrap_or_default();
                ControlAddr::Unix(path("control.listen", socket, base)?)
            }
            Ok(address @ ControlAddr::Tcp(_)) => address,
            Err(error) => return Err(invalid("control.listen", error.to_string())),
        },
    };
    let token_file = match (&listen, raw.token_file) {
        (ControlAddr::Tcp(_), None) => {
            return Err(invalid(
                "control.token_file",
                "is required when control.listen is a tcp: address: a connection has to present the token of that file",
            ));
        }
        (ControlAddr::Unix(_), Some(_)) => {
            return Err(invalid(
                "control.token_file",
                "is only for a tcp: address; a Unix socket is protected by the mode of its file, so remove the key",
            ));
        }
        (ControlAddr::Tcp(_), Some(file)) => Some(path("control.token_file", &file, base)?),
        (ControlAddr::Unix(_), None) => None,
    };
    let notification_buffer =
        raw.notification_buffer
            .map_or(Ok(DEFAULT_NOTIFICATION_BUFFER), |buffer| {
                count(
                    "control.notification_buffer",
                    buffer,
                    *NOTIFICATION_BUFFER_RANGE.start(),
                    *NOTIFICATION_BUFFER_RANGE.end(),
                )
            })?;
    Ok(ControlSection {
        listen,
        token_file,
        notification_buffer,
    })
}

// ---------------------------------------------------------------------
// [[publisher]]

fn publisher_files(raw: Vec<RawPublisher>, base: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    if raw.len() > MAX_PUBLISHERS {
        return Err(invalid(
            "publisher",
            format!("at most {MAX_PUBLISHERS} publisher keys can be stated"),
        ));
    }
    let mut files: Vec<PathBuf> = Vec::with_capacity(raw.len());
    for publisher in raw {
        let file = path("publisher.key_file", &publisher.key_file, base)?;
        // The tables are named by their place, counted from 1. The path is
        // not repeated: what is written where a file's name belongs may be
        // something else.
        if let Some(first) = files.iter().position(|stated| *stated == file) {
            return Err(invalid(
                "publisher.key_file",
                format!(
                    "tables {} and {} of [[publisher]] name one file; a key file is stated once",
                    first.saturating_add(1),
                    files.len().saturating_add(1),
                ),
            ));
        }
        files.push(file);
    }
    Ok(files)
}

// ---------------------------------------------------------------------
// The paths that must not be a secret key file's.

/// Refuses a configuration in which the token file, the control socket
/// or the node's directory is at the path of a secret key file, the
/// node's or a publisher's.
///
/// What the token file holds is presented by every client of a TCP
/// control address to whatever listens at it: a key file named there
/// would be sent as a token. A socket or a directory at a key file's path
/// is a node that cannot start, or one that puts something else where its
/// key was.
///
/// Paths are compared as the file states them, resolved against its
/// directory, component by component. Two paths that reach one file by a
/// link or through `..` are not found here.
fn keys_apart(
    node: &NodeSection,
    control: &ControlSection,
    publishers: &[PathBuf],
) -> Result<(), ConfigError> {
    let is_key_file =
        |path: &Path| path == node.key_file || publishers.iter().any(|file| path == file);
    if is_key_file(&node.data_dir) {
        return Err(invalid(
            "node.data_dir",
            "is the path of a secret key file: the node's directory is a directory of its own",
        ));
    }
    if let ControlAddr::Unix(socket) = &control.listen {
        if is_key_file(socket) {
            return Err(invalid(
                "control.listen",
                "the socket is at the path of a secret key file: state another path with unix:<path>, or move the key file",
            ));
        }
    }
    if control.token_file.as_deref().is_some_and(is_key_file) {
        return Err(invalid(
            "control.token_file",
            "is a secret key file: what the token file holds is presented by every client of the control address, and a key must never be",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// [recovery]

/// The key of a recovery setting as the file writes it.
macro_rules! recovery_key {
    ($key:ident) => {
        concat!("recovery.", stringify!($key))
    };
}

fn recovery_config(raw: &RawRecovery) -> Result<RecoveryConfig, ConfigError> {
    let mut recovery = RecoveryConfig {
        // Nothing bounds the list of received deliveries, so no node that
        // is configured by a file keeps one.
        delivery_record: DeliveryRecord::NotificationsOnly,
        // A node that keeps where its own streams stand continues them
        // after a restart; one that keeps nothing may have to learn it
        // from peers that no longer hold its last message.
        persistence: PersistenceMode::TrackerOnly,
        ..RecoveryConfig::default()
    };

    /// Sets a setting that holds any number of the file.
    macro_rules! plain {
        ($($key:ident),+ $(,)?) => {
            $( if let Some(value) = raw.$key { recovery.$key = value; } )+
        };
    }
    /// Sets a setting of a narrower type than the file's numbers.
    macro_rules! narrow {
        ($($key:ident: $type:ty),+ $(,)?) => {
            $( if let Some(value) = raw.$key {
                recovery.$key = <$type>::try_from(value).map_err(|_| {
                    invalid(recovery_key!($key), format!("must be at most {}", <$type>::MAX))
                })?;
            } )+
        };
    }

    plain!(
        gap_grace_ticks,
        request_timeout_ticks,
        retry_ticks,
        reask_ticks,
        catchup_fallback_ticks,
        catchup_refresh_ticks,
        backfill_window,
        gap_horizon_extra_epochs,
        default_retention_epochs,
        max_retention_epochs,
        store_max_bytes,
        stream_max_bytes,
        serve_peer_capacity_bytes,
        serve_peer_refill_bytes,
        serve_global_capacity_bytes,
        serve_global_refill_bytes,
        snapshot_interval_ticks,
        fresh_start,
    );
    narrow!(
        range_peers_per_pass: u8,
        catchup_peers: u8,
        catchup_peers_max: u8,
        catchup_max_pages: u16,
        max_inflight_total: u8,
        max_inflight_per_peer: u8,
        max_gaps_per_stream: usize,
        max_streams_per_topic: usize,
    );
    if let Some(persistence) = raw.persistence {
        recovery.persistence = match persistence {
            RawPersistence::Off => PersistenceMode::Off,
            RawPersistence::TrackerOnly => PersistenceMode::TrackerOnly,
            RawPersistence::TrackerAndBodies => PersistenceMode::TrackerAndBodies,
        };
    }

    recovery
        .validate()
        .map_err(|error| invalid("recovery", error.to_string()))?;
    Ok(recovery)
}

// ---------------------------------------------------------------------
// [log]

fn log_section(raw: &RawLog) -> LogSection {
    LogSection {
        level: match raw.level {
            Some(RawLevel::Trace) => tracing::Level::TRACE,
            Some(RawLevel::Debug) => tracing::Level::DEBUG,
            None | Some(RawLevel::Info) => tracing::Level::INFO,
            Some(RawLevel::Warn) => tracing::Level::WARN,
            Some(RawLevel::Error) => tracing::Level::ERROR,
        },
        format: match raw.format {
            None | Some(RawFormat::Text) => LogFormat::Text,
            Some(RawFormat::Json) => LogFormat::Json,
        },
    }
}
