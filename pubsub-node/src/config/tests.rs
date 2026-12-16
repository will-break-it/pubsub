//! Tests of the configuration: the golden files, each rule a file is held
//! to, the digest of the profile, and what a file that is not a
//! configuration does to the reader.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use proptest::prelude::*;

use super::validate::{parse_at, without_the_text};
use super::{
    load, parse, AdversaryIdentities, Build, ChainSection, ControlAddr, ControlAddrError,
    ControlSection, DeploymentSection, DevnetClockKind, LogFormat, LogSection, LoopbackAddr,
    NodeConfig, NodeSection, ProfileSection, Ratio, RatioError, TransportSection,
    MAX_BEACON_BIAS_BITS, MAX_CONFIG_BYTES, MAX_PUBLISHERS, MAX_SETTING_MS, MAX_WORKER_THREADS,
    MIN_FRAME_PAYLOAD,
};
use crate::cip::message::{DecodedMessage, MAX_ENCODED_LEN_V2};
use crate::epoch::{DegradedPolicy, EpochIndex};
use crate::error::ConfigError;
use crate::network::{QueueBound, Rate, TransportLimits};
use crate::recovery::wire::{CatchUpResponseBody, RangeResponseBody, ResponseStatus};
use crate::recovery::{
    DeliveryRecord, PersistenceMode, RecoveryConfig, MAX_HEAD_MESSAGES, MAX_RESPONSE_BYTES,
    MAX_RUN_MESSAGES,
};
use crate::state::{EpochConfig, EpochPin, PopulationRange};
use crate::wire::{WireMessage, MAX_FRAME_PAYLOAD};

const DEVNET: &str = include_str!("../../tests/fixtures/config/devnet-node.toml");
#[cfg(feature = "indexer")]
const PREVIEW: &str = include_str!("../../tests/fixtures/config/preview-node.toml");
const EVERY_KEY: &str = include_str!("../../tests/fixtures/config/every-key.toml");

/// The script hash of the fixtures: the bytes `0a` to `25`.
const SCRIPT_HASH: [u8; 28] = [
    0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
];

/// The minting policy of the fixtures' token: `f0` to `ff`, `00` to `0b`.
const TOKEN_POLICY: [u8; 28] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
];

/// A build with the indexer's reader and one without.
const WITH_INDEXER: Build = Build { indexer: true };
const WITHOUT_INDEXER: Build = Build { indexer: false };

/// The directory relative paths are resolved against where a test parses
/// text and reads no file.
fn base() -> &'static Path {
    Path::new("/etc/pubsub")
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config")
}

fn ratio(numerator: u64, denominator: u64) -> Ratio {
    Ratio::new(numerator, denominator).expect("a fraction of the tests is one")
}

fn range(min: u64, max: u64) -> PopulationRange {
    PopulationRange::new(min, max).expect("a range of the tests is in order")
}

fn nonzero(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).expect("a count of the tests is above zero")
}

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// The profile of the two deployment fixtures, at `confirmation_depth`.
fn deployment_profile(confirmation_depth: u64) -> ProfileSection {
    ProfileSection {
        pick_count: nonzero(10),
        admission_budget: 24,
        adversarial_fraction: ratio(1, 5),
        failure_target: ratio(1, 10_000),
        honest_downtime: ratio(0, 1),
        adversary_identities: AdversaryIdentities::All,
        confirmation_depth,
        population: range(1, 40),
        beacon_bias_bits: 0,
    }
}

/// What a file that states no recovery setting gives.
fn default_recovery() -> RecoveryConfig {
    RecoveryConfig {
        delivery_record: DeliveryRecord::NotificationsOnly,
        persistence: PersistenceMode::TrackerOnly,
        ..RecoveryConfig::default()
    }
}

/// What `devnet-node.toml` says, read in `dir`.
fn devnet_node(dir: &Path) -> NodeConfig {
    NodeConfig {
        node: NodeSection {
            key_file: dir.join("node.sk"),
            data_dir: dir.join("data"),
            worker_threads: None,
        },
        deployment: DeploymentSection {
            parameter_script_hash: SCRIPT_HASH,
            parameter_token: None,
            network_magic: None,
            creation_guard: false,
        },
        chain: ChainSection::Devnet {
            dir: dir.join("../chain"),
            clock: DevnetClockKind::System,
            poll_interval: ms(200),
        },
        epoch: EpochConfig::default(),
        transport: TransportSection {
            listen: "127.0.0.1:4100".parse().expect("an address"),
            allow_private_addresses: true,
            jitter_seed: None,
            limits: TransportLimits::default(),
        },
        profile: deployment_profile(0),
        control: ControlSection {
            listen: ControlAddr::Unix(dir.join("data").join("control.sock")),
            token_file: None,
            notification_buffer: 4_096,
        },
        publishers: Vec::new(),
        recovery: default_recovery(),
        log: LogSection {
            level: tracing::Level::INFO,
            format: LogFormat::Text,
        },
    }
}

/// What `preview-node.toml` says.
#[cfg(feature = "indexer")]
fn preview_node() -> NodeConfig {
    NodeConfig {
        node: NodeSection {
            key_file: PathBuf::from("/etc/pubsub/node.sk"),
            data_dir: PathBuf::from("/var/lib/pubsub"),
            worker_threads: None,
        },
        deployment: DeploymentSection {
            parameter_script_hash: SCRIPT_HASH,
            parameter_token: Some((TOKEN_POLICY, b"params".to_vec())),
            network_magic: Some(2),
            creation_guard: true,
        },
        chain: ChainSection::Koios {
            url: "https://preview.koios.rest/api/v1".to_owned(),
            secondary_url: None,
            token_env: Some("KOIOS_TOKEN".to_owned()),
            secondary_token_env: None,
            poll_interval: ms(5_000),
        },
        epoch: EpochConfig::default(),
        transport: TransportSection {
            listen: "0.0.0.0:4100".parse().expect("an address"),
            allow_private_addresses: false,
            jitter_seed: None,
            limits: TransportLimits::default(),
        },
        profile: deployment_profile(30),
        control: ControlSection {
            listen: ControlAddr::Unix(PathBuf::from("/var/lib/pubsub/control.sock")),
            token_file: None,
            notification_buffer: 4_096,
        },
        publishers: Vec::new(),
        recovery: default_recovery(),
        log: LogSection {
            level: tracing::Level::INFO,
            format: LogFormat::Text,
        },
    }
}

/// The transport's own limits, for a test to state some of in their
/// place. A limit the transport gains keeps its default in every test.
fn default_limits() -> TransportLimits {
    TransportLimits::default()
}

/// The limits `every-key.toml` states, in place of the transport's
/// defaults.
fn every_key_limits() -> TransportLimits {
    let mut limits = default_limits();
    limits.max_frame_payload = 300_000;
    limits.max_pending_inbound = 11;
    limits.hello_timeout = ms(1_001);
    limits.handshake_timeout = ms(1_002);
    limits.connect_timeout = ms(1_003);
    limits.dns_timeout = ms(1_004);
    limits.max_name_lookups = 5;
    limits.dial_budget = ms(1_005);
    limits.max_endpoints_per_peer = 3;
    limits.max_addrs_per_name = 2;
    limits.write_timeout = ms(1_006);
    limits.close_drain = ms(1_007);
    limits.inbound_window = 99;
    limits.control_queue = QueueBound {
        frames: 12,
        bytes: 300_001,
    };
    limits.data_queue = QueueBound {
        frames: 13,
        bytes: 300_002,
    };
    limits.recovery_queue = QueueBound {
        frames: 14,
        bytes: 300_003,
    };
    limits.shutdown_flush = ms(1_008);
    limits.dial_queue = QueueBound {
        frames: 15,
        bytes: 300_004,
    };
    limits.dial_queue_age = ms(1_009);
    limits.max_sessions = 100;
    limits.max_inbound_sessions = 80;
    limits.max_pending_per_source = 2;
    limits.accept_rate_per_source = Rate::per_second(9, 1);
    limits.ping_after = ms(5_001);
    limits.dead_after = ms(6_001);
    limits.unlinked_grace = ms(2_002);
    limits.maintenance_interval = ms(2_003);
    limits.stable_after = ms(2_004);
    limits.violation_cooloff = ms(2_005);
    limits.control_in = Rate::per_second(21, 3);
    limits.data_in_frames = Rate::per_second(22, 4);
    limits.data_in_bytes = Rate::per_second(1_000_001, 5);
    limits.recovery_request_in = Rate::per_second(23, 6);
    limits.recovery_response_in_frames = Rate::per_second(24, 7);
    limits.recovery_response_in_bytes = Rate::per_second(1_000_002, 8);
    limits.recovery_out_rate = Rate::per_second(1_000_003, 9);
    limits
}

/// What `every-key.toml` says, read in `dir`.
#[allow(clippy::too_many_lines)] // One line for each key of the format.
fn every_key(dir: &Path) -> NodeConfig {
    NodeConfig {
        node: NodeSection {
            key_file: dir.join("keys/node.sk"),
            data_dir: PathBuf::from("/var/lib/pubsub-node"),
            worker_threads: Some(nonzero(3)),
        },
        deployment: DeploymentSection {
            parameter_script_hash: SCRIPT_HASH,
            parameter_token: Some((TOKEN_POLICY, b"params".to_vec())),
            network_magic: None,
            creation_guard: false,
        },
        chain: ChainSection::Devnet {
            dir: dir.join("chain"),
            clock: DevnetClockKind::ChainLog,
            poll_interval: ms(50),
        },
        epoch: EpochConfig {
            degraded_policy: DegradedPolicy::Freeze,
            redial_interval_slots: 7,
            max_hold_epochs: 3,
            pin: Some(EpochPin {
                epoch: EpochIndex::new(412),
                snapshot: [0xab; 32],
            }),
        },
        transport: TransportSection {
            listen: "[::1]:0".parse().expect("an address"),
            allow_private_addresses: true,
            jitter_seed: Some(7),
            limits: every_key_limits(),
        },
        profile: ProfileSection {
            pick_count: nonzero(9),
            admission_budget: 23,
            adversarial_fraction: ratio(1, 5),
            failure_target: ratio(1, 100_000),
            honest_downtime: ratio(1, 20),
            adversary_identities: AdversaryIdentities::Count(7),
            confirmation_depth: 4,
            population: range(50, 5_000),
            beacon_bias_bits: 2,
        },
        control: ControlSection {
            listen: ControlAddr::Tcp(
                LoopbackAddr::new("127.0.0.1:4200".parse().expect("an address"))
                    .expect("a loopback address"),
            ),
            token_file: Some(dir.join("control.token")),
            notification_buffer: 64,
        },
        publishers: vec![
            dir.join("keys/publisher-p0.sk"),
            PathBuf::from("/etc/pubsub/publisher-p1.sk"),
        ],
        recovery: RecoveryConfig {
            gap_grace_ticks: 3,
            request_timeout_ticks: 11,
            range_peers_per_pass: 4,
            retry_ticks: 61,
            reask_ticks: 1_801,
            catchup_peers: 2,
            catchup_peers_max: 5,
            catchup_fallback_ticks: 6,
            catchup_refresh_ticks: 601,
            catchup_max_pages: 257,
            max_inflight_total: 9,
            max_inflight_per_peer: 3,
            backfill_window: 1_025,
            gap_horizon_extra_epochs: 2,
            max_gaps_per_stream: 65,
            max_streams_per_topic: 65_537,
            default_retention_epochs: 3,
            max_retention_epochs: 65,
            store_max_bytes: 268_435_456,
            stream_max_bytes: 8_388_608,
            serve_peer_capacity_bytes: 8_388_609,
            serve_peer_refill_bytes: 131_072,
            serve_global_capacity_bytes: 33_554_432,
            serve_global_refill_bytes: 2_097_152,
            delivery_record: DeliveryRecord::NotificationsOnly,
            persistence: PersistenceMode::TrackerAndBodies,
            snapshot_interval_ticks: 31,
            fresh_start: true,
        },
        log: LogSection {
            level: tracing::Level::DEBUG,
            format: LogFormat::Json,
        },
    }
}

// ---------------------------------------------------------------------
// Editing a file's text, a key at a time.

/// The table at `path` in `root`, made where it is not there.
fn table_at<'a>(root: &'a mut toml::Table, path: &[&str]) -> &'a mut toml::Table {
    let mut table = root;
    for name in path {
        table = table
            .entry((*name).to_owned())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .expect("a table of the tests' path");
    }
    table
}

/// `text` with the key at `path` (tables, then the key) set to `value`.
fn with(text: &str, path: &[&str], value: impl Into<toml::Value>) -> String {
    let mut root: toml::Table = text.parse().expect("the text is TOML");
    let (key, tables) = path.split_last().expect("a path names a key");
    table_at(&mut root, tables).insert((*key).to_owned(), value.into());
    toml::to_string(&root).expect("a table is written")
}

/// `text` without the key at `path`.
fn without(text: &str, path: &[&str]) -> String {
    let mut root: toml::Table = text.parse().expect("the text is TOML");
    let (key, tables) = path.split_last().expect("a path names a key");
    assert!(
        table_at(&mut root, tables).remove(*key).is_some(),
        "the text has no key at {path:?}"
    );
    toml::to_string(&root).expect("a table is written")
}

fn pair(first: i64, second: i64) -> toml::Value {
    toml::Value::Array(vec![first.into(), second.into()])
}

fn refused(text: &str) -> ConfigError {
    parse_at(text, base(), base(), WITH_INDEXER).expect_err("the configuration is refused")
}

/// The key a refusal names, for a refusal of a value.
fn invalid(text: &str) -> &'static str {
    match refused(text) {
        ConfigError::Invalid { key, .. } => key,
        other => panic!("refused for another reason: {other}"),
    }
}

fn accepted(text: &str) -> NodeConfig {
    parse_at(text, base(), base(), WITH_INDEXER).expect("the configuration is accepted")
}

/// Whether the text was refused by the parser: text that is not TOML, an
/// unknown or missing key, a value of another type than its key's.
fn is_parse_error(error: &ConfigError) -> bool {
    matches!(error, ConfigError::Syntax { .. })
}

// ---------------------------------------------------------------------
// The golden files.

#[test]
fn the_devnet_file_is_read_as_what_it_says() {
    let dir = fixture_dir();
    let config = load(&dir.join("devnet-node.toml")).expect("the fixture is a configuration");
    assert_eq!(config, devnet_node(&dir));
}

#[cfg(feature = "indexer")]
#[test]
fn the_preview_file_is_read_as_what_it_says() {
    let config =
        load(&fixture_dir().join("preview-node.toml")).expect("the fixture is a configuration");
    assert_eq!(config, preview_node());
}

#[test]
fn every_key_is_read_into_its_own_setting() {
    let dir = fixture_dir();
    let config = load(&dir.join("every-key.toml")).expect("the fixture is a configuration");
    assert_eq!(config, every_key(&dir));
}

// The fixture is to state every key: a key added to the format and not to
// the fixture would leave its reading unpinned. Compared with the keys
// each table of the raw structures takes.
#[test]
fn the_every_key_file_states_every_key_but_those_of_a_cardano_network() {
    use super::raw::{
        RawChain, RawConfig, RawControl, RawDeployment, RawEpoch, RawLimits, RawLog, RawNode,
        RawProfile, RawPublisher, RawRecovery, RawTransport,
    };
    let root: toml::Table = EVERY_KEY.parse().expect("the fixture is TOML");
    let stated = |path: &[&str]| -> Vec<String> {
        let mut table = &root;
        for name in path {
            table = table[*name].as_table().expect("a table");
        }
        table.keys().cloned().collect()
    };
    let known = |keys: &[&str], but: &[&str]| -> Vec<String> {
        let mut keys: Vec<String> = keys
            .iter()
            .filter(|key| !but.contains(key))
            .map(|key| (*key).to_owned())
            .collect();
        keys.sort();
        keys
    };
    assert_eq!(stated(&[]), known(RawConfig::KEYS, &[]));
    assert_eq!(stated(&["node"]), known(RawNode::KEYS, &[]));
    assert_eq!(
        stated(&["deployment"]),
        known(RawDeployment::KEYS, &["network_magic", "creation_guard"])
    );
    assert_eq!(
        stated(&["chain"]),
        known(
            RawChain::KEYS,
            &[
                "indexer_url",
                "indexer_url_secondary",
                "indexer_token_env",
                "indexer_token_env_secondary"
            ]
        )
    );
    assert_eq!(stated(&["epoch"]), known(RawEpoch::KEYS, &[]));
    assert_eq!(stated(&["transport"]), known(RawTransport::KEYS, &[]));
    assert_eq!(
        stated(&["transport", "limits"]),
        known(RawLimits::KEYS, &[])
    );
    assert_eq!(stated(&["profile"]), known(RawProfile::KEYS, &[]));
    assert_eq!(stated(&["control"]), known(RawControl::KEYS, &[]));
    assert_eq!(stated(&["recovery"]), known(RawRecovery::KEYS, &[]));
    assert_eq!(stated(&["log"]), known(RawLog::KEYS, &[]));
    assert_eq!(RawPublisher::KEYS, ["key_file"]);
    // And the tables the tests of unknown keys walk are the tables of the
    // fixture, which by the lines above are the tables of the format: a
    // table the format gains has to be stated by the fixture, and is then
    // one that has to be walked.
    let mut tables = vec![Vec::new()];
    collect_tables(&root, &mut Vec::new(), &mut tables);
    tables.sort();
    let mut walked: Vec<Vec<String>> = TABLES
        .iter()
        .map(|path| path.iter().map(|name| (*name).to_owned()).collect())
        .collect();
    walked.sort();
    assert_eq!(walked, tables);
    // The one key that is neither a value nor a table is the array of the
    // publishers' tables, which those tests walk apart.
    let arrays_of_tables: Vec<&String> = root
        .iter()
        .filter(|(_, value)| {
            value
                .as_array()
                .is_some_and(|items| items.iter().all(toml::Value::is_table))
        })
        .map(|(key, _)| key)
        .collect();
    assert_eq!(arrays_of_tables, ["publisher"]);
}

/// The path of every table below `table`.
fn collect_tables(table: &toml::Table, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    for (key, value) in table {
        if let toml::Value::Table(inner) = value {
            prefix.push(key.clone());
            out.push(prefix.clone());
            collect_tables(inner, prefix, out);
            prefix.pop();
        }
    }
}

// "Pointed at a public test network by changing configuration only": the
// two files differ in the deployment, the chain, the transport, the
// node's paths and the confirmation depth, and nowhere else.
#[cfg(feature = "indexer")]
#[test]
fn the_two_deployment_files_differ_only_where_the_network_does() {
    let devnet = devnet_node(Path::new("/etc/pubsub"));
    let mut preview = preview_node();
    assert_ne!(devnet, preview);
    preview.deployment = devnet.deployment.clone();
    preview.chain = devnet.chain.clone();
    preview.transport = devnet.transport.clone();
    preview.node = devnet.node.clone();
    preview.control.listen = devnet.control.listen.clone();
    preview.profile.confirmation_depth = devnet.profile.confirmation_depth;
    assert_eq!(devnet, preview);
}

// ---------------------------------------------------------------------
// Unknown keys.

/// Every table of a file, as a path from the root.
const TABLES: [&[&str]; 11] = [
    &[],
    &["node"],
    &["deployment"],
    &["chain"],
    &["epoch"],
    &["transport"],
    &["transport", "limits"],
    &["profile"],
    &["control"],
    &["recovery"],
    &["log"],
];

#[test]
fn a_key_no_table_knows_is_refused_in_every_table() {
    for path in TABLES {
        let mut key: Vec<&str> = path.to_vec();
        key.push("no_such_key");
        let error = refused(&with(EVERY_KEY, &key, 1));
        assert!(is_parse_error(&error), "{path:?}: {error}");
        assert!(error.to_string().contains("no_such_key"), "{error}");
    }
    // And in a table of the array.
    let text = EVERY_KEY.replace(
        "key_file = \"keys/publisher-p0.sk\"",
        "key_file = \"keys/publisher-p0.sk\"\nno_such_key = 1",
    );
    assert_ne!(text, EVERY_KEY);
    assert!(is_parse_error(&refused(&text)));
}

// What the node must read from the chain, or holds as a constant, is not a
// key: a file that states one stops the node.
#[test]
fn what_is_read_from_the_chain_is_not_a_key() {
    for forbidden in [
        "t_epoch",
        "epoch_length",
        "topics",
        "node_registry",
        "topic_registry",
        "bucket_table",
        "beacon",
        "cutoff",
        "deposit",
        "max_payload",
    ] {
        for path in TABLES {
            let mut key: Vec<&str> = path.to_vec();
            key.push(forbidden);
            let error = refused(&with(DEVNET, &key, 1));
            assert!(is_parse_error(&error), "{forbidden} in {path:?}: {error}");
        }
    }
}

#[test]
fn a_table_the_file_must_have_cannot_be_left_out() {
    for table in ["node", "deployment", "chain", "transport", "profile"] {
        let error = refused(&without(DEVNET, &[table]));
        assert!(is_parse_error(&error), "{table}: {error}");
    }
}

// The profile has no default: each of its ten keys is asked for.
#[test]
fn every_key_of_the_profile_is_required() {
    for key in [
        "pick_count",
        "admission_budget",
        "adversarial_fraction",
        "failure_target",
        "honest_downtime",
        "adversary_identities",
        "confirmation_depth",
        "population_min",
        "population_max",
        "beacon_bias_bits",
    ] {
        let error = refused(&without(DEVNET, &["profile", key]));
        assert!(is_parse_error(&error), "{key}: {error}");
        assert!(error.to_string().contains(key), "{error}");
    }
}

// ---------------------------------------------------------------------
// The chain and the deployment.

#[cfg(feature = "indexer")]
#[test]
fn an_indexer_needs_the_network_magic_and_the_token() {
    for key in ["network_magic", "parameter_token"] {
        let error = refused(&without(PREVIEW, &["deployment", key]));
        assert!(
            matches!(
                error,
                ConfigError::MissingFor { key: named, source_kind: "koios" }
                    if named.ends_with(key)
            ),
            "{key}: {error}"
        );
    }
}

#[cfg(feature = "indexer")]
#[test]
fn a_cardano_network_counts_only_guarded_entries_unless_told_otherwise() {
    assert!(accepted(PREVIEW).deployment.creation_guard);
    let off = with(PREVIEW, &["deployment", "creation_guard"], false);
    assert!(!accepted(&off).deployment.creation_guard);
}

#[test]
fn a_devnet_has_no_creation_guard() {
    assert!(!accepted(DEVNET).deployment.creation_guard);
    assert!(
        !accepted(&with(DEVNET, &["deployment", "creation_guard"], false))
            .deployment
            .creation_guard
    );
    let error = refused(&with(DEVNET, &["deployment", "creation_guard"], true));
    assert!(matches!(
        error,
        ConfigError::NotAllowedFor {
            key: "deployment.creation_guard",
            source_kind: "devnet"
        }
    ));
}

#[test]
fn a_devnet_takes_no_network_magic() {
    let error = refused(&with(DEVNET, &["deployment", "network_magic"], 2));
    assert!(matches!(
        error,
        ConfigError::NotAllowedFor {
            key: "deployment.network_magic",
            source_kind: "devnet"
        }
    ));
}

#[test]
fn a_devnet_needs_its_directory_and_takes_no_indexer_key() {
    assert!(matches!(
        refused(&without(DEVNET, &["chain", "devnet_dir"])),
        ConfigError::MissingFor {
            key: "chain.devnet_dir",
            source_kind: "devnet"
        }
    ));
    for (key, value) in [
        ("indexer_url", "https://indexer.example"),
        ("indexer_url_secondary", "https://other.example"),
        ("indexer_token_env", "KOIOS_TOKEN"),
        ("indexer_token_env_secondary", "OTHER_TOKEN"),
    ] {
        let error = refused(&with(DEVNET, &["chain", key], value));
        assert!(
            matches!(error, ConfigError::NotAllowedFor { key: named, source_kind: "devnet" }
                if named.ends_with(key)),
            "{key}: {error}"
        );
    }
}

// The clock of the chain's log is a devnet's: a Cardano network's time is
// not the node's to tell.
#[cfg(feature = "indexer")]
#[test]
fn an_indexer_takes_no_devnet_key_and_needs_its_address() {
    for (key, value) in [("devnet_clock", "chain-log"), ("devnet_dir", "../chain")] {
        let error = refused(&with(PREVIEW, &["chain", key], value));
        assert!(
            matches!(error, ConfigError::NotAllowedFor { key: named, source_kind: "koios" }
                if named.ends_with(key)),
            "{key}: {error}"
        );
    }
    assert!(matches!(
        refused(&without(PREVIEW, &["chain", "indexer_url"])),
        ConfigError::MissingFor {
            key: "chain.indexer_url",
            source_kind: "koios"
        }
    ));
}

#[test]
fn the_devnet_clock_is_one_of_two() {
    let config = accepted(&with(DEVNET, &["chain", "devnet_clock"], "chain-log"));
    assert!(matches!(
        config.chain,
        ChainSection::Devnet {
            clock: DevnetClockKind::ChainLog,
            ..
        }
    ));
    assert!(is_parse_error(&refused(&with(
        DEVNET,
        &["chain", "devnet_clock"],
        "ntp"
    ))));
    assert!(is_parse_error(&refused(&with(
        DEVNET,
        &["chain", "source"],
        "node"
    ))));
}

#[cfg(feature = "indexer")]
#[test]
fn an_indexer_over_plain_http_is_reached_at_a_loopback_address_only() {
    for key in ["indexer_url", "indexer_url_secondary"] {
        for address in [
            "http://indexer.example/api/v1",
            "http://localhost:8080",
            "http://192.168.1.4:8080",
            "ftp://indexer.example",
            "indexer.example",
            "https://user@indexer.example",
            "https://indexer.example/api?x=1",
        ] {
            let text = with(PREVIEW, &["chain", key], address);
            assert_eq!(invalid(&text), format!("chain.{key}"), "{address}");
        }
    }
    let config = accepted(&with(
        &with(PREVIEW, &["chain", "indexer_url"], "http://127.0.0.1:8080/"),
        &["chain", "indexer_url_secondary"],
        "http://[::1]:8081/api/v1",
    ));
    assert_eq!(
        config.chain,
        ChainSection::Koios {
            url: "http://127.0.0.1:8080".to_owned(),
            secondary_url: Some("http://[::1]:8081/api/v1".to_owned()),
            token_env: Some("KOIOS_TOKEN".to_owned()),
            secondary_token_env: None,
            poll_interval: ms(5_000),
        }
    );
}

// A second indexer is asked so that the first cannot lie alone. The first
// asked twice checks nothing.
#[cfg(feature = "indexer")]
#[test]
fn the_second_indexer_is_another_than_the_first() {
    let second = |address: &str| with(PREVIEW, &["chain", "indexer_url_secondary"], address);
    // The first, `https://preview.koios.rest/api/v1`, however it is
    // written: with a slash at its end, with other letters in the host's
    // name, with the port its scheme has anyway.
    for address in [
        "https://preview.koios.rest/api/v1",
        "https://preview.koios.rest/api/v1/",
        "https://PREVIEW.koios.rest/api/v1",
        "https://Preview.Koios.Rest/api/v1//",
        "https://preview.koios.rest:443/api/v1",
        "https://preview.koios.rest:0443/api/v1",
        "https://PREVIEW.KOIOS.REST:443/api/v1/",
    ] {
        assert_eq!(
            invalid(&second(address)),
            "chain.indexer_url_secondary",
            "{address}"
        );
    }
    // Another port, another path, another host: another address. A path
    // is told apart by its letters' case, which a server may do.
    for address in [
        "https://preview.koios.rest:8443/api/v1",
        "https://preview.koios.rest:80/api/v1",
        "https://preview.koios.rest/api/v0",
        "https://preview.koios.rest/API/v1",
        "https://preview.koios.rest",
        "https://preprod.koios.rest/api/v1",
        "http://127.0.0.1:443/api/v1",
    ] {
        let config = accepted(&second(address));
        assert!(
            matches!(&config.chain, ChainSection::Koios { secondary_url: Some(kept), .. }
                if kept == address),
            "{address}"
        );
    }
    // Over plain HTTP the port a scheme has anyway is 80, and an IPv6
    // address is one address however its groups are written.
    let both = |first: &str, second: &str| {
        with(
            &with(PREVIEW, &["chain", "indexer_url"], first),
            &["chain", "indexer_url_secondary"],
            second,
        )
    };
    for (first, second) in [
        ("http://127.0.0.1/api", "http://127.0.0.1:80/api"),
        ("http://127.0.0.1:80", "http://127.0.0.1/"),
        ("http://[::1]:8080/api", "http://[0:0:0:0:0:0:0:1]:8080/api"),
        ("http://[::1]", "http://[0::1]:80"),
    ] {
        assert_eq!(
            invalid(&both(first, second)),
            "chain.indexer_url_secondary",
            "{first} and {second}"
        );
    }
    accepted(&both("http://127.0.0.1/api", "http://127.0.0.1:443/api"));
    accepted(&both("http://127.0.0.1:8080", "http://[::1]:8080"));
    accepted(&both("http://127.0.0.1:8080", "http://127.0.0.2:8080"));
}

#[cfg(feature = "indexer")]
#[test]
fn the_token_is_named_by_a_variable_and_never_stated() {
    for name in ["", "1TOKEN", "KOIOS TOKEN", "KOIOS-TOKEN", "TOKEN=abc"] {
        let text = with(PREVIEW, &["chain", "indexer_token_env"], name);
        assert_eq!(invalid(&text), "chain.indexer_token_env", "{name:?}");
    }
    let long = "A".repeat(129);
    let text = with(PREVIEW, &["chain", "indexer_token_env"], long);
    assert_eq!(invalid(&text), "chain.indexer_token_env");
    // The longest name, and the shortest.
    for name in ["A".repeat(128), "_".to_owned(), "a1".to_owned()] {
        let config = accepted(&with(
            PREVIEW,
            &["chain", "indexer_token_env"],
            name.clone(),
        ));
        assert!(
            matches!(&config.chain, ChainSection::Koios { token_env: Some(kept), .. }
                if *kept == name),
            "{name}"
        );
    }
    // The key that would hold the token itself does not exist.
    let text = with(PREVIEW, &["chain", "indexer_token"], "secret");
    assert!(is_parse_error(&refused(&text)));
}

// The second indexer may be run by another party: it is sent a token of its
// own, named apart, and never the first's. A token for a second indexer the
// file does not name is a mistake.
#[cfg(feature = "indexer")]
#[test]
fn a_second_indexer_has_its_own_token() {
    let second = with(
        PREVIEW,
        &["chain", "indexer_url_secondary"],
        "https://other.example",
    );
    let config = accepted(&with(
        &second,
        &["chain", "indexer_token_env_secondary"],
        "OTHER_TOKEN",
    ));
    assert!(
        matches!(&config.chain, ChainSection::Koios {
            token_env: Some(first),
            secondary_token_env: Some(other),
            ..
        } if first == "KOIOS_TOKEN" && other == "OTHER_TOKEN"),
        "{:?}",
        config.chain
    );
    // Without one, the second indexer is asked without a token.
    assert!(matches!(
        &accepted(&second).chain,
        ChainSection::Koios {
            secondary_token_env: None,
            ..
        }
    ));
    let lone = with(
        PREVIEW,
        &["chain", "indexer_token_env_secondary"],
        "OTHER_TOKEN",
    );
    assert_eq!(invalid(&lone), "chain.indexer_token_env_secondary");
    for name in ["", "1TOKEN", "OTHER-TOKEN"] {
        let text = with(&second, &["chain", "indexer_token_env_secondary"], name);
        assert_eq!(
            invalid(&text),
            "chain.indexer_token_env_secondary",
            "{name:?}"
        );
    }
}

// A file that names the indexer is refused by a build that cannot read
// one, whatever else the file says, and the refusal says what to do.
#[test]
fn an_indexer_in_a_build_without_one_is_refused() {
    let text = with(DEVNET, &["chain", "source"], "koios");
    let error = parse_at(&text, base(), base(), WITHOUT_INDEXER)
        .expect_err("the build cannot read an indexer");
    assert!(matches!(error, ConfigError::IndexerNotBuilt), "{error}");
    assert!(error.to_string().contains("indexer"));
    // A devnet is read by either build.
    assert_eq!(
        parse_at(DEVNET, base(), base(), WITHOUT_INDEXER).expect("a devnet needs no indexer"),
        devnet_node(base())
    );
}

#[cfg(feature = "indexer")]
#[test]
fn a_cardano_network_asks_for_a_confirmation_depth_of_ten_blocks() {
    let text = with(PREVIEW, &["profile", "confirmation_depth"], 9);
    assert_eq!(invalid(&text), "profile.confirmation_depth");
    let config = accepted(&with(PREVIEW, &["profile", "confirmation_depth"], 10));
    assert_eq!(config.profile.confirmation_depth, 10);
    // A devnet's chain never replaces a block.
    assert_eq!(accepted(DEVNET).profile.confirmation_depth, 0);
}

#[test]
fn the_poll_interval_is_a_millisecond_at_least_and_a_day_at_most() {
    let key = ["chain", "poll_interval_ms"];
    assert_eq!(invalid(&with(DEVNET, &key, 0)), "chain.poll_interval_ms");
    let day = i64::try_from(MAX_SETTING_MS).expect("a day in milliseconds");
    assert_eq!(
        invalid(&with(DEVNET, &key, day + 1)),
        "chain.poll_interval_ms"
    );
    for millis in [1, day] {
        let config = accepted(&with(DEVNET, &key, millis));
        let expected = ms(u64::try_from(millis).expect("above zero"));
        assert!(matches!(
            config.chain,
            ChainSection::Devnet { poll_interval, .. } if poll_interval == expected
        ));
    }
}

#[test]
fn the_script_hash_is_fifty_six_hex_digits() {
    let key = ["deployment", "parameter_script_hash"];
    for hash in [
        "",
        "0a0b",
        // One digit short and one long.
        "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242",
        "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324250",
        // The length of a hash, and not hex.
        "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242g",
        "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232 25",
    ] {
        assert_eq!(
            invalid(&with(DEVNET, &key, hash)),
            "deployment.parameter_script_hash",
            "{hash:?}"
        );
    }
}

#[test]
fn the_token_is_a_policy_and_a_name_of_thirty_two_bytes_at_most() {
    let key = ["deployment", "parameter_token"];
    let policy = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b";
    let token = |name: &str| accepted(&with(DEVNET, &key, format!("{policy}.{name}")));
    assert_eq!(
        token("").deployment.parameter_token,
        Some((TOKEN_POLICY, Vec::new()))
    );
    assert_eq!(
        token(&"ab".repeat(32)).deployment.parameter_token,
        Some((TOKEN_POLICY, vec![0xab; 32]))
    );
    for text in [
        policy.to_owned(),
        format!("{policy}.{}", "ab".repeat(33)),
        format!("{policy}.abc"),
        format!("{policy}.zz"),
        format!("{}.ab", &policy[2..]),
        format!("{policy}.ab.cd"),
        ".ab".to_owned(),
    ] {
        assert_eq!(
            invalid(&with(DEVNET, &key, text.clone())),
            "deployment.parameter_token",
            "{text:?}"
        );
    }
}

// ---------------------------------------------------------------------
// The node, the epoch engine, the log.

#[test]
fn paths_are_resolved_against_the_directory_of_the_file() {
    let config = accepted(&with(DEVNET, &["node", "data_dir"], "/var/lib/node"));
    assert_eq!(config.node.key_file, base().join("node.sk"));
    assert_eq!(config.node.data_dir, PathBuf::from("/var/lib/node"));
    // The socket's default follows the node's directory.
    assert_eq!(
        config.control.listen,
        ControlAddr::Unix(PathBuf::from("/var/lib/node/control.sock"))
    );
    for key in [["node", "key_file"], ["node", "data_dir"]] {
        assert_eq!(
            invalid(&with(DEVNET, &key, "")),
            format!("node.{}", key[1]),
            "an empty path"
        );
    }
    assert_eq!(
        invalid(&with(DEVNET, &["chain", "devnet_dir"], "")),
        "chain.devnet_dir"
    );
    // A path the operating system could not be handed.
    assert_eq!(
        invalid(&with(DEVNET, &["node", "key_file"], "node\0.sk")),
        "node.key_file"
    );
}

#[test]
fn the_worker_threads_are_between_one_and_the_most() {
    let key = ["node", "worker_threads"];
    assert_eq!(invalid(&with(DEVNET, &key, 0)), "node.worker_threads");
    let most = i64::try_from(MAX_WORKER_THREADS).expect("a small count");
    assert_eq!(
        invalid(&with(DEVNET, &key, most + 1)),
        "node.worker_threads"
    );
    assert_eq!(
        accepted(&with(DEVNET, &key, most)).node.worker_threads,
        Some(nonzero(MAX_WORKER_THREADS))
    );
    assert!(is_parse_error(&refused(&with(DEVNET, &key, -1))));
}

#[test]
fn the_epoch_settings_are_read_and_a_redial_interval_of_no_slot_is_refused() {
    let text = with(DEVNET, &["epoch", "redial_interval_slots"], 0);
    assert_eq!(invalid(&text), "epoch.redial_interval_slots");
    let text = with(DEVNET, &["epoch", "redial_interval_slots"], 1);
    assert_eq!(accepted(&text).epoch.redial_interval_slots, 1);
    let text = with(
        &with(DEVNET, &["epoch", "degraded_policy"], "stop"),
        &["epoch", "max_hold_epochs"],
        0,
    );
    assert_eq!(
        accepted(&text).epoch,
        EpochConfig {
            degraded_policy: DegradedPolicy::Stop,
            redial_interval_slots: 30,
            max_hold_epochs: 0,
            pin: None,
        }
    );
    // The longest hold a file can state: a TOML integer's greatest value.
    let text = with(DEVNET, &["epoch", "max_hold_epochs"], i64::MAX);
    assert_eq!(accepted(&text).epoch.max_hold_epochs, u64::MAX >> 1);
    let text = with(DEVNET, &["epoch", "degraded_policy"], "wait");
    assert!(is_parse_error(&refused(&text)));
}

#[test]
fn a_pinned_checkpoint_takes_both_keys_and_the_policy_that_freezes() {
    let digest = "c3".repeat(32);
    let freezing = with(DEVNET, &["epoch", "degraded_policy"], "freeze");
    assert_eq!(
        accepted(&freezing).epoch.degraded_policy,
        DegradedPolicy::Freeze
    );
    assert_eq!(accepted(&freezing).epoch.pin, None);
    let pinned = with(
        &with(&freezing, &["epoch", "pinned_epoch"], 7),
        &["epoch", "pinned_snapshot"],
        digest.as_str(),
    );
    assert_eq!(
        accepted(&pinned).epoch.pin,
        Some(EpochPin {
            epoch: EpochIndex::new(7),
            snapshot: [0xc3; 32],
        })
    );
    // One key without the other.
    let text = with(&freezing, &["epoch", "pinned_epoch"], 7);
    assert_eq!(invalid(&text), "epoch.pinned_snapshot");
    let text = with(&freezing, &["epoch", "pinned_snapshot"], digest.as_str());
    assert_eq!(invalid(&text), "epoch.pinned_epoch");
    // A pin under a policy that does not freeze.
    for policy in ["hold", "stop"] {
        let text = with(&pinned, &["epoch", "degraded_policy"], policy);
        assert_eq!(invalid(&text), "epoch.pinned_epoch");
    }
    // A digest that is not 32 bytes in hexadecimal, and the refusal does
    // not repeat it.
    for wrong in [
        "c3".repeat(31),
        "c3".repeat(33),
        "zz".repeat(32),
        String::new(),
    ] {
        let text = with(&pinned, &["epoch", "pinned_snapshot"], wrong.as_str());
        let error = refused(&text);
        assert!(
            matches!(
                error,
                ConfigError::Invalid {
                    key: "epoch.pinned_snapshot",
                    ..
                }
            ),
            "{error}"
        );
        if !wrong.is_empty() {
            assert!(!error.to_string().contains(&wrong));
        }
    }
    let text = with(&pinned, &["epoch", "pinned_epoch"], -1);
    assert!(is_parse_error(&refused(&text)));
}

#[test]
fn the_log_settings_are_one_of_their_values() {
    for (level, expected) in [
        ("trace", tracing::Level::TRACE),
        ("debug", tracing::Level::DEBUG),
        ("info", tracing::Level::INFO),
        ("warn", tracing::Level::WARN),
        ("error", tracing::Level::ERROR),
    ] {
        let config = accepted(&with(DEVNET, &["log", "level"], level));
        assert_eq!(config.log.level, expected);
    }
    for (format, expected) in [("text", LogFormat::Text), ("json", LogFormat::Json)] {
        let config = accepted(&with(DEVNET, &["log", "format"], format));
        assert_eq!(config.log.format, expected);
    }
    for (key, value) in [("level", "INFO"), ("level", "3"), ("format", "xml")] {
        assert!(is_parse_error(&refused(&with(
            DEVNET,
            &["log", key],
            value
        ))));
    }
}

// ---------------------------------------------------------------------
// The transport.

#[test]
fn the_listening_address_is_an_address_and_a_port() {
    let key = ["transport", "listen"];
    for address in ["", "localhost:4100", "127.0.0.1", "4100", "127.0.0.1:70000"] {
        assert_eq!(
            invalid(&with(DEVNET, &key, address)),
            "transport.listen",
            "{address:?}"
        );
    }
    let config = accepted(&with(DEVNET, &key, "[2001:db8::1]:0"));
    let expected: SocketAddr = "[2001:db8::1]:0".parse().expect("an address");
    assert_eq!(config.transport.listen, expected);
    // Whether private addresses may be dialled has no default.
    let text = without(DEVNET, &["transport", "allow_private_addresses"]);
    assert!(!accepted(&text).transport.allow_private_addresses);
}

#[test]
fn a_limit_the_file_does_not_state_is_the_transports_default() {
    let text = with(DEVNET, &["transport", "limits", "hello_timeout_ms"], 250);
    assert_eq!(
        accepted(&text).transport.limits,
        TransportLimits {
            hello_timeout: ms(250),
            ..TransportLimits::default()
        }
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One case for each kind of limit.
fn every_limit_is_held_to_its_range() {
    let limit = |key: &str, value: toml::Value| with(DEVNET, &["transport", "limits", key], value);
    let day = i64::try_from(MAX_SETTING_MS).expect("a day in milliseconds");
    for key in [
        "hello_timeout_ms",
        "handshake_timeout_ms",
        "connect_timeout_ms",
        "dns_timeout_ms",
        "dial_budget_ms",
        "write_timeout_ms",
        "close_drain_ms",
        "shutdown_flush_ms",
        "dial_queue_age_ms",
        "ping_after_ms",
        "dead_after_ms",
        "unlinked_grace_ms",
        "maintenance_interval_ms",
        "stable_after_ms",
        "violation_cooloff_ms",
    ] {
        for value in [0, day + 1] {
            assert_eq!(
                invalid(&limit(key, value.into())),
                format!("transport.limits.{key}"),
                "{key} = {value}"
            );
        }
        // The keep-alive's two times are in order whatever the file
        // states: each end of the range with the other time beside it.
        let (low, high) = match key {
            "ping_after_ms" => (
                limit(key, 5_000.into()),
                with(
                    &limit(key, (day - 1).into()),
                    &["transport", "limits", "dead_after_ms"],
                    day,
                ),
            ),
            "dead_after_ms" => (
                with(
                    &limit(key, 5_001.into()),
                    &["transport", "limits", "ping_after_ms"],
                    5_000,
                ),
                limit(key, day.into()),
            ),
            _ => (limit(key, 1.into()), limit(key, day.into())),
        };
        accepted(&low);
        accepted(&high);
    }
    let frame = i64::try_from(MAX_FRAME_PAYLOAD).expect("a megabyte");
    for (key, most) in [
        ("max_pending_inbound", 65_536),
        ("max_name_lookups", 1_024),
        ("max_endpoints_per_peer", 64),
        ("max_addrs_per_name", 64),
        ("inbound_window", 1_048_576),
        ("max_sessions", 65_536),
        ("max_inbound_sessions", 65_536),
        ("max_pending_per_source", 65_536),
    ] {
        for value in [0, most + 1] {
            assert_eq!(
                invalid(&limit(key, value.into())),
                format!("transport.limits.{key}"),
                "{key} = {value}"
            );
        }
        // Sessions a peer opened are no more than sessions in all,
        // whatever the file states.
        let (low, high) = match key {
            "max_sessions" => (
                with(
                    &limit(key, 1.into()),
                    &["transport", "limits", "max_inbound_sessions"],
                    1,
                ),
                limit(key, most.into()),
            ),
            "max_inbound_sessions" => (
                limit(key, 1.into()),
                with(
                    &limit(key, most.into()),
                    &["transport", "limits", "max_sessions"],
                    most,
                ),
            ),
            _ => (limit(key, 1.into()), limit(key, most.into())),
        };
        accepted(&low);
        accepted(&high);
    }
    for key in [
        "control_queue",
        "data_queue",
        "recovery_queue",
        "dial_queue",
    ] {
        let name = format!("transport.limits.{key}");
        // No frame, more frames than the most, more bytes than the most.
        assert_eq!(invalid(&limit(key, pair(0, frame))), name);
        assert_eq!(invalid(&limit(key, pair(1_048_577, frame))), name);
        assert_eq!(invalid(&limit(key, pair(1, 1_073_741_825))), name);
        // Not room for one frame of the largest size.
        assert_eq!(invalid(&limit(key, pair(1, frame - 1))), name);
        accepted(&limit(key, pair(1, frame)));
        accepted(&limit(key, pair(1_048_576, 1_073_741_824)));
    }
    for key in [
        "accept_rate_per_source",
        "control_in",
        "data_in_frames",
        "data_in_bytes",
        "recovery_request_in",
        "recovery_response_in_frames",
        "recovery_response_in_bytes",
        "recovery_out_rate",
    ] {
        let name = format!("transport.limits.{key}");
        let most: i64 = 1 << 40;
        assert_eq!(invalid(&limit(key, pair(0, 1))), name);
        assert_eq!(invalid(&limit(key, pair(1, 0))), name);
        assert_eq!(invalid(&limit(key, pair(most + 1, 1))), name);
        assert_eq!(invalid(&limit(key, pair(1, most + 1))), name);
        accepted(&limit(key, pair(1, 1)));
        accepted(&limit(key, pair(most, most)));
    }
}

// A frame limit below the largest frame the protocol makes would close
// the session of every honest peer that sends one, and the node could
// forward nothing that large. The least a file can state holds them all.
#[test]
fn the_frame_size_is_at_least_the_largest_frame_of_the_protocol() {
    let key = ["transport", "limits", "max_frame_payload"];
    let least = i64::try_from(MIN_FRAME_PAYLOAD).expect("a small size");
    let most = i64::try_from(MAX_FRAME_PAYLOAD).expect("a megabyte");
    assert_eq!(MIN_FRAME_PAYLOAD, 263_168);
    for value in [0, 1, 1_000, 65_536, 70_000, 262_144, least - 1, most + 1] {
        let error = refused(&with(DEVNET, &key, value));
        assert!(
            matches!(&error, ConfigError::Invalid { key: "transport.limits.max_frame_payload", reason }
                if reason.contains("263168") && reason.contains("1048576")),
            "{value}: {error}"
        );
    }
    for value in [least, most] {
        let stated = usize::try_from(value).expect("above zero");
        assert_eq!(
            accepted(&with(DEVNET, &key, value))
                .transport
                .limits
                .max_frame_payload,
            stated
        );
    }
}

/// A message with a payload of `payload` bytes.
fn message_with_payload(payload: usize) -> DecodedMessage {
    DecodedMessage {
        topic: [0x11; 32],
        scheme: crate::SignatureScheme::Ed25519,
        publisher: [0x22; 32],
        parent: [0x33; 32],
        sequence: u64::MAX,
        timestamp_ms: u64::MAX,
        payload: vec![0x5a; payload],
        signature: vec![0x44; 64],
    }
}

/// The longest message there is: of version 2, with the largest payload.
fn longest_v2() -> DecodedMessage {
    let scheme = crate::SignatureScheme::SlhDsaSha2_128s;
    DecodedMessage {
        scheme,
        signature: vec![0x44; scheme.signature_len()],
        ..message_with_payload(crate::cip::message::MAX_PAYLOAD_LEN)
    }
}

/// How long `message` is as a response embeds it.
fn embedded_len(message: &DecodedMessage) -> usize {
    message.encode().len()
}

/// A message whose encoding is `len` bytes long.
fn message_of_len(len: usize) -> DecodedMessage {
    let empty = embedded_len(&message_with_payload(0));
    (len.saturating_sub(empty + 8)..=len)
        .map(message_with_payload)
        .find(|message| embedded_len(message) == len)
        .expect("a message of the length exists")
}

// The floor against the frames themselves: a frame is one type byte and
// one message, and the longest messages there are, each built to its
// limits and accepted by its own check, fit the least frame size a file
// can state.
#[test]
fn the_least_frame_size_holds_the_longest_message_of_every_kind() {
    let frame = |message: &WireMessage| 1 + crate::wire::encode(message).len();
    // As many messages as a response holds, of all the bytes it holds:
    // three of the longest, one that fills the rest, and the others
    // without a payload.
    let small = embedded_len(&message_with_payload(0));
    let filled = |count: usize| {
        let rest = MAX_RESPONSE_BYTES - 3 * MAX_ENCODED_LEN_V2 - (count - 4) * small;
        let mut messages = vec![longest_v2(); 3];
        messages.push(message_of_len(rest));
        messages.resize(count, message_with_payload(0));
        assert_eq!(
            messages.iter().map(embedded_len).sum::<usize>(),
            MAX_RESPONSE_BYTES
        );
        messages
    };

    assert_eq!(embedded_len(&longest_v2()), MAX_ENCODED_LEN_V2);
    let published = WireMessage::Dissemination(longest_v2());
    assert_eq!(frame(&published), 1 + 2 + MAX_ENCODED_LEN_V2);
    assert!(frame(&published) <= MIN_FRAME_PAYLOAD);

    let heads = CatchUpResponseBody {
        request_id: u64::MAX,
        status: ResponseStatus::Partial,
        heads: filled(MAX_HEAD_MESSAGES),
        next: Some([0xff; 32]),
    };
    assert_eq!(heads.validate(), Ok(()));
    let mut conflicts = filled(2 * MAX_RUN_MESSAGES);
    let run = conflicts.split_off(MAX_RUN_MESSAGES);
    let range = RangeResponseBody {
        request_id: u64::MAX,
        status: ResponseStatus::Partial,
        run,
        conflicts,
    };
    assert_eq!(range.validate(), Ok(()));
    // One byte more in either and it is no response.
    let mut over = range.clone();
    over.run[0] = message_with_payload(1);
    assert!(over.validate().is_err());

    for response in [
        WireMessage::CatchUpResponse(heads),
        WireMessage::RangeResponse(range),
    ] {
        let len = frame(&response);
        assert!(len > MAX_RESPONSE_BYTES, "{len}");
        assert!(len <= MIN_FRAME_PAYLOAD, "{len}");
    }
}

// A queue's room in bytes is measured against the frame size the file
// states, where it states one.
#[test]
fn a_queue_has_room_for_one_frame_of_the_size_the_file_states() {
    let small = with(
        DEVNET,
        &["transport", "limits", "max_frame_payload"],
        300_000,
    );
    let text = with(
        &small,
        &["transport", "limits", "data_queue"],
        pair(4, 299_999),
    );
    assert_eq!(invalid(&text), "transport.limits.data_queue");
    let text = with(
        &small,
        &["transport", "limits", "data_queue"],
        pair(4, 300_000),
    );
    assert_eq!(
        accepted(&text).transport.limits.data_queue,
        QueueBound {
            frames: 4,
            bytes: 300_000
        }
    );
}

#[test]
fn a_pair_is_two_numbers() {
    let limit = |value: toml::Value| with(DEVNET, &["transport", "limits", "data_queue"], value);
    let numbers =
        |values: &[i64]| toml::Value::Array(values.iter().map(|value| (*value).into()).collect());
    for value in [
        numbers(&[]),
        numbers(&[1]),
        numbers(&[1, 2_000_000, 3]),
        toml::Value::Integer(4),
        toml::Value::Array(vec!["1".into(), "2".into()]),
    ] {
        assert!(is_parse_error(&refused(&limit(value))));
    }
}

#[test]
fn two_limits_stated_together_are_in_order() {
    let limits = |pairs: &[(&str, i64)]| {
        pairs.iter().fold(DEVNET.to_owned(), |text, (key, value)| {
            with(&text, &["transport", "limits", key], *value)
        })
    };
    assert_eq!(
        invalid(&limits(&[
            ("max_sessions", 10),
            ("max_inbound_sessions", 11)
        ])),
        "transport.limits.max_inbound_sessions"
    );
    accepted(&limits(&[
        ("max_sessions", 10),
        ("max_inbound_sessions", 10),
    ]));
    assert_eq!(
        invalid(&limits(&[
            ("ping_after_ms", 5_000),
            ("dead_after_ms", 5_000)
        ])),
        "transport.limits.dead_after_ms"
    );
    accepted(&limits(&[
        ("ping_after_ms", 5_000),
        ("dead_after_ms", 5_001),
    ]));
    // A session that pings sooner than a peer on default settings answers
    // is not answered, and is given up.
    assert_eq!(
        invalid(&limits(&[
            ("ping_after_ms", 4_999),
            ("dead_after_ms", 60_000)
        ])),
        "transport.limits.ping_after_ms"
    );
    // One of the two stated is held to the default of the other: the
    // transport uses that default.
    let defaults = TransportLimits::default();
    let above = |value: usize| i64::try_from(value).expect("a count") + 1;
    assert_eq!(
        invalid(&limits(&[(
            "max_inbound_sessions",
            above(defaults.max_sessions)
        )])),
        "transport.limits.max_inbound_sessions"
    );
    let ping = i64::try_from(defaults.ping_after.as_millis()).expect("a time");
    assert_eq!(
        invalid(&limits(&[("dead_after_ms", ping)])),
        "transport.limits.dead_after_ms"
    );
    let dead = i64::try_from(defaults.dead_after.as_millis()).expect("a time");
    assert_eq!(
        invalid(&limits(&[("ping_after_ms", dead)])),
        "transport.limits.ping_after_ms"
    );
    // A refusal repeats no value the file states; a default it may give.
    let reason = |text: &str| match refused(text) {
        ConfigError::Invalid { reason, .. } => reason,
        other => panic!("refused for another reason: {other}"),
    };
    let stated = reason(&limits(&[
        ("max_sessions", 12_345),
        ("max_inbound_sessions", 23_456),
    ]));
    assert!(
        !stated.contains("12345") && !stated.contains("23456"),
        "{stated}"
    );
    let stated = reason(&limits(&[("max_sessions", 3)]));
    assert!(stated.contains("whose default is 384"), "{stated}");
    let stated = reason(&limits(&[("dead_after_ms", 4_321)]));
    assert!(!stated.contains("4321"), "{stated}");
    assert!(stated.contains("whose default is 20000"), "{stated}");
}

// `command_queue` bounded the manager task of the design, which the
// transport does not have (`deviations.md`, W23-7): the key is no longer
// one of the format.
#[test]
fn the_command_queue_is_not_a_key() {
    let text = with(DEVNET, &["transport", "limits", "command_queue"], 77);
    assert!(is_parse_error(&refused(&text)));
}

#[test]
fn the_seed_of_the_waits_is_kept_as_stated() {
    assert_eq!(accepted(DEVNET).transport.jitter_seed, None);
    let text = with(DEVNET, &["transport", "jitter_seed"], 0);
    assert_eq!(accepted(&text).transport.jitter_seed, Some(0));
}

// ---------------------------------------------------------------------
// The profile.

#[test]
fn the_population_range_is_in_order() {
    let text = with(DEVNET, &["profile", "population_min"], 41);
    assert_eq!(invalid(&text), "profile.population_min");
    let text = with(DEVNET, &["profile", "population_min"], 40);
    assert_eq!(accepted(&text).profile.population, range(40, 40));
}

#[test]
fn the_pick_count_is_one_at_least() {
    let key = ["profile", "pick_count"];
    assert_eq!(invalid(&with(DEVNET, &key, 0)), "profile.pick_count");
    assert_eq!(
        accepted(&with(DEVNET, &key, 1)).profile.pick_count,
        nonzero(1)
    );
    // An admission budget of none is one.
    let config = accepted(&with(DEVNET, &["profile", "admission_budget"], 0));
    assert_eq!(config.profile.admission_budget, 0);
}

#[test]
fn the_fractions_of_the_profile_are_held_to_their_ranges() {
    let profile = |key: &str, value: &str| with(DEVNET, &["profile", key], value);
    // Below one.
    for key in ["adversarial_fraction", "honest_downtime"] {
        assert_eq!(invalid(&profile(key, "1/1")), format!("profile.{key}"));
        assert_eq!(invalid(&profile(key, "5/5")), format!("profile.{key}"));
        accepted(&profile(key, "0/7"));
        accepted(&profile(key, "999/1000"));
    }
    // Above zero.
    assert_eq!(
        invalid(&profile("failure_target", "0/1")),
        "profile.failure_target"
    );
    accepted(&profile("failure_target", "1/1"));
    // A fraction at all.
    for key in ["adversarial_fraction", "failure_target", "honest_downtime"] {
        for text in [
            "",
            "1",
            "0.2",
            "1/",
            "/5",
            "1/0",
            "3/2",
            " 1/5",
            "1/5 ",
            "+1/5",
            "-1/5",
            "1/5/7",
            "1/ 5",
            "0x1/5",
            "1/18446744073709551616",
        ] {
            assert_eq!(
                invalid(&profile(key, text)),
                format!("profile.{key}"),
                "{text:?}"
            );
        }
        // A number is not a fraction: the file states the two terms.
        let error = refused(&with(DEVNET, &["profile", key], 1));
        assert!(is_parse_error(&error), "{error}");
    }
}

#[test]
fn the_adversarys_identities_are_all_or_a_count() {
    let key = ["profile", "adversary_identities"];
    assert_eq!(
        accepted(&with(DEVNET, &key, "all"))
            .profile
            .adversary_identities,
        AdversaryIdentities::All
    );
    assert_eq!(
        accepted(&with(DEVNET, &key, 0))
            .profile
            .adversary_identities,
        AdversaryIdentities::Count(0)
    );
    assert_eq!(
        accepted(&with(DEVNET, &key, i64::MAX))
            .profile
            .adversary_identities,
        AdversaryIdentities::Count(u64::MAX >> 1)
    );
    for value in [
        toml::Value::from("some"),
        toml::Value::from("7"),
        toml::Value::from("ALL"),
        toml::Value::from(-1),
        toml::Value::from(0.5),
        toml::Value::from(true),
    ] {
        let error = refused(&with(DEVNET, &key, value));
        assert!(is_parse_error(&error), "{error}");
    }
}

#[test]
fn the_bias_is_at_most_the_length_of_the_randomness() {
    let key = ["profile", "beacon_bias_bits"];
    let most = i64::from(MAX_BEACON_BIAS_BITS);
    assert_eq!(
        invalid(&with(DEVNET, &key, most + 1)),
        "profile.beacon_bias_bits"
    );
    assert_eq!(
        accepted(&with(DEVNET, &key, most)).profile.beacon_bias_bits,
        MAX_BEACON_BIAS_BITS
    );
}

// The digest of a profile, against values computed by other code: the
// preimage is the tag behind its four-byte length, and every number as
// eight big-endian bytes.
#[test]
fn the_digest_of_a_profile_is_pinned() {
    let digest = |profile: &ProfileSection| hex::encode(profile.digest());
    // The devnet's defaults.
    assert_eq!(
        digest(&deployment_profile(0)),
        "c3f5d9c80fe13127a14a0add821491d04487e44702b937d4dc11d2e0fd67a753"
    );
    assert_eq!(
        digest(&accepted(DEVNET).profile),
        digest(&deployment_profile(0))
    );
    // The same at the depth of the preview file.
    assert_eq!(
        digest(&deployment_profile(30)),
        "0eabaff084267fd5cce17e65f4952680e01a3d75aa2ca64873bad80cc0cc2a12"
    );
    // A count of identities, a downtime, a range and a bias.
    assert_eq!(
        digest(&every_key(base()).profile),
        "935ede3c0bd7097e01d352a36e374cc73ce39c578ef94a6940794a59d3fc920a"
    );
    // The least of everything, a count of no identity among it: not the
    // digest of "all".
    let least = ProfileSection {
        pick_count: nonzero(1),
        admission_budget: 0,
        adversarial_fraction: ratio(0, 1),
        failure_target: ratio(1, 1),
        honest_downtime: ratio(0, 1),
        adversary_identities: AdversaryIdentities::Count(0),
        confirmation_depth: 0,
        population: range(0, 0),
        beacon_bias_bits: 256,
    };
    assert_eq!(
        digest(&least),
        "974f47832f6841a5d1628789db52a0431ded619b8a1b80635fd8a77442f85874"
    );
}

// A fraction that is not in lowest terms is the fraction it reduces to:
// two files that state it differently show one digest.
#[test]
fn a_fraction_written_unreduced_gives_the_digest_of_the_reduced_one() {
    let unreduced = with(DEVNET, &["profile", "adversarial_fraction"], "2/10");
    assert_eq!(
        accepted(&unreduced).profile.digest(),
        accepted(DEVNET).profile.digest()
    );
    let zero = with(DEVNET, &["profile", "honest_downtime"], "0/9");
    assert_eq!(
        accepted(&zero).profile.digest(),
        accepted(DEVNET).profile.digest()
    );
}

// ---------------------------------------------------------------------
// The local interface.

#[test]
fn a_tcp_control_address_is_a_loopback_address_with_a_token_file() {
    let listen = |address: &str| with(DEVNET, &["control", "listen"], address);
    for address in [
        "tcp:0.0.0.0:4200",
        "tcp:192.168.1.4:4200",
        "tcp:[::]:4200",
        "tcp:[2001:db8::1]:4200",
        "tcp:localhost:4200",
        "tcp:127.0.0.1",
        "127.0.0.1:4200",
        "udp:127.0.0.1:4200",
        "unix:",
        "",
    ] {
        let text = with(
            &listen(address),
            &["control", "token_file"],
            "control.token",
        );
        assert_eq!(invalid(&text), "control.listen", "{address:?}");
    }
    // A loopback address, and no file for the token.
    assert_eq!(invalid(&listen("tcp:127.0.0.1:4200")), "control.token_file");
    for address in ["tcp:127.0.0.1:4200", "tcp:[::1]:0", "tcp:127.8.9.10:1"] {
        let text = with(
            &listen(address),
            &["control", "token_file"],
            "control.token",
        );
        let config = accepted(&text);
        assert_eq!(config.control.listen.to_string(), address);
        assert_eq!(
            config.control.token_file,
            Some(base().join("control.token"))
        );
    }
}

// A token file is what a TCP address is protected by. Beside a Unix
// socket it would be a setting that does nothing.
#[test]
fn a_unix_socket_takes_no_token_file() {
    let text = with(DEVNET, &["control", "token_file"], "control.token");
    assert_eq!(invalid(&text), "control.token_file");
    let text = with(DEVNET, &["control", "listen"], "unix:run/control.sock");
    assert_eq!(
        accepted(&text).control,
        ControlSection {
            listen: ControlAddr::Unix(base().join("run/control.sock")),
            token_file: None,
            notification_buffer: 4_096,
        }
    );
}

// The content of the token file is what every client of a TCP control
// address presents, to whatever listens there. A secret key file named
// as the token file would be sent as that token. And a socket or a
// directory at the path of a key file is a node that cannot start, or a
// key file replaced.
#[test]
fn a_secret_key_file_is_no_other_path_of_the_file() {
    let publisher = format!("{DEVNET}\n[[publisher]]\nkey_file = \"keys/p0.sk\"\n");
    let tcp = |text: &str, token: &str| {
        with(
            &with(text, &["control", "listen"], "tcp:127.0.0.1:4200"),
            &["control", "token_file"],
            token,
        )
    };
    // The token file: the node's key file, a publisher's, and the first
    // by another spelling.
    for (text, token) in [
        (DEVNET, "node.sk"),
        (DEVNET, "./node.sk"),
        (DEVNET, "/etc/pubsub/node.sk"),
        (publisher.as_str(), "keys/p0.sk"),
    ] {
        assert_eq!(invalid(&tcp(text, token)), "control.token_file", "{token}");
    }
    assert_eq!(
        accepted(&tcp(&publisher, "control.token"))
            .control
            .token_file,
        Some(base().join("control.token"))
    );

    // The socket: stated, and where the node's directory puts it.
    for (text, socket) in [
        (DEVNET, "unix:node.sk"),
        (DEVNET, "unix:/etc/pubsub/node.sk"),
        (publisher.as_str(), "unix:keys/p0.sk"),
    ] {
        assert_eq!(
            invalid(&with(text, &["control", "listen"], socket)),
            "control.listen",
            "{socket}"
        );
    }
    let text = with(DEVNET, &["node", "key_file"], "data/control.sock");
    assert_eq!(invalid(&text), "control.listen");

    // The node's directory.
    assert_eq!(
        invalid(&with(DEVNET, &["node", "data_dir"], "node.sk")),
        "node.data_dir"
    );
    assert_eq!(
        invalid(&with(&publisher, &["node", "data_dir"], "keys/p0.sk")),
        "node.data_dir"
    );
    // A key file inside the node's directory is none of these.
    let text = with(DEVNET, &["node", "key_file"], "data/node.sk");
    assert_eq!(accepted(&text).node.key_file, base().join("data/node.sk"));
}

#[test]
fn the_notification_buffer_is_held_to_its_range() {
    let key = ["control", "notification_buffer"];
    for value in [0, 15, 1_048_577] {
        assert_eq!(
            invalid(&with(DEVNET, &key, value)),
            "control.notification_buffer"
        );
    }
    for value in [16_usize, 1_048_576] {
        let stated = i64::try_from(value).expect("a small count");
        assert_eq!(
            accepted(&with(DEVNET, &key, stated))
                .control
                .notification_buffer,
            value
        );
    }
}

#[test]
fn a_control_address_is_read_from_its_text_and_written_back() {
    assert_eq!(
        "unix:/run/pubsub/control.sock".parse(),
        Ok(ControlAddr::Unix(PathBuf::from("/run/pubsub/control.sock")))
    );
    assert_eq!(
        "unix:control.sock".parse(),
        Ok(ControlAddr::Unix(PathBuf::from("control.sock")))
    );
    assert_eq!(
        "unix:".parse::<ControlAddr>(),
        Err(ControlAddrError::EmptyPath)
    );
    assert_eq!(
        "control.sock".parse::<ControlAddr>(),
        Err(ControlAddrError::Form)
    );
    assert_eq!(
        "tcp:nowhere".parse::<ControlAddr>(),
        Err(ControlAddrError::Address)
    );
    assert_eq!(
        "tcp:10.0.0.1:1".parse::<ControlAddr>(),
        Err(ControlAddrError::NotLoopback)
    );
    // A loopback address as IPv6 writes an IPv4 one is not written out.
    assert_eq!(
        "tcp:[::ffff:127.0.0.1]:1".parse::<ControlAddr>(),
        Err(ControlAddrError::NotLoopback)
    );
    let address: ControlAddr = "tcp:[::1]:4200".parse().expect("a loopback address");
    assert_eq!(address.to_string(), "tcp:[::1]:4200");
    assert!(LoopbackAddr::new("8.8.8.8:53".parse().expect("an address")).is_none());
}

// ---------------------------------------------------------------------
// The publisher keys and recovery.

#[test]
fn the_publisher_key_files_are_kept_in_the_order_of_the_file() {
    let text = format!(
        "{DEVNET}\n[[publisher]]\nkey_file = \"b.sk\"\n\n[[publisher]]\nkey_file = \"/keys/a.sk\"\n"
    );
    assert_eq!(
        accepted(&text).publishers,
        vec![base().join("b.sk"), PathBuf::from("/keys/a.sk")]
    );
    let empty = format!("{DEVNET}\n[[publisher]]\nkey_file = \"\"\n");
    assert_eq!(invalid(&empty), "publisher.key_file");
    let twice = format!(
        "{DEVNET}\n[[publisher]]\nkey_file = \"b.sk\"\n\n[[publisher]]\nkey_file = \"b.sk\"\n"
    );
    assert_eq!(invalid(&twice), "publisher.key_file");
    let unnamed = format!("{DEVNET}\n[[publisher]]\n");
    assert!(is_parse_error(&refused(&unnamed)));
}

// One file stated by two tables is refused by where it is stated, the
// tables counted from 1 in the order of the file, and not by what is
// stated there: text written where a file's name belongs is not shown.
#[test]
fn a_publisher_key_file_stated_twice_is_named_by_its_tables_and_not_shown() {
    let tables = |files: &[&str]| {
        let mut text = DEVNET.to_owned();
        for file in files {
            write!(text, "\n[[publisher]]\nkey_file = \"{file}\"\n")
                .expect("text is written to a string");
        }
        text
    };
    let error = refused(&tables(&["a.sk", "S3CR3T", "c.sk", "S3CR3T"]));
    assert!(
        matches!(&error, ConfigError::Invalid { key, .. } if *key == "publisher.key_file"),
        "{error}"
    );
    let said = shown(&error);
    assert!(!said.contains("S3CR3T"), "{said}");
    assert!(
        error
            .to_string()
            .contains("tables 2 and 4 of [[publisher]]"),
        "{error}"
    );
    // The same file by a relative and an absolute path, which are one
    // path once the first is resolved.
    let error = refused(&tables(&["/etc/pubsub/S3CR3T", "S3CR3T"]));
    assert!(!shown(&error).contains("S3CR3T"), "{error}");
    assert!(
        error
            .to_string()
            .contains("tables 1 and 2 of [[publisher]]"),
        "{error}"
    );
}

#[test]
fn a_file_states_so_many_publisher_keys_and_no_more() {
    let publishers = |count: usize| {
        let mut text = DEVNET.to_owned();
        for index in 0..count {
            write!(text, "\n[[publisher]]\nkey_file = \"p{index}.sk\"\n")
                .expect("a string is written to");
        }
        text
    };
    assert_eq!(
        accepted(&publishers(MAX_PUBLISHERS)).publishers.len(),
        MAX_PUBLISHERS
    );
    assert_eq!(invalid(&publishers(MAX_PUBLISHERS + 1)), "publisher");
}

#[test]
fn the_recovery_settings_are_held_to_the_bounds_of_recovery() {
    let recovery = |key: &str, value: i64| with(DEVNET, &["recovery", key], value);
    // A bound of the settings themselves.
    let error = refused(&recovery("request_timeout_ticks", 0));
    assert!(
        matches!(&error, ConfigError::Invalid { key: "recovery", reason }
            if reason.contains("request_timeout_ticks")),
        "{error}"
    );
    // A relation between two of them.
    let error = refused(&recovery("catchup_peers", 7));
    assert!(
        matches!(&error, ConfigError::Invalid { key: "recovery", reason }
            if reason.contains("catchup_peers_max")),
        "{error}"
    );
    // A value the setting's type cannot hold.
    for (key, most) in [
        ("range_peers_per_pass", 255),
        ("catchup_peers_max", 255),
        ("max_inflight_total", 255),
        ("max_inflight_per_peer", 255),
        ("catchup_max_pages", 65_535),
    ] {
        assert_eq!(
            invalid(&recovery(key, most + 1)),
            format!("recovery.{key}"),
            "{key}"
        );
        accepted(&recovery(key, most));
    }
    assert!(is_parse_error(&refused(&recovery("retry_ticks", -1))));
}

#[test]
fn what_recovery_writes_is_one_of_three() {
    for (text, mode) in [
        ("off", PersistenceMode::Off),
        ("tracker-only", PersistenceMode::TrackerOnly),
        ("tracker-and-bodies", PersistenceMode::TrackerAndBodies),
    ] {
        let config = accepted(&with(DEVNET, &["recovery", "persistence"], text));
        assert_eq!(config.recovery.persistence, mode);
    }
    let text = with(DEVNET, &["recovery", "persistence"], "everything");
    assert!(is_parse_error(&refused(&text)));
    let text = with(DEVNET, &["recovery", "fresh_start"], true);
    assert!(accepted(&text).recovery.fresh_start);
    assert!(!accepted(DEVNET).recovery.fresh_start);
}

// The list of received deliveries grows for as long as a node runs. No
// key of a file turns it on.
#[test]
fn no_key_turns_the_list_of_received_deliveries_on() {
    assert_eq!(
        accepted(DEVNET).recovery.delivery_record,
        DeliveryRecord::NotificationsOnly
    );
    let text = with(DEVNET, &["recovery", "delivery_record"], "both");
    assert!(is_parse_error(&refused(&text)));
}

// ---------------------------------------------------------------------
// The file itself.

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("a file of the test is written");
    path
}

#[test]
fn a_file_of_the_most_bytes_is_read_and_one_byte_more_is_not() {
    let dir = tempfile::tempdir().expect("a directory for the test");
    let padded = |len: usize| {
        let mut text = DEVNET.to_owned();
        text.push('#');
        while text.len() < len {
            text.push('x');
        }
        text
    };
    let most = write(dir.path(), "most.toml", padded(MAX_CONFIG_BYTES).as_bytes());
    assert_eq!(
        load(&most).expect("a file of the most bytes"),
        devnet_node(dir.path())
    );
    let over = write(
        dir.path(),
        "over.toml",
        padded(MAX_CONFIG_BYTES + 1).as_bytes(),
    );
    assert!(matches!(
        load(&over),
        Err(ConfigError::FileTooLarge { limit: MAX_CONFIG_BYTES, path }) if path == over
    ));
}

// The bound holds for text that was never a file, too: it is looked at
// before the text is parsed.
#[test]
fn text_longer_than_a_file_may_be_is_not_parsed() {
    let mut text = DEVNET.to_owned();
    text.push('#');
    while text.len() <= MAX_CONFIG_BYTES {
        text.push('x');
    }
    assert!(matches!(
        parse(&text, base()),
        Err(ConfigError::FileTooLarge {
            limit: MAX_CONFIG_BYTES,
            ..
        })
    ));
    text.pop();
    assert_eq!(parse(&text, base()).ok(), Some(devnet_node(base())));
}

// A file that is too long is told so, whatever its bytes are: the bytes
// read of it end in the middle of a character here.
#[test]
fn a_file_too_long_is_refused_as_too_long_and_not_for_its_bytes() {
    let dir = tempfile::tempdir().expect("a directory for the test");
    let mut text = DEVNET.to_owned();
    text.push('#');
    if text.len() % 2 == 1 {
        text.push('x');
    }
    // Two bytes each, from an even length: the byte after the last one
    // allowed is the first of a character.
    while text.len() <= MAX_CONFIG_BYTES + 2 {
        text.push('\u{e9}');
    }
    let path = write(dir.path(), "long.toml", text.as_bytes());
    assert!(matches!(load(&path), Err(ConfigError::FileTooLarge { .. })));
}

// Opening a named pipe waits until something writes to it. A path that is
// one is refused without being opened.
#[cfg(unix)]
#[test]
fn a_named_pipe_is_refused_without_being_opened() {
    let dir = tempfile::tempdir().expect("a directory for the test");
    let pipe = dir.path().join("node.toml");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let (answer, answered) = std::sync::mpsc::channel();
    let path = pipe.clone();
    let reader = std::thread::spawn(move || {
        let _ = answer.send(load(&path));
    });
    let result = answered.recv_timeout(Duration::from_secs(10));
    if result.is_err() {
        // The reader waits in the open: a writer lets it go, so that the
        // test ends.
        drop(std::fs::OpenOptions::new().write(true).open(&pipe));
    }
    reader.join().expect("the reader ends");
    let result = result.expect("the pipe was opened, and the reader waited for a writer");
    assert!(
        matches!(&result, Err(ConfigError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::InvalidInput),
        "{result:?}"
    );
}

#[test]
fn what_is_not_a_readable_file_of_text_is_refused() {
    let dir = tempfile::tempdir().expect("a directory for the test");
    let io = |result: Result<NodeConfig, ConfigError>| match result {
        Err(ConfigError::Io { source, .. }) => source.kind(),
        other => panic!("not refused as a file: {other:?}"),
    };
    assert_eq!(
        io(load(&dir.path().join("absent.toml"))),
        std::io::ErrorKind::NotFound
    );
    // A directory, which a named pipe or a device would be refused as.
    assert_eq!(io(load(dir.path())), std::io::ErrorKind::InvalidInput);
    let binary = write(dir.path(), "binary.toml", &[0xff, 0xfe, 0x00, 0x80]);
    assert_eq!(io(load(&binary)), std::io::ErrorKind::InvalidData);
}

#[test]
fn a_refusal_names_the_file() {
    let dir = tempfile::tempdir().expect("a directory for the test");
    let path = write(dir.path(), "node.toml", b"[node]\nt_epoch = 5\n");
    let error = load(&path).expect_err("not a configuration");
    assert!(matches!(&error, ConfigError::Syntax { path: named, .. } if *named == path));
    assert!(error.to_string().contains("node.toml"));
}

// ---------------------------------------------------------------------
// What a refusal shows of the file.

/// Everything a refusal can be made to show: its message and its debug
/// form.
fn shown(error: &ConfigError) -> String {
    format!("{error}\n{error:?}")
}

// A secret key file handed to the node as its configuration is refused,
// and the refusal shows nothing of the key: not on the line an operator
// reads, and not in the form a log of the error would hold.
#[test]
fn a_secret_key_file_read_as_a_configuration_is_not_shown() {
    use crate::crypto::keyfile::{write_new_secret, SECRET_HRP};

    let dir = tempfile::tempdir().expect("a directory for the test");
    let path = dir.path().join("node.sk");
    write_new_secret(&path, &crate::Ed25519Signer::from_seed(&[1; 32])).expect("a key file");
    let secret = std::fs::read_to_string(&path).expect("the key file is text");
    let secret = secret.trim_end();
    assert!(secret.starts_with(SECRET_HRP) && secret.len() > 40);

    let error = load(&path).expect_err("a key file is no configuration");
    assert!(is_parse_error(&error), "{error}");
    let shown = shown(&error);
    assert!(!shown.contains(secret), "{shown}");
    assert!(!shown.contains(SECRET_HRP), "{shown}");
    assert!(!shown.contains(&secret[SECRET_HRP.len()..SECRET_HRP.len() + 12]));
    // It still says which file, and where in it.
    assert!(error.to_string().contains("node.sk"), "{error}");
    assert!(error.to_string().contains("line 1"), "{error}");
}

// A token written under a key the format does not have: the key is
// named, the token is not.
#[cfg(feature = "indexer")]
#[test]
fn a_value_under_a_key_the_format_does_not_know_is_not_shown() {
    let text = with(PREVIEW, &["chain", "indexer_token"], "s3cr3t-bearer-value");
    let error = refused(&text);
    assert!(is_parse_error(&error), "{error}");
    assert!(error.to_string().contains("indexer_token"), "{error}");
    assert!(!shown(&error).contains("s3cr3t"), "{}", shown(&error));
}

// A value of another type than its key takes, or one that is none of
// the words its key takes: the refusal says what the key takes and not
// what the file has there.
#[test]
fn a_value_that_is_not_of_its_keys_type_is_not_shown() {
    let cases: [(&[&str], toml::Value); 9] = [
        (&["node", "key_file"], 5_318_008.into()),
        (&["node", "worker_threads"], "s3cr3t".into()),
        (&["chain", "source"], "s3cr3t".into()),
        (&["chain", "poll_interval_ms"], "s3cr3t".into()),
        (&["profile", "pick_count"], "s3cr3t".into()),
        (&["profile", "adversary_identities"], "s3cr3t".into()),
        (&["transport", "limits", "data_queue"], "s3cr3t".into()),
        (&["log", "level"], "s3cr3t".into()),
        // Text made to look like the end of the message it is cut from.
        (&["profile", "pick_count"], "x, expected s3cr3t".into()),
    ];
    for (path, value) in cases {
        let error = refused(&with(DEVNET, path, value));
        assert!(is_parse_error(&error), "{path:?}: {error}");
        let shown = shown(&error);
        assert!(!shown.contains("s3cr3t"), "{path:?}: {shown}");
        assert!(!shown.contains("5318008"), "{path:?}: {shown}");
        assert!(error.to_string().contains("expected"), "{path:?}: {error}");
        assert!(error.to_string().contains("line "), "{path:?}: {error}");
    }
    // A number where the name of the token's variable belongs.
    #[cfg(feature = "indexer")]
    {
        let text = with(PREVIEW, &["chain", "indexer_token_env"], 123_456_789);
        assert!(!shown(&refused(&text)).contains("123456789"));
    }
}

// A refusal of text that is not TOML says where the text stops being
// TOML, counted in lines and characters from 1.
#[test]
fn a_refusal_of_text_that_is_not_toml_says_where() {
    // Two characters of two bytes each before the place: a column is
    // counted in characters.
    let text = format!("{DEVNET}\n[log]\n\"\u{e9}\u{e9}\" = oops\n");
    let line = DEVNET.lines().count() + 3;
    let error = refused(&text);
    assert!(is_parse_error(&error), "{error}");
    assert!(
        error
            .to_string()
            .contains(&format!("line {line}, column 8")),
        "{error}"
    );
    assert!(!shown(&error).contains("oops"), "{}", shown(&error));
}

// ---------------------------------------------------------------------
// What a refusal of a registry file shows, where a command prints it.

/// The refusal of a registry loader for `text`, which no table of whole
/// numbers is: the parser's own error, with the text in it.
fn loader_refusal(text: &str) -> ConfigError {
    type Tables = std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>;
    ConfigError::Parse {
        path: PathBuf::from("registry.toml"),
        source: toml::from_str::<Tables>(text).expect_err("the text is refused"),
    }
}

// The text of a secret key file, which is one line and no TOML: the
// refusal of a loader holds it, and what a command prints of the refusal
// does not. It has the file and the place.
#[test]
fn a_loaders_refusal_is_printed_without_the_text_it_refused() {
    let secret = "pubsub_sk1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3cr3t";
    let held = loader_refusal(&format!("{secret}\n"));
    assert!(
        shown(&held).contains(secret),
        "the loader's refusal holds it"
    );

    let printed = without_the_text(held);
    let said = shown(&printed);
    assert!(!said.contains(secret), "{said}");
    assert!(!said.contains("pubsub_sk"), "{said}");
    assert!(!said.contains("s3cr3t"), "{said}");
    let column = secret.len() + 1;
    assert!(
        matches!(
            &printed,
            ConfigError::Syntax { path, at, .. }
                if path == Path::new("registry.toml") && *at == Some((1, column))
        ),
        "{printed:?}"
    );
    assert_eq!(
        printed.to_string(),
        format!(
            "failed to parse TOML config \"registry.toml\" at line 1, column {column}: expected `.`, `=`"
        )
    );
}

// A value of another type than its key takes: the place is the value's,
// its line and its column counted from 1 and the column in characters,
// and what is said is what the key takes.
#[test]
fn a_loaders_refusal_of_a_value_says_where_and_what_was_expected() {
    // Two characters of two bytes each before the value.
    let printed = without_the_text(loader_refusal(
        "[first]\none = 1\n\"\u{e9}\u{e9}\" = \"s3cr3t\"\n",
    ));
    assert!(!shown(&printed).contains("s3cr3t"), "{}", shown(&printed));
    assert!(
        matches!(
            &printed,
            ConfigError::Syntax { at, message, .. }
                if *at == Some((3, 8)) && message == "expected u64"
        ),
        "{printed:?}"
    );
}

// A parser's error that names no place has none, and its sentence is cut
// as any other.
#[test]
fn a_loaders_refusal_that_names_no_place_has_none() {
    let source = <toml::de::Error as serde::de::Error>::custom(
        "invalid value: string \"s3cr3t\", expected a node",
    );
    let printed = without_the_text(ConfigError::Parse {
        path: PathBuf::from("registry.toml"),
        source,
    });
    assert_eq!(
        printed.to_string(),
        "failed to parse TOML config \"registry.toml\": expected a node"
    );
    assert!(!shown(&printed).contains("s3cr3t"), "{}", shown(&printed));
}

// Every refusal that is not the parser's is printed as it is.
#[test]
fn a_refusal_that_is_not_the_parsers_is_printed_as_it_is() {
    let others = || {
        [
            ConfigError::Io {
                path: PathBuf::from("registry.toml"),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            },
            ConfigError::InvalidPeer("registry.toml: empty".to_owned()),
            ConfigError::DuplicateSubscriptionEntry("node-a".to_owned()),
            ConfigError::DuplicateTopicEntry("weather".to_owned()),
            ConfigError::Syntax {
                path: PathBuf::from("node.toml"),
                at: Some((2, 3)),
                message: "expected a string".to_owned(),
            },
            refused(&with(DEVNET, &["profile", "pick_count"], 0)),
        ]
    };
    for (given, printed) in others().into_iter().zip(others().map(without_the_text)) {
        assert_eq!(shown(&printed), shown(&given));
    }
}

// A file with no directory in its path is read where the process is.
#[test]
fn a_bare_file_name_resolves_paths_against_no_directory() {
    assert_eq!(
        parse(DEVNET, Path::new("")).expect("a configuration"),
        devnet_node(Path::new(""))
    );
}

// Text nested as deep as a file allows does not exhaust the stack: it is
// refused as any other text that is not a configuration.
#[test]
fn deeply_nested_text_is_refused() {
    for (open, close) in [("[", "]"), ("{a=", "}")] {
        let depth = 20_000;
        let text = format!("x = {}1{}", open.repeat(depth), close.repeat(depth));
        assert!(text.len() < MAX_CONFIG_BYTES);
        assert!(is_parse_error(&refused(&text)));
    }
}

// ---------------------------------------------------------------------
// Fractions.

#[test]
fn a_fraction_is_reduced_and_between_zero_and_one() {
    assert_eq!(ratio(2, 10), ratio(1, 5));
    assert_eq!(
        (ratio(2, 10).numerator(), ratio(2, 10).denominator()),
        (1, 5)
    );
    assert_eq!((ratio(0, 9).numerator(), ratio(0, 9).denominator()), (0, 1));
    assert_eq!((ratio(7, 7).numerator(), ratio(7, 7).denominator()), (1, 1));
    assert!(ratio(0, 3).is_zero() && !ratio(0, 3).is_one());
    assert!(ratio(3, 3).is_one() && !ratio(3, 3).is_zero());
    assert_eq!(Ratio::new(1, 0), Err(RatioError::ZeroDenominator));
    assert_eq!(Ratio::new(0, 0), Err(RatioError::ZeroDenominator));
    assert_eq!(Ratio::new(2, 1), Err(RatioError::AboveOne));
    assert_eq!(
        Ratio::new(u64::MAX, u64::MAX).map(|ratio| ratio.to_string()),
        Ok("1/1".to_owned())
    );
    assert_eq!("1/10000".parse(), Ok(ratio(1, 10_000)));
    assert_eq!("00/01".parse(), Ok(ratio(0, 1)));
    assert_eq!("1/0".parse::<Ratio>(), Err(RatioError::ZeroDenominator));
    assert_eq!("3/2".parse::<Ratio>(), Err(RatioError::AboveOne));
    assert_eq!("0.2".parse::<Ratio>(), Err(RatioError::Form));
}

// ---------------------------------------------------------------------
// Properties.

fn arb_ratio() -> impl Strategy<Value = Ratio> {
    (1_u64..=10_000)
        .prop_flat_map(|denominator| (0..=denominator, Just(denominator)))
        .prop_map(|(numerator, denominator)| ratio(numerator, denominator))
}

fn arb_profile(least_depth: u64) -> impl Strategy<Value = ProfileSection> {
    (
        (1_usize..=64, 0_usize..=128),
        arb_ratio().prop_filter("below one", |ratio| !ratio.is_one()),
        arb_ratio().prop_filter("above zero", |ratio| !ratio.is_zero()),
        arb_ratio().prop_filter("below one", |ratio| !ratio.is_one()),
        prop_oneof![
            Just(AdversaryIdentities::All),
            (0_u64..=1_000_000).prop_map(AdversaryIdentities::Count),
        ],
        least_depth..=least_depth.saturating_add(100),
        (0_u64..=5_000, 0_u64..=5_000),
        0..=MAX_BEACON_BIAS_BITS,
    )
        .prop_map(
            |(
                (pick_count, admission_budget),
                adversarial_fraction,
                failure_target,
                honest_downtime,
                adversary_identities,
                confirmation_depth,
                (one, other),
                beacon_bias_bits,
            )| ProfileSection {
                pick_count: nonzero(pick_count),
                admission_budget,
                adversarial_fraction,
                failure_target,
                honest_downtime,
                adversary_identities,
                confirmation_depth,
                population: range(one.min(other), one.max(other)),
                beacon_bias_bits,
            },
        )
}

/// `profile` with one of its nine parts taken from `other`.
fn with_part_of(profile: ProfileSection, other: ProfileSection, part: usize) -> ProfileSection {
    let mut changed = profile;
    match part {
        0 => changed.pick_count = other.pick_count,
        1 => changed.admission_budget = other.admission_budget,
        2 => changed.adversarial_fraction = other.adversarial_fraction,
        3 => changed.failure_target = other.failure_target,
        4 => changed.honest_downtime = other.honest_downtime,
        5 => changed.adversary_identities = other.adversary_identities,
        6 => changed.confirmation_depth = other.confirmation_depth,
        7 => changed.population = other.population,
        _ => changed.beacon_bias_bits = other.beacon_bias_bits,
    }
    changed
}

/// A fraction either of whose terms can change while the other stays as
/// it is, both in lowest terms: not zero, which has one denominator, and
/// not a half, which has one numerator.
fn arb_ratio_of_two_free_terms() -> impl Strategy<Value = Ratio> {
    arb_ratio().prop_filter("each term can change alone", |ratio| {
        !ratio.is_zero() && ratio.denominator() != 2
    })
}

/// `ratio` with another numerator and its denominator.
fn with_other_numerator(ratio: Ratio) -> Ratio {
    let denominator = ratio.denominator();
    let numerator = match (ratio.numerator(), denominator) {
        // One whole: the only other fraction over one is zero.
        (_, 1) => 0,
        // One and the denominator less one share no factor with it.
        (1, _) => denominator - 1,
        _ => 1,
    };
    let other = self::ratio(numerator, denominator);
    assert_eq!(other.denominator(), denominator);
    assert_ne!(other.numerator(), ratio.numerator());
    other
}

/// `ratio` with another denominator and its numerator.
fn with_other_denominator(ratio: Ratio) -> Ratio {
    // What shares no factor with the denominator shares none with the sum.
    let other = self::ratio(ratio.numerator(), ratio.denominator() + ratio.numerator());
    assert_eq!(other.numerator(), ratio.numerator());
    assert_ne!(other.denominator(), ratio.denominator());
    other
}

/// Every profile that differs from `profile` in one term of one fraction
/// and in nothing else, each under the name of what was changed.
fn single_changes_of_fractions(profile: ProfileSection) -> Vec<(&'static str, ProfileSection)> {
    vec![
        (
            "adversarial_fraction, numerator",
            ProfileSection {
                adversarial_fraction: with_other_numerator(profile.adversarial_fraction),
                ..profile
            },
        ),
        (
            "adversarial_fraction, denominator",
            ProfileSection {
                adversarial_fraction: with_other_denominator(profile.adversarial_fraction),
                ..profile
            },
        ),
        (
            "failure_target, numerator",
            ProfileSection {
                failure_target: with_other_numerator(profile.failure_target),
                ..profile
            },
        ),
        (
            "failure_target, denominator",
            ProfileSection {
                failure_target: with_other_denominator(profile.failure_target),
                ..profile
            },
        ),
        (
            "honest_downtime, numerator",
            ProfileSection {
                honest_downtime: with_other_numerator(profile.honest_downtime),
                ..profile
            },
        ),
        (
            "honest_downtime, denominator",
            ProfileSection {
                honest_downtime: with_other_denominator(profile.honest_downtime),
                ..profile
            },
        ),
    ]
}

/// Every profile that differs from `profile` in one number of the digest
/// and in nothing else, each under the name of what was changed. The
/// fractions of `profile` are of two free terms and its population range
/// is not a single number.
fn single_changes(profile: ProfileSection) -> Vec<(&'static str, ProfileSection)> {
    let (min, max) = (profile.population.min(), profile.population.max());
    let mut changes = single_changes_of_fractions(profile);
    changes.extend([
        (
            "pick_count",
            ProfileSection {
                pick_count: nonzero(profile.pick_count.get() + 1),
                ..profile
            },
        ),
        (
            "admission_budget",
            ProfileSection {
                admission_budget: profile.admission_budget + 1,
                ..profile
            },
        ),
        (
            "adversary_identities, all or a count",
            ProfileSection {
                adversary_identities: match profile.adversary_identities {
                    AdversaryIdentities::All => AdversaryIdentities::Count(0),
                    AdversaryIdentities::Count(_) => AdversaryIdentities::All,
                },
                ..profile
            },
        ),
        (
            "confirmation_depth",
            ProfileSection {
                confirmation_depth: profile.confirmation_depth + 1,
                ..profile
            },
        ),
        (
            "population_min",
            ProfileSection {
                population: range(min + 1, max),
                ..profile
            },
        ),
        (
            "population_max",
            ProfileSection {
                population: range(min, max + 1),
                ..profile
            },
        ),
        (
            "beacon_bias_bits",
            ProfileSection {
                beacon_bias_bits: if profile.beacon_bias_bits == 0 {
                    1
                } else {
                    profile.beacon_bias_bits - 1
                },
                ..profile
            },
        ),
    ]);
    if let AdversaryIdentities::Count(count) = profile.adversary_identities {
        changes.push((
            "adversary_identities, the count",
            ProfileSection {
                adversary_identities: AdversaryIdentities::Count(count + 1),
                ..profile
            },
        ));
    }
    changes
}

fn arb_path() -> impl Strategy<Value = PathBuf> {
    proptest::collection::vec("[a-z0-9_.-]{1,8}", 1..4)
        .prop_map(|parts| PathBuf::from(format!("/{}", parts.join("/"))))
}

/// A path under `/<root>`. The key files, the node's directory, the
/// socket and the token file of a generated configuration are each under
/// a root of their own, so that none is at the path of a key file.
fn arb_path_under(root: &'static str) -> impl Strategy<Value = PathBuf> {
    arb_path().prop_map(move |path| {
        let below = path.strip_prefix("/").expect("the path begins at the root");
        Path::new("/").join(root).join(below)
    })
}

fn arb_millis() -> impl Strategy<Value = Duration> {
    prop_oneof![1..=MAX_SETTING_MS, 1_u64..=60_000].prop_map(Duration::from_millis)
}

fn arb_rate() -> impl Strategy<Value = Rate> {
    (1_u64..=1 << 40, 1_u64..=1 << 40)
        .prop_map(|(burst, per_second)| Rate::per_second(burst, per_second))
}

fn arb_queue(frame: usize) -> impl Strategy<Value = QueueBound> {
    (1_usize..=1_048_576, frame..=1_073_741_824)
        .prop_map(|(frames, bytes)| QueueBound { frames, bytes })
}

fn arb_limits() -> impl Strategy<Value = TransportLimits> {
    (MIN_FRAME_PAYLOAD..=MAX_FRAME_PAYLOAD).prop_flat_map(|frame| {
        (
            (
                1_usize..=65_536,
                1_usize..=1_024,
                1_usize..=64,
                1_usize..=64,
                1_usize..=1_048_576,
            ),
            proptest::collection::vec(arb_millis(), 9),
            proptest::collection::vec(arb_queue(frame), 4),
            arb_session_limits(),
        )
            .prop_map(move |(counts, times, queues, sessions)| {
                let mut limits = default_limits();
                limits.max_frame_payload = frame;
                limits.max_pending_inbound = counts.0;
                limits.max_name_lookups = counts.1;
                limits.max_endpoints_per_peer = counts.2;
                limits.max_addrs_per_name = counts.3;
                limits.inbound_window = counts.4;
                limits.hello_timeout = times[0];
                limits.handshake_timeout = times[1];
                limits.connect_timeout = times[2];
                limits.dns_timeout = times[3];
                limits.dial_budget = times[4];
                limits.write_timeout = times[5];
                limits.close_drain = times[6];
                limits.shutdown_flush = times[7];
                limits.dial_queue_age = times[8];
                limits.control_queue = queues[0];
                limits.data_queue = queues[1];
                limits.recovery_queue = queues[2];
                limits.dial_queue = queues[3];
                take_session_limits(&sessions, &mut limits);
                limits
            })
    })
}

/// The limits on sessions, on what a session may send, and the
/// keep-alive, over the defaults: each in its range, and together keeping
/// the two relations.
fn arb_session_limits() -> impl Strategy<Value = TransportLimits> {
    (
        (1_usize..=65_536, 1_usize..=65_536, 1_usize..=65_536),
        proptest::collection::vec(arb_millis(), 6),
        proptest::collection::vec(arb_rate(), 8),
    )
        .prop_map(|(counts, times, rates)| {
            let mut limits = default_limits();
            {
                limits.max_sessions = counts.0.max(counts.1);
                limits.max_inbound_sessions = counts.0.min(counts.1);
                limits.max_pending_per_source = counts.2;
                // A Ping no sooner than a peer on default settings
                // answers one, and the session given up after it.
                let floor = crate::network::MIN_PING_AFTER;
                let (ping, dead) = (times[0].min(times[1]), times[0].max(times[1]));
                let ping = ping
                    .max(floor)
                    .min(Duration::from_millis(MAX_SETTING_MS - 1));
                let dead = dead.max(ping + Duration::from_millis(1));
                limits.ping_after = ping;
                limits.dead_after = dead;
                limits.unlinked_grace = times[2];
                limits.maintenance_interval = times[3];
                limits.stable_after = times[4];
                limits.violation_cooloff = times[5];
                limits.accept_rate_per_source = rates[0];
                limits.control_in = rates[1];
                limits.data_in_frames = rates[2];
                limits.data_in_bytes = rates[3];
                limits.recovery_request_in = rates[4];
                limits.recovery_response_in_frames = rates[5];
                limits.recovery_response_in_bytes = rates[6];
                limits.recovery_out_rate = rates[7];
            }
            limits
        })
}

/// Copies onto `to` the limits [`arb_session_limits`] varies.
fn take_session_limits(from: &TransportLimits, to: &mut TransportLimits) {
    to.max_sessions = from.max_sessions;
    to.max_inbound_sessions = from.max_inbound_sessions;
    to.max_pending_per_source = from.max_pending_per_source;
    to.ping_after = from.ping_after;
    to.dead_after = from.dead_after;
    to.unlinked_grace = from.unlinked_grace;
    to.maintenance_interval = from.maintenance_interval;
    to.stable_after = from.stable_after;
    to.violation_cooloff = from.violation_cooloff;
    to.accept_rate_per_source = from.accept_rate_per_source;
    to.control_in = from.control_in;
    to.data_in_frames = from.data_in_frames;
    to.data_in_bytes = from.data_in_bytes;
    to.recovery_request_in = from.recovery_request_in;
    to.recovery_response_in_frames = from.recovery_response_in_frames;
    to.recovery_response_in_bytes = from.recovery_response_in_bytes;
    to.recovery_out_rate = from.recovery_out_rate;
}

fn arb_transport() -> impl Strategy<Value = TransportSection> {
    (
        (any::<[u8; 4]>(), any::<u16>()),
        any::<bool>(),
        proptest::option::of(0..=u64::MAX >> 1),
        arb_limits(),
    )
        .prop_map(
            |((address, port), allow_private_addresses, jitter_seed, limits)| TransportSection {
                listen: SocketAddr::from((address, port)),
                allow_private_addresses,
                jitter_seed,
                limits,
            },
        )
}

fn arb_recovery() -> impl Strategy<Value = RecoveryConfig> {
    (
        (
            0_u64..=100,
            1_u64..=100,
            1_u8..=10,
            1_u64..=5_000,
            1_u64..=5_000,
        ),
        (
            1_u8..=10,
            0_u8..=10,
            0_u64..=100,
            0_u64..=5_000,
            any::<u16>(),
        ),
        (
            1_u8..=64,
            1_u8..=8,
            1_u64..=5_000,
            0_u64..=8,
            1_usize..=256,
            1_usize..=100_000,
        ),
        (
            1_u64..=8,
            1_u64..=128,
            0_u64..=1 << 30,
            0_u64..=1 << 20,
            0_u64..=1 << 20,
            0_u64..=1 << 20,
        ),
        (
            prop_oneof![
                Just(PersistenceMode::Off),
                Just(PersistenceMode::TrackerOnly),
                Just(PersistenceMode::TrackerAndBodies),
            ],
            0_u64..=1_000,
            any::<bool>(),
        ),
    )
        .prop_map(|(first, second, third, fourth, fifth)| {
            let minimum = RecoveryConfig::default();
            let stream_max_bytes = minimum.stream_max_bytes.saturating_add(fourth.3);
            RecoveryConfig {
                gap_grace_ticks: first.0,
                request_timeout_ticks: first.1,
                range_peers_per_pass: first.2,
                retry_ticks: first.3,
                reask_ticks: first.4,
                catchup_peers: second.0,
                catchup_peers_max: second.0.saturating_add(second.1),
                catchup_fallback_ticks: second.2,
                catchup_refresh_ticks: second.3,
                catchup_max_pages: second.4,
                max_inflight_total: third.0,
                max_inflight_per_peer: third.1,
                backfill_window: third.2,
                gap_horizon_extra_epochs: third.3,
                max_gaps_per_stream: third.4,
                max_streams_per_topic: third.5,
                default_retention_epochs: fourth.0,
                max_retention_epochs: fourth.1,
                store_max_bytes: stream_max_bytes.saturating_add(fourth.2),
                stream_max_bytes,
                serve_peer_capacity_bytes: minimum
                    .serve_peer_capacity_bytes
                    .saturating_add(fourth.4),
                serve_peer_refill_bytes: fourth.5,
                serve_global_capacity_bytes: minimum
                    .serve_global_capacity_bytes
                    .saturating_add(fourth.4),
                serve_global_refill_bytes: fourth.5,
                delivery_record: DeliveryRecord::NotificationsOnly,
                persistence: fifth.0,
                snapshot_interval_ticks: fifth.1,
                fresh_start: fifth.2,
            }
        })
}

fn arb_token() -> impl Strategy<Value = ([u8; 28], Vec<u8>)> {
    (
        any::<[u8; 28]>(),
        proptest::collection::vec(any::<u8>(), 0..=32),
    )
}

/// The chain, the deployment's network magic and token, and the least
/// confirmation depth that goes with them.
type Network = (ChainSection, Option<u32>, Option<([u8; 28], Vec<u8>)>, u64);

fn arb_devnet() -> impl Strategy<Value = Network> {
    (
        arb_path(),
        prop_oneof![
            Just(DevnetClockKind::System),
            Just(DevnetClockKind::ChainLog)
        ],
        arb_millis(),
        proptest::option::of(arb_token()),
    )
        .prop_map(|(dir, clock, poll_interval, token)| {
            (
                ChainSection::Devnet {
                    dir,
                    clock,
                    poll_interval,
                },
                None,
                token,
                0,
            )
        })
}

#[cfg(feature = "indexer")]
fn arb_koios() -> impl Strategy<Value = Network> {
    let address = || {
        prop_oneof![
            Just("https://preview.koios.rest/api/v1"),
            Just("https://indexer.example"),
            Just("http://127.0.0.1:8080"),
            Just("http://[::1]:8080/api"),
        ]
    };
    (
        address(),
        proptest::option::of(address()),
        proptest::option::of("[A-Z_][A-Z0-9_]{0,20}"),
        proptest::option::of("[A-Z_][A-Z0-9_]{0,20}"),
        arb_millis(),
        any::<u32>(),
        arb_token(),
    )
        .prop_map(
            |(url, secondary, token_env, secondary_token_env, poll_interval, magic, token)| {
                let secondary_url = secondary
                    .filter(|secondary| *secondary != url)
                    .map(str::to_owned);
                (
                    ChainSection::Koios {
                        url: url.to_owned(),
                        secondary_token_env: secondary_token_env
                            .filter(|_| secondary_url.is_some()),
                        secondary_url,
                        token_env,
                        poll_interval,
                    },
                    Some(magic),
                    Some(token),
                    super::MIN_CARDANO_CONFIRMATION_DEPTH,
                )
            },
        )
}

#[cfg(feature = "indexer")]
fn arb_network() -> impl Strategy<Value = Network> {
    prop_oneof![arb_devnet(), arb_koios()]
}

#[cfg(not(feature = "indexer"))]
fn arb_network() -> impl Strategy<Value = Network> {
    arb_devnet()
}

fn arb_control() -> impl Strategy<Value = ControlSection> {
    let listen = prop_oneof![
        arb_path_under("socket").prop_map(|path| (ControlAddr::Unix(path), None)),
        (any::<u16>(), arb_path_under("token")).prop_map(|(port, token)| {
            let address = SocketAddr::from(([127, 0, 0, 1], port));
            let address = LoopbackAddr::new(address).expect("a loopback address");
            (ControlAddr::Tcp(address), Some(token))
        }),
    ];
    (listen, 16_usize..=1_048_576).prop_map(|((listen, token_file), notification_buffer)| {
        ControlSection {
            listen,
            token_file,
            notification_buffer,
        }
    })
}

fn arb_config() -> impl Strategy<Value = NodeConfig> {
    let node = (
        arb_path_under("key"),
        arb_path_under("data"),
        proptest::option::of(1..=MAX_WORKER_THREADS),
    )
        .prop_map(|(key_file, data_dir, threads)| NodeSection {
            key_file,
            data_dir,
            worker_threads: threads.map(nonzero),
        });
    let pin = proptest::option::of((0..=u64::MAX >> 1, any::<[u8; 32]>()));
    let epoch = (0_u8..3, 1_u64..=10_000, 0..=u64::MAX >> 1, pin).prop_map(
        |(policy, redial_interval_slots, max_hold_epochs, pin)| {
            let degraded_policy = match policy {
                0 => DegradedPolicy::Hold,
                1 => DegradedPolicy::Stop,
                _ => DegradedPolicy::Freeze,
            };
            EpochConfig {
                degraded_policy,
                redial_interval_slots,
                max_hold_epochs,
                // A pin is taken only by a node that freezes.
                pin: pin
                    .filter(|_| degraded_policy == DegradedPolicy::Freeze)
                    .map(|(epoch, snapshot)| EpochPin {
                        epoch: EpochIndex::new(epoch),
                        snapshot,
                    }),
            }
        },
    );
    let log = (0_usize..5, any::<bool>()).prop_map(|(level, json)| LogSection {
        level: [
            tracing::Level::TRACE,
            tracing::Level::DEBUG,
            tracing::Level::INFO,
            tracing::Level::WARN,
            tracing::Level::ERROR,
        ][level],
        format: if json {
            LogFormat::Json
        } else {
            LogFormat::Text
        },
    });
    let publishers = proptest::collection::btree_set(arb_path_under("publisher"), 0..4)
        .prop_map(|paths| paths.into_iter().collect::<Vec<_>>());
    (
        node,
        any::<[u8; 28]>(),
        arb_network(),
        any::<bool>(),
        epoch,
        arb_transport(),
        arb_control(),
        publishers,
        arb_recovery(),
        log,
    )
        .prop_flat_map(
            |(
                node,
                parameter_script_hash,
                (chain, network_magic, parameter_token, least_depth),
                guard_off,
                epoch,
                transport,
                control,
                publishers,
                recovery,
                log,
            )| {
                arb_profile(least_depth).prop_map(move |profile| NodeConfig {
                    node: node.clone(),
                    deployment: DeploymentSection {
                        parameter_script_hash,
                        parameter_token: parameter_token.clone(),
                        network_magic,
                        // Only a Cardano network has a creation guard, and
                        // it counts it unless told otherwise.
                        creation_guard: network_magic.is_some() && !guard_off,
                    },
                    chain: chain.clone(),
                    epoch: epoch.clone(),
                    transport: transport.clone(),
                    profile,
                    control: control.clone(),
                    publishers: publishers.clone(),
                    recovery: recovery.clone(),
                    log,
                })
            },
        )
}

/// A whole number of a file. Every number a configuration holds fits one.
fn int(value: impl TryInto<i64>) -> toml::Value {
    toml::Value::Integer(
        value
            .try_into()
            .ok()
            .expect("a number of a configuration fits a TOML integer"),
    )
}

fn text(path: &Path) -> toml::Value {
    toml::Value::String(
        path.to_str()
            .expect("a path of the tests is UTF-8")
            .to_owned(),
    )
}

fn millis(duration: Duration) -> toml::Value {
    int(duration.as_millis())
}

fn two(first: impl TryInto<i64>, second: impl TryInto<i64>) -> toml::Value {
    toml::Value::Array(vec![int(first), int(second)])
}

/// The file that states `config`: every setting, under the key the format
/// gives it. Written apart from the reader, key by key.
#[allow(clippy::too_many_lines)] // One line for each key of the format.
fn render(config: &NodeConfig) -> toml::Table {
    let mut root = toml::Table::new();
    let mut put = |path: &[&str], value: toml::Value| {
        let (key, tables) = path.split_last().expect("a path names a key");
        table_at(&mut root, tables).insert((*key).to_owned(), value);
    };

    put(&["node", "key_file"], text(&config.node.key_file));
    put(&["node", "data_dir"], text(&config.node.data_dir));
    if let Some(threads) = config.node.worker_threads {
        put(&["node", "worker_threads"], int(threads.get()));
    }

    let deployment = &config.deployment;
    put(
        &["deployment", "parameter_script_hash"],
        hex::encode(deployment.parameter_script_hash).into(),
    );
    if let Some((policy, name)) = &deployment.parameter_token {
        let token = format!("{}.{}", hex::encode(policy), hex::encode(name));
        put(&["deployment", "parameter_token"], token.into());
    }
    if let Some(magic) = deployment.network_magic {
        put(&["deployment", "network_magic"], int(magic));
        if !deployment.creation_guard {
            put(&["deployment", "creation_guard"], false.into());
        }
    }

    match &config.chain {
        ChainSection::Devnet {
            dir,
            clock,
            poll_interval,
        } => {
            put(&["chain", "source"], "devnet".into());
            put(&["chain", "devnet_dir"], text(dir));
            let clock = match clock {
                DevnetClockKind::System => "system",
                DevnetClockKind::ChainLog => "chain-log",
            };
            put(&["chain", "devnet_clock"], clock.into());
            put(&["chain", "poll_interval_ms"], millis(*poll_interval));
        }
        ChainSection::Koios {
            url,
            secondary_url,
            token_env,
            secondary_token_env,
            poll_interval,
        } => {
            put(&["chain", "source"], "koios".into());
            put(&["chain", "indexer_url"], url.clone().into());
            if let Some(secondary) = secondary_url {
                put(
                    &["chain", "indexer_url_secondary"],
                    secondary.clone().into(),
                );
            }
            if let Some(name) = token_env {
                put(&["chain", "indexer_token_env"], name.clone().into());
            }
            if let Some(name) = secondary_token_env {
                put(
                    &["chain", "indexer_token_env_secondary"],
                    name.clone().into(),
                );
            }
            put(&["chain", "poll_interval_ms"], millis(*poll_interval));
        }
    }

    let policy = match config.epoch.degraded_policy {
        DegradedPolicy::Hold => "hold",
        DegradedPolicy::Stop => "stop",
        DegradedPolicy::Freeze => "freeze",
    };
    put(&["epoch", "degraded_policy"], policy.into());
    put(
        &["epoch", "redial_interval_slots"],
        int(config.epoch.redial_interval_slots),
    );
    put(
        &["epoch", "max_hold_epochs"],
        int(config.epoch.max_hold_epochs),
    );
    if let Some(pin) = &config.epoch.pin {
        put(&["epoch", "pinned_epoch"], int(pin.epoch.get()));
        put(
            &["epoch", "pinned_snapshot"],
            hex::encode(pin.snapshot).into(),
        );
    }

    let transport = &config.transport;
    put(
        &["transport", "listen"],
        transport.listen.to_string().into(),
    );
    put(
        &["transport", "allow_private_addresses"],
        transport.allow_private_addresses.into(),
    );
    if let Some(seed) = transport.jitter_seed {
        put(&["transport", "jitter_seed"], int(seed));
    }
    let limits = &transport.limits;
    let mut limit = |key: &str, value: toml::Value| put(&["transport", "limits", key], value);
    limit("max_frame_payload", int(limits.max_frame_payload));
    limit("max_pending_inbound", int(limits.max_pending_inbound));
    limit("hello_timeout_ms", millis(limits.hello_timeout));
    limit("handshake_timeout_ms", millis(limits.handshake_timeout));
    limit("connect_timeout_ms", millis(limits.connect_timeout));
    limit("dns_timeout_ms", millis(limits.dns_timeout));
    limit("max_name_lookups", int(limits.max_name_lookups));
    limit("dial_budget_ms", millis(limits.dial_budget));
    limit("max_endpoints_per_peer", int(limits.max_endpoints_per_peer));
    limit("max_addrs_per_name", int(limits.max_addrs_per_name));
    limit("write_timeout_ms", millis(limits.write_timeout));
    limit("close_drain_ms", millis(limits.close_drain));
    limit("inbound_window", int(limits.inbound_window));
    let queue = |bound: QueueBound| two(bound.frames, bound.bytes);
    limit("control_queue", queue(limits.control_queue));
    limit("data_queue", queue(limits.data_queue));
    limit("recovery_queue", queue(limits.recovery_queue));
    limit("shutdown_flush_ms", millis(limits.shutdown_flush));
    limit("dial_queue", queue(limits.dial_queue));
    limit("dial_queue_age_ms", millis(limits.dial_queue_age));
    for (key, count) in [
        ("max_sessions", limits.max_sessions),
        ("max_inbound_sessions", limits.max_inbound_sessions),
        ("max_pending_per_source", limits.max_pending_per_source),
    ] {
        limit(key, int(count));
    }
    for (key, time) in [
        ("ping_after_ms", limits.ping_after),
        ("dead_after_ms", limits.dead_after),
        ("unlinked_grace_ms", limits.unlinked_grace),
        ("maintenance_interval_ms", limits.maintenance_interval),
        ("stable_after_ms", limits.stable_after),
        ("violation_cooloff_ms", limits.violation_cooloff),
    ] {
        limit(key, millis(time));
    }
    for (key, rate) in [
        ("accept_rate_per_source", limits.accept_rate_per_source),
        ("control_in", limits.control_in),
        ("data_in_frames", limits.data_in_frames),
        ("data_in_bytes", limits.data_in_bytes),
        ("recovery_request_in", limits.recovery_request_in),
        (
            "recovery_response_in_frames",
            limits.recovery_response_in_frames,
        ),
        (
            "recovery_response_in_bytes",
            limits.recovery_response_in_bytes,
        ),
        ("recovery_out_rate", limits.recovery_out_rate),
    ] {
        assert_eq!(
            rate.per,
            Duration::from_secs(1),
            "a rate of the file is per second"
        );
        limit(key, two(rate.burst, rate.refill));
    }

    let profile = &config.profile;
    let mut stated = |key: &str, value: toml::Value| put(&["profile", key], value);
    stated("pick_count", int(profile.pick_count.get()));
    stated("admission_budget", int(profile.admission_budget));
    stated(
        "adversarial_fraction",
        profile.adversarial_fraction.to_string().into(),
    );
    stated("failure_target", profile.failure_target.to_string().into());
    stated(
        "honest_downtime",
        profile.honest_downtime.to_string().into(),
    );
    stated(
        "adversary_identities",
        match profile.adversary_identities {
            AdversaryIdentities::All => "all".into(),
            AdversaryIdentities::Count(count) => int(count),
        },
    );
    stated("confirmation_depth", int(profile.confirmation_depth));
    stated("population_min", int(profile.population.min()));
    stated("population_max", int(profile.population.max()));
    stated("beacon_bias_bits", int(profile.beacon_bias_bits));

    let control = &config.control;
    let listen = match &control.listen {
        ControlAddr::Unix(path) => format!("unix:{}", path.to_str().expect("UTF-8")),
        ControlAddr::Tcp(address) => format!("tcp:{}", address.get()),
    };
    put(&["control", "listen"], listen.into());
    if let Some(token) = &control.token_file {
        put(&["control", "token_file"], text(token));
    }
    put(
        &["control", "notification_buffer"],
        int(control.notification_buffer),
    );

    let recovery = &config.recovery;
    let mut setting = |key: &str, value: toml::Value| put(&["recovery", key], value);
    setting("gap_grace_ticks", int(recovery.gap_grace_ticks));
    setting("request_timeout_ticks", int(recovery.request_timeout_ticks));
    setting("range_peers_per_pass", int(recovery.range_peers_per_pass));
    setting("retry_ticks", int(recovery.retry_ticks));
    setting("reask_ticks", int(recovery.reask_ticks));
    setting("catchup_peers", int(recovery.catchup_peers));
    setting("catchup_peers_max", int(recovery.catchup_peers_max));
    setting(
        "catchup_fallback_ticks",
        int(recovery.catchup_fallback_ticks),
    );
    setting("catchup_refresh_ticks", int(recovery.catchup_refresh_ticks));
    setting("catchup_max_pages", int(recovery.catchup_max_pages));
    setting("max_inflight_total", int(recovery.max_inflight_total));
    setting("max_inflight_per_peer", int(recovery.max_inflight_per_peer));
    setting("backfill_window", int(recovery.backfill_window));
    setting(
        "gap_horizon_extra_epochs",
        int(recovery.gap_horizon_extra_epochs),
    );
    setting("max_gaps_per_stream", int(recovery.max_gaps_per_stream));
    setting("max_streams_per_topic", int(recovery.max_streams_per_topic));
    setting(
        "default_retention_epochs",
        int(recovery.default_retention_epochs),
    );
    setting("max_retention_epochs", int(recovery.max_retention_epochs));
    setting("store_max_bytes", int(recovery.store_max_bytes));
    setting("stream_max_bytes", int(recovery.stream_max_bytes));
    setting(
        "serve_peer_capacity_bytes",
        int(recovery.serve_peer_capacity_bytes),
    );
    setting(
        "serve_peer_refill_bytes",
        int(recovery.serve_peer_refill_bytes),
    );
    setting(
        "serve_global_capacity_bytes",
        int(recovery.serve_global_capacity_bytes),
    );
    setting(
        "serve_global_refill_bytes",
        int(recovery.serve_global_refill_bytes),
    );
    setting(
        "persistence",
        match recovery.persistence {
            PersistenceMode::Off => "off",
            PersistenceMode::TrackerOnly => "tracker-only",
            PersistenceMode::TrackerAndBodies => "tracker-and-bodies",
        }
        .into(),
    );
    setting(
        "snapshot_interval_ticks",
        int(recovery.snapshot_interval_ticks),
    );
    setting("fresh_start", recovery.fresh_start.into());

    let level = config.log.level.to_string().to_lowercase();
    put(&["log", "level"], level.into());
    let format = match config.log.format {
        LogFormat::Text => "text",
        LogFormat::Json => "json",
    };
    put(&["log", "format"], format.into());

    if !config.publishers.is_empty() {
        let publishers = config
            .publishers
            .iter()
            .map(|path| {
                let mut table = toml::Table::new();
                table.insert("key_file".to_owned(), text(path));
                toml::Value::Table(table)
            })
            .collect();
        root.insert("publisher".to_owned(), toml::Value::Array(publishers));
    }
    root
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    // A configuration written out as a file is read back as itself.
    #[test]
    fn a_configuration_written_as_a_file_is_read_back_equal(config in arb_config()) {
        let written = toml::to_string(&render(&config)).expect("a table is written");
        let read = parse_at(&written, base(), base(), WITH_INDEXER);
        prop_assert_eq!(read.ok(), Some(config), "{}", written);
    }

    // A key that no table knows, in any table of any configuration, is
    // refused, and the refusal names it.
    #[test]
    fn an_unknown_key_is_refused_wherever_it_is(
        config in arb_config(),
        table in 0..=TABLES.len(),
        name in "x_[a-z_]{1,12}",
        value in prop_oneof![
            Just(toml::Value::Integer(1)),
            Just(toml::Value::String("x".to_owned())),
            Just(toml::Value::Boolean(true)),
            Just(toml::Value::Table(toml::Table::new())),
        ],
    ) {
        let mut root = render(&config);
        if table < TABLES.len() {
            table_at(&mut root, TABLES[table]).insert(name.clone(), value);
        } else {
            // A table of the array, where the configuration has one.
            let publishers = root.get_mut("publisher").and_then(toml::Value::as_array_mut);
            let Some(first) = publishers.and_then(|array| array.first_mut()) else {
                return Ok(());
            };
            first.as_table_mut().expect("a table").insert(name.clone(), value);
        }
        let written = toml::to_string(&root).expect("a table is written");
        let error = parse_at(&written, base(), base(), WITH_INDEXER)
            .expect_err("an unknown key is refused");
        prop_assert!(is_parse_error(&error), "{}", error);
        prop_assert!(error.to_string().contains(&name), "{}", error);
    }

    // Whatever a file has at a key, a refusal of the file does not show
    // it: text or a number put at any key of the file with every key is
    // in no message and in no debug form. A key of a table of an array is
    // one of them, and there the same value in every table of the array
    // is another file: one with a value stated twice.
    #[test]
    fn no_refusal_shows_a_value_of_the_file(
        at in any::<proptest::sample::Index>(),
        mark in 0_u64..1_000_000_000_000,
        as_text in any::<bool>(),
        in_an_array in any::<bool>(),
        in_each_table in any::<bool>(),
    ) {
        let root: toml::Table = EVERY_KEY.parse().expect("the fixture is TOML");
        let mut leaves = Vec::new();
        collect_leaves(&root, &mut Vec::new(), &mut leaves);
        prop_assert!(leaves.len() > 80, "{}", leaves.len());
        let (in_arrays, of_tables): (Vec<Leaf>, Vec<Leaf>) =
            leaves.into_iter().partition(|leaf| leaf.table.is_some());
        prop_assert_eq!(in_arrays.len(), 2, "the two tables of [[publisher]]");
        // Half the cases are of the few keys an array's tables have, which
        // a draw among all the keys would seldom reach.
        let leaves = if in_an_array { in_arrays } else { of_tables };
        let leaf = &leaves[at.index(leaves.len())];
        let number = 7_000_000_000_000 + mark;
        let (value, marker) = if as_text {
            let text = format!("S3cr3t-{number}");
            (toml::Value::String(text.clone()), text)
        } else {
            (int(number), number.to_string())
        };
        let written = with_leaf(EVERY_KEY, leaf, &value, in_each_table);
        prop_assert!(written.contains(&marker), "{}", written);
        if let Err(error) = parse_at(&written, base(), base(), WITH_INDEXER) {
            let shown = shown(&error);
            prop_assert!(!shown.contains(&marker), "{:?}: {}", leaf, shown);
        }
    }

    // Two profiles have one digest exactly when they are equal: a change
    // to any one of the nine parts changes it.
    #[test]
    fn the_digest_changes_with_each_part_of_the_profile(
        profile in arb_profile(0),
        other in arb_profile(0),
    ) {
        prop_assert_eq!(profile.digest(), profile.digest());
        for part in 0..9 {
            let changed = with_part_of(profile, other, part);
            prop_assert_eq!(
                changed == profile,
                changed.digest() == profile.digest(),
                "part {}", part
            );
        }
    }

    // The digest is sensitive to each number of the profile by itself: a
    // change of one of them, with every other as it was, changes it. Both
    // terms of each fraction, both ends of the population range, and the
    // count of the adversary's identities apart from whether there is one.
    #[test]
    fn the_digest_changes_with_each_single_number_of_the_profile(
        profile in arb_profile(0),
        fractions in proptest::array::uniform3(arb_ratio_of_two_free_terms()),
        (least, span) in (0_u64..=5_000, 1_u64..=5_000),
    ) {
        let profile = ProfileSection {
            adversarial_fraction: fractions[0],
            failure_target: fractions[1],
            honest_downtime: fractions[2],
            population: range(least, least + span),
            ..profile
        };
        let changes = single_changes(profile);
        let counted = matches!(profile.adversary_identities, AdversaryIdentities::Count(_));
        prop_assert_eq!(changes.len(), if counted { 14 } else { 13 });
        let mut digests = vec![profile.digest()];
        for (what, changed) in changes {
            prop_assert_ne!(changed, profile, "{}", what);
            prop_assert_ne!(changed.digest(), profile.digest(), "{}", what);
            digests.push(changed.digest());
        }
        // And no two of the changes give one digest.
        digests.sort_unstable();
        digests.dedup();
        prop_assert_eq!(digests.len(), if counted { 15 } else { 14 });
    }

    // A fraction is the same fraction whatever common factor its terms are
    // written with, and its text is read back as itself.
    #[test]
    fn a_fraction_is_one_value_however_it_is_written(
        fraction in arb_ratio(),
        factor in 1_u64..=1_000,
    ) {
        let scaled = Ratio::new(
            fraction.numerator() * factor,
            fraction.denominator() * factor,
        );
        prop_assert_eq!(scaled, Ok(fraction));
        prop_assert_eq!(fraction.to_string().parse(), Ok(fraction));
        prop_assert!(fraction.numerator() <= fraction.denominator());
        prop_assert!(fraction.denominator() >= 1);
    }

    // Whatever the text is, the reader answers: a configuration or a
    // refusal.
    #[test]
    fn text_that_is_not_a_configuration_is_refused_without_a_panic(text in ".{0,400}") {
        let _ = parse(&text, base());
    }

    // The same for text that is nearly a configuration: a golden file with
    // some of its characters replaced.
    #[test]
    fn a_damaged_file_is_read_or_refused_without_a_panic(
        edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<char>()), 1..8),
    ) {
        let mut characters: Vec<char> = EVERY_KEY.chars().collect();
        for (at, replacement) in edits {
            let at = at.index(characters.len());
            characters[at] = replacement;
        }
        let damaged: String = characters.into_iter().collect();
        let _ = parse(&damaged, base());
    }

    // A text is a fraction or it is not; no text makes the reader panic,
    // and one that is read is a fraction between zero and one.
    #[test]
    fn any_text_is_a_fraction_or_refused(text in "[0-9/+ .-]{0,24}") {
        if let Ok(fraction) = text.parse::<Ratio>() {
            prop_assert!(fraction.numerator() <= fraction.denominator());
            prop_assert!(fraction.denominator() >= 1);
        }
    }
}

// The largest number a file can state for a setting does not overflow the
// arithmetic that reads it.
#[test]
fn the_greatest_number_a_file_can_state_is_read_or_refused() {
    let root: toml::Table = EVERY_KEY.parse().expect("the fixture is TOML");
    let mut paths = Vec::new();
    collect_integers(&root, &mut Vec::new(), &mut paths);
    assert!(paths.len() > 60, "{}", paths.len());
    for path in paths {
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        for value in [i64::MAX, i64::MIN, 0, -1] {
            let _ = parse(&with(EVERY_KEY, &path, value), base());
        }
        for value in [i64::MAX, 0] {
            let _ = parse(&with(EVERY_KEY, &path, pair(value, value)), base());
        }
    }
}

/// Where a file has a value: the tables that lead to its key and the key,
/// and, for a key of a table of an array of tables, which table of the
/// array, counted from 0. The array is then the last name before the key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Leaf {
    path: Vec<String>,
    table: Option<usize>,
}

/// Every key of `table` that holds a value and not a table, the keys of
/// the tables of an array of tables among them.
fn collect_leaves(table: &toml::Table, prefix: &mut Vec<String>, out: &mut Vec<Leaf>) {
    for (key, value) in table {
        prefix.push(key.clone());
        match value {
            toml::Value::Table(inner) => collect_leaves(inner, prefix, out),
            // An array of tables has no value of its own; its tables have.
            // The fixture nests no table in one.
            toml::Value::Array(items) if items.iter().all(toml::Value::is_table) => {
                for (index, item) in items.iter().enumerate() {
                    let item = item.as_table().expect("a table of the array");
                    for (inner, value) in item {
                        assert!(!value.is_table() && !value.is_array(), "{key}.{inner}");
                        let mut path = prefix.clone();
                        path.push(inner.clone());
                        out.push(Leaf {
                            path,
                            table: Some(index),
                        });
                    }
                }
            }
            _ => out.push(Leaf {
                path: prefix.clone(),
                table: None,
            }),
        }
        prefix.pop();
    }
}

/// `text` with `value` at `leaf`. For a key of a table of an array, at
/// that table alone, or at the same key of every table of the array.
fn with_leaf(text: &str, leaf: &Leaf, value: &toml::Value, in_each_table: bool) -> String {
    let path: Vec<&str> = leaf.path.iter().map(String::as_str).collect();
    let Some(index) = leaf.table else {
        return with(text, &path, value.clone());
    };
    let mut root: toml::Table = text.parse().expect("the text is TOML");
    let (key, tables) = path.split_last().expect("a path names a key");
    let (array, tables) = tables.split_last().expect("an array has a name");
    let array = table_at(&mut root, tables)
        .get_mut(*array)
        .and_then(toml::Value::as_array_mut)
        .expect("the array of tables");
    for (at, table) in array.iter_mut().enumerate() {
        if in_each_table || at == index {
            table
                .as_table_mut()
                .expect("a table of the array")
                .insert((*key).to_owned(), value.clone());
        }
    }
    toml::to_string(&root).expect("a table is written")
}

/// The path of every key of `table` that holds a whole number or an array
/// of them.
fn collect_integers(table: &toml::Table, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    for (key, value) in table {
        prefix.push(key.clone());
        match value {
            toml::Value::Integer(_) | toml::Value::Array(_) => out.push(prefix.clone()),
            toml::Value::Table(inner) => collect_integers(inner, prefix, out),
            _ => {}
        }
        prefix.pop();
    }
}
