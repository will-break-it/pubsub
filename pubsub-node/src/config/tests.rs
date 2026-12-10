//! Tests of the configuration: the golden files, each rule a file is held
//! to, the digest of the profile, and what a file that is not a
//! configuration does to the reader.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use proptest::prelude::*;

use super::validate::parse_at;
use super::{
    load, parse, AdversaryIdentities, Build, ChainSection, ControlAddr, ControlAddrError,
    ControlSection, DeploymentSection, DevnetClockKind, LogFormat, LogSection, LoopbackAddr,
    NodeConfig, NodeSection, PendingTransportLimits, ProfileSection, Rate, Ratio, RatioError,
    TransportSection, MAX_BEACON_BIAS_BITS, MAX_CONFIG_BYTES, MAX_PUBLISHERS, MAX_SETTING_MS,
    MAX_WORKER_THREADS,
};
use crate::epoch::DegradedPolicy;
use crate::error::ConfigError;
use crate::network::{QueueBound, TransportLimits};
use crate::recovery::{DeliveryRecord, PersistenceMode, RecoveryConfig};
use crate::state::{EpochConfig, PopulationRange};
use crate::wire::MAX_FRAME_PAYLOAD;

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
            pending: PendingTransportLimits::default(),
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
        },
        chain: ChainSection::Koios {
            url: "https://preview.koios.rest/api/v1".to_owned(),
            secondary_url: None,
            token_env: Some("KOIOS_TOKEN".to_owned()),
            poll_interval: ms(5_000),
        },
        epoch: EpochConfig::default(),
        transport: TransportSection {
            listen: "0.0.0.0:4100".parse().expect("an address"),
            allow_private_addresses: false,
            jitter_seed: None,
            limits: TransportLimits::default(),
            pending: PendingTransportLimits::default(),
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
    limits.max_frame_payload = 70_000;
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
        bytes: 100_001,
    };
    limits.data_queue = QueueBound {
        frames: 13,
        bytes: 100_002,
    };
    limits.recovery_queue = QueueBound {
        frames: 14,
        bytes: 100_003,
    };
    limits.shutdown_flush = ms(1_008);
    limits.dial_queue = QueueBound {
        frames: 15,
        bytes: 100_004,
    };
    limits.dial_queue_age = ms(1_009);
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
        },
        chain: ChainSection::Devnet {
            dir: dir.join("chain"),
            clock: DevnetClockKind::ChainLog,
            poll_interval: ms(50),
        },
        epoch: EpochConfig {
            degraded_policy: DegradedPolicy::Stop,
            redial_interval_slots: 7,
            max_hold_epochs: 3,
        },
        transport: TransportSection {
            listen: "[::1]:0".parse().expect("an address"),
            allow_private_addresses: true,
            jitter_seed: Some(7),
            limits: every_key_limits(),
            pending: PendingTransportLimits {
                max_sessions: Some(100),
                max_inbound_sessions: Some(80),
                max_pending_per_source: Some(2),
                accept_rate_per_source: Some(Rate {
                    burst: 9,
                    per_second: 1,
                }),
                ping_after: Some(ms(2_001)),
                dead_after: Some(ms(6_001)),
                unlinked_grace: Some(ms(2_002)),
                maintenance_interval: Some(ms(2_003)),
                stable_after: Some(ms(2_004)),
                violation_cooloff: Some(ms(2_005)),
                command_queue: Some(77),
                control_in: Some(Rate {
                    burst: 21,
                    per_second: 3,
                }),
                data_in_frames: Some(Rate {
                    burst: 22,
                    per_second: 4,
                }),
                data_in_bytes: Some(Rate {
                    burst: 1_000_001,
                    per_second: 5,
                }),
                recovery_request_in: Some(Rate {
                    burst: 23,
                    per_second: 6,
                }),
                recovery_response_in_frames: Some(Rate {
                    burst: 24,
                    per_second: 7,
                }),
                recovery_response_in_bytes: Some(Rate {
                    burst: 1_000_002,
                    per_second: 8,
                }),
                recovery_out_rate: Some(Rate {
                    burst: 1_000_003,
                    per_second: 9,
                }),
            },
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

fn is_parse_error(error: &ConfigError) -> bool {
    matches!(error, ConfigError::Parse { .. })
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
        known(RawDeployment::KEYS, &["network_magic"])
    );
    assert_eq!(
        stated(&["chain"]),
        known(
            RawChain::KEYS,
            &["indexer_url", "indexer_url_secondary", "indexer_token_env"]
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
    // And the tables the tests of unknown keys walk are all of them.
    assert_eq!(TABLES.len() + 1, 12);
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
            poll_interval: ms(5_000),
        }
    );
}

// A second indexer is asked so that the first cannot lie alone. The first
// asked twice checks nothing.
#[cfg(feature = "indexer")]
#[test]
fn the_second_indexer_is_another_than_the_first() {
    let text = with(
        PREVIEW,
        &["chain", "indexer_url_secondary"],
        "https://preview.koios.rest/api/v1/",
    );
    assert_eq!(invalid(&text), "chain.indexer_url_secondary");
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
    // The key that would hold the token itself does not exist.
    let text = with(PREVIEW, &["chain", "indexer_token"], "secret");
    assert!(is_parse_error(&refused(&text)));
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
        }
    );
    // The longest hold a file can state: a TOML integer's greatest value.
    let text = with(DEVNET, &["epoch", "max_hold_epochs"], i64::MAX);
    assert_eq!(accepted(&text).epoch.max_hold_epochs, u64::MAX >> 1);
    let text = with(DEVNET, &["epoch", "degraded_policy"], "wait");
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
        accepted(&limit(key, 1.into()));
        accepted(&limit(key, day.into()));
    }
    let frame = i64::try_from(MAX_FRAME_PAYLOAD).expect("a megabyte");
    for (key, most) in [
        ("max_frame_payload", frame),
        ("max_pending_inbound", 65_536),
        ("max_name_lookups", 1_024),
        ("max_endpoints_per_peer", 64),
        ("max_addrs_per_name", 64),
        ("inbound_window", 1_048_576),
        ("max_sessions", 65_536),
        ("max_inbound_sessions", 65_536),
        ("max_pending_per_source", 65_536),
        ("command_queue", 1_048_576),
    ] {
        for value in [0, most + 1] {
            assert_eq!(
                invalid(&limit(key, value.into())),
                format!("transport.limits.{key}"),
                "{key} = {value}"
            );
        }
        accepted(&limit(key, 1.into()));
        accepted(&limit(key, most.into()));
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

// A queue's room in bytes is measured against the frame size the file
// states, where it states one.
#[test]
fn a_queue_has_room_for_one_frame_of_the_size_the_file_states() {
    let small = with(DEVNET, &["transport", "limits", "max_frame_payload"], 1_000);
    let text = with(&small, &["transport", "limits", "data_queue"], pair(4, 999));
    assert_eq!(invalid(&text), "transport.limits.data_queue");
    let text = with(
        &small,
        &["transport", "limits", "data_queue"],
        pair(4, 1_000),
    );
    assert_eq!(
        accepted(&text).transport.limits.data_queue,
        QueueBound {
            frames: 4,
            bytes: 1_000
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
        invalid(&limits(&[("ping_after_ms", 500), ("dead_after_ms", 500)])),
        "transport.limits.dead_after_ms"
    );
    accepted(&limits(&[("ping_after_ms", 500), ("dead_after_ms", 501)]));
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
    assert!(matches!(&error, ConfigError::Parse { path: named, .. } if *named == path));
    assert!(error.to_string().contains("node.toml"));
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

fn arb_path() -> impl Strategy<Value = PathBuf> {
    proptest::collection::vec("[a-z0-9_.-]{1,8}", 1..4)
        .prop_map(|parts| PathBuf::from(format!("/{}", parts.join("/"))))
}

fn arb_millis() -> impl Strategy<Value = Duration> {
    prop_oneof![1..=MAX_SETTING_MS, 1_u64..=60_000].prop_map(Duration::from_millis)
}

fn arb_rate() -> impl Strategy<Value = Rate> {
    (1_u64..=1 << 40, 1_u64..=1 << 40).prop_map(|(burst, per_second)| Rate { burst, per_second })
}

fn arb_queue(frame: usize) -> impl Strategy<Value = QueueBound> {
    (1_usize..=1_048_576, frame..=1_073_741_824)
        .prop_map(|(frames, bytes)| QueueBound { frames, bytes })
}

fn arb_limits() -> impl Strategy<Value = TransportLimits> {
    (1..=MAX_FRAME_PAYLOAD).prop_flat_map(|frame| {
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
        )
            .prop_map(move |(counts, times, queues)| {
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
                limits
            })
    })
}

fn arb_pending() -> impl Strategy<Value = PendingTransportLimits> {
    (
        (
            proptest::option::of(1_usize..=65_536),
            proptest::option::of(1_usize..=65_536),
            proptest::option::of(1_usize..=65_536),
            proptest::option::of(1_usize..=1_048_576),
        ),
        proptest::collection::vec(proptest::option::of(arb_millis()), 6),
        proptest::collection::vec(proptest::option::of(arb_rate()), 8),
    )
        .prop_map(|(counts, times, rates)| {
            // The two relations of the settings, where both are stated.
            let (max_sessions, max_inbound_sessions) = match (counts.0, counts.1) {
                (Some(all), Some(inbound)) => (Some(all.max(inbound)), Some(all.min(inbound))),
                other => other,
            };
            let (ping_after, dead_after) = match (times[0], times[1]) {
                (Some(ping), Some(dead)) if ping >= dead => (Some(dead), None),
                other => other,
            };
            PendingTransportLimits {
                max_sessions,
                max_inbound_sessions,
                max_pending_per_source: counts.2,
                command_queue: counts.3,
                ping_after,
                dead_after,
                unlinked_grace: times[2],
                maintenance_interval: times[3],
                stable_after: times[4],
                violation_cooloff: times[5],
                accept_rate_per_source: rates[0],
                control_in: rates[1],
                data_in_frames: rates[2],
                data_in_bytes: rates[3],
                recovery_request_in: rates[4],
                recovery_response_in_frames: rates[5],
                recovery_response_in_bytes: rates[6],
                recovery_out_rate: rates[7],
            }
        })
}

fn arb_transport() -> impl Strategy<Value = TransportSection> {
    (
        (any::<[u8; 4]>(), any::<u16>()),
        any::<bool>(),
        proptest::option::of(0..=u64::MAX >> 1),
        arb_limits(),
        arb_pending(),
    )
        .prop_map(
            |((address, port), allow_private_addresses, jitter_seed, limits, pending)| {
                TransportSection {
                    listen: SocketAddr::from((address, port)),
                    allow_private_addresses,
                    jitter_seed,
                    limits,
                    pending,
                }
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
        arb_millis(),
        any::<u32>(),
        arb_token(),
    )
        .prop_map(|(url, secondary, token_env, poll_interval, magic, token)| {
            (
                ChainSection::Koios {
                    url: url.to_owned(),
                    secondary_url: secondary
                        .filter(|secondary| *secondary != url)
                        .map(str::to_owned),
                    token_env,
                    poll_interval,
                },
                Some(magic),
                Some(token),
                super::MIN_CARDANO_CONFIRMATION_DEPTH,
            )
        })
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
        arb_path().prop_map(|path| (ControlAddr::Unix(path), None)),
        (any::<u16>(), arb_path()).prop_map(|(port, token)| {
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
        arb_path(),
        arb_path(),
        proptest::option::of(1..=MAX_WORKER_THREADS),
    )
        .prop_map(|(key_file, data_dir, threads)| NodeSection {
            key_file,
            data_dir,
            worker_threads: threads.map(nonzero),
        });
    let epoch = (any::<bool>(), 1_u64..=10_000, 0..=u64::MAX >> 1).prop_map(
        |(hold, redial_interval_slots, max_hold_epochs)| EpochConfig {
            degraded_policy: if hold {
                DegradedPolicy::Hold
            } else {
                DegradedPolicy::Stop
            },
            redial_interval_slots,
            max_hold_epochs,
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
    let publishers = proptest::collection::btree_set(arb_path(), 0..4)
        .prop_map(|paths| paths.into_iter().collect::<Vec<_>>());
    (
        node,
        any::<[u8; 28]>(),
        arb_network(),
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
            put(&["chain", "poll_interval_ms"], millis(*poll_interval));
        }
    }

    let policy = match config.epoch.degraded_policy {
        DegradedPolicy::Hold => "hold",
        DegradedPolicy::Stop => "stop",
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
    let pending = &transport.pending;
    for (key, count) in [
        ("max_sessions", pending.max_sessions),
        ("max_inbound_sessions", pending.max_inbound_sessions),
        ("max_pending_per_source", pending.max_pending_per_source),
        ("command_queue", pending.command_queue),
    ] {
        if let Some(count) = count {
            limit(key, int(count));
        }
    }
    for (key, time) in [
        ("ping_after_ms", pending.ping_after),
        ("dead_after_ms", pending.dead_after),
        ("unlinked_grace_ms", pending.unlinked_grace),
        ("maintenance_interval_ms", pending.maintenance_interval),
        ("stable_after_ms", pending.stable_after),
        ("violation_cooloff_ms", pending.violation_cooloff),
    ] {
        if let Some(time) = time {
            limit(key, millis(time));
        }
    }
    for (key, rate) in [
        ("accept_rate_per_source", pending.accept_rate_per_source),
        ("control_in", pending.control_in),
        ("data_in_frames", pending.data_in_frames),
        ("data_in_bytes", pending.data_in_bytes),
        ("recovery_request_in", pending.recovery_request_in),
        (
            "recovery_response_in_frames",
            pending.recovery_response_in_frames,
        ),
        (
            "recovery_response_in_bytes",
            pending.recovery_response_in_bytes,
        ),
        ("recovery_out_rate", pending.recovery_out_rate),
    ] {
        if let Some(rate) = rate {
            limit(key, two(rate.burst, rate.per_second));
        }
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
        table in 0_usize..12,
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
