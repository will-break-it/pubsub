use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{
    chain_dir, init, load_manifest, DevnetError, DevnetSpec, PolicyKind, PublisherSpec, TopicSpec,
    MANIFEST_FILE,
};
use crate::chain::follower::deployment_refusal;
use crate::chain::{
    build_snapshot, ChainSource, CipRules, DatumPolicy, DevnetChain, DevnetTx, Durability,
    NetworkKind, PublisherEntry, RegistryIndex, Slot,
};
use crate::config::{self, ChainSection, DevnetClockKind};
use crate::epoch::{cutoff_slot, EpochIndex, EpochSchedule, ManualClock, WallClock};
use crate::{DeploymentId, SignatureScheme};

const START_MS: u64 = 1_700_000_000_000;

fn clock() -> Arc<dyn WallClock> {
    Arc::new(ManualClock::new(START_MS))
}

fn spec(nodes: u16) -> DevnetSpec {
    DevnetSpec {
        seed: Some(7),
        ..DevnetSpec::new(nodes)
    }
}

/// Every file under `dir`, by its path within it.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        for entry in std::fs::read_dir(&at).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("a file");
                files.insert(path.strip_prefix(dir).expect("within").to_path_buf(), bytes);
            }
        }
    }
    files
}

fn restricted_spec() -> DevnetSpec {
    DevnetSpec {
        ghosts: 2,
        topics: vec![
            "t0".parse().expect("a topic"),
            "news:restricted".parse().expect("a topic"),
        ],
        publishers: vec!["news=1".parse().expect("a publisher")],
        ..spec(3)
    }
}

// With a seed and a clock that reads the same, two devnets are the same
// bytes, file for file.
#[test]
fn init_with_a_seed_is_reproducible_byte_for_byte() {
    let one = tempfile::tempdir().expect("a directory");
    let two = tempfile::tempdir().expect("a directory");
    let first = init(one.path(), &restricted_spec(), &clock()).expect("a devnet");
    init(two.path(), &restricted_spec(), &clock()).expect("a devnet");
    let written = files(one.path());
    assert!(written.contains_key(Path::new(MANIFEST_FILE)));
    assert!(written.contains_key(Path::new("chain/chain.log")));
    assert!(written.contains_key(Path::new("keys/publisher-news.sk")));
    assert!(written.contains_key(Path::new("keys/ghost-1.sk")));
    assert!(written.contains_key(Path::new("node-2/node.toml")));
    assert_eq!(written, files(two.path()));

    // Another seed is another devnet.
    let three = tempfile::tempdir().expect("a directory");
    let other = DevnetSpec {
        seed: Some(8),
        ..restricted_spec()
    };
    let manifest = init(three.path(), &other, &clock()).expect("a devnet");
    assert_ne!(manifest.devnet_id, first.devnet_id);
    assert_ne!(manifest.nodes[0].id, first.nodes[0].id);
}

// Every node's configuration validates, reads the devnet's chain and
// deployment, and listens where the manifest says.
#[test]
fn every_written_configuration_validates() {
    let root = tempfile::tempdir().expect("a directory");
    let spec = DevnetSpec {
        clock: DevnetClockKind::ChainLog,
        ..restricted_spec()
    };
    let manifest = init(root.path(), &spec, &clock()).expect("a devnet");
    assert_eq!(manifest.nodes.len(), 3);
    for node in &manifest.nodes {
        let path = root.path().join(&node.config);
        let text = std::fs::read_to_string(&path).expect("the file");
        let config = config::parse(&text, path.parent().expect("a directory"))
            .expect("the configuration validates");
        assert_eq!(
            config.deployment.parameter_script_hash,
            manifest.parameter_script().expect("a hash")
        );
        let ChainSection::Devnet { dir, clock, .. } = &config.chain else {
            panic!("a devnet node")
        };
        assert_eq!(
            dir.canonicalize().expect("the chain"),
            root.path().join("chain").canonicalize().expect("the chain")
        );
        assert_eq!(*clock, DevnetClockKind::ChainLog);
        assert_eq!(config.transport.listen.to_string(), node.listen);
        // Node 1 holds the publisher key of the restricted topic.
        assert_eq!(config.publishers.len(), usize::from(node.index == 1));
    }
}

// A devnet of one node states that its key never published; one whose
// slots are not a second has the waits of recovery in its slots.
#[test]
fn a_lone_node_starts_fresh_and_waits_are_in_slots() {
    let root = tempfile::tempdir().expect("a directory");
    let quick = DevnetSpec {
        slot_ms: 250,
        ..spec(1)
    };
    let manifest = init(root.path(), &quick, &clock()).expect("a devnet");
    let path = root.path().join(&manifest.nodes[0].config);
    let config = config::parse(
        &std::fs::read_to_string(&path).expect("the file"),
        path.parent().expect("a directory"),
    )
    .expect("valid");
    assert!(config.recovery.fresh_start);
    assert_eq!(config.recovery.gap_grace_ticks, 8);
    assert_eq!(config.recovery.request_timeout_ticks, 40);

    let root = tempfile::tempdir().expect("a directory");
    let manifest = init(root.path(), &spec(2), &clock()).expect("a devnet");
    let path = root.path().join(&manifest.nodes[0].config);
    let text = std::fs::read_to_string(&path).expect("the file");
    assert!(!text.contains("fresh_start"));
    assert!(!text.contains("[recovery]"));
}

// The genesis is at the slot the clock reads; the first epoch's cutoff is
// the slot after, so every node, ghost and topic of the genesis is in the
// first snapshot. And no node refuses the deployment.
#[test]
fn every_genesis_entry_is_in_the_first_snapshot() {
    let root = tempfile::tempdir().expect("a directory");
    let spec = restricted_spec();
    let manifest = init(root.path(), &spec, &clock()).expect("a devnet");
    let mut chain = DevnetChain::open(&root.path().join("chain"), clock(), Durability::NoSync)
        .expect("the chain");
    let mut index = RegistryIndex::new(
        manifest.deployment().expect("a deployment"),
        Arc::new(CipRules),
    );
    let tip = chain.tip().expect("a tip");
    assert_eq!(tip.slot, Slot(0));
    for tx in chain
        .transactions(&index.watched(), 0, tip.height)
        .expect("the genesis")
    {
        index.apply(&tx).expect("in order");
    }
    // The registries are named by the parameter output: read again for them.
    let index = {
        let mut again = RegistryIndex::new(
            manifest.deployment().expect("a deployment"),
            Arc::new(CipRules),
        );
        let watched = index.watched();
        for tx in chain
            .transactions(&watched, 0, tip.height)
            .expect("the genesis")
        {
            again.apply(&tx).expect("in order");
        }
        again
    };
    let view = index.view().expect("a view");
    assert_eq!(
        deployment_refusal(&view.parameters, NetworkKind::Devnet),
        None
    );
    let schedule = EpochSchedule::from_parameters(&view.parameters).expect("a schedule");
    assert_eq!(schedule.start_slot(EpochIndex::ZERO), Ok(Slot(4)));
    let cutoff = cutoff_slot(
        &schedule,
        &view.parameters.beacon,
        view.parameters.cutoff_margin,
        EpochIndex::ZERO,
    )
    .expect("a cutoff");
    assert_eq!(cutoff, Slot(1));
    let id = DeploymentId::from_script_hash(manifest.parameter_script().expect("a hash"));
    let snapshot = build_snapshot(&view, id, cutoff).expect("a snapshot");
    assert_eq!(snapshot.nodes.len(), 5, "three nodes and two ghosts");
    assert_eq!(snapshot.topics.len(), 2);
    let news = manifest.topic_id("news").expect("a topic");
    let publisher = &manifest.publishers[0];
    // The genesis writes the publisher list in its tagged form, one entry
    // with Ed25519's identifier, and the reader gives it back.
    let publisher_key = super::public_key(&publisher.public).expect("a key");
    assert_eq!(
        view.topics[&news].policy,
        DatumPolicy::Restricted(vec![PublisherEntry {
            alg_id: 0,
            key: publisher_key.to_vec(),
        }])
    );
    assert_eq!(
        view.topics[&news].policy.publishers(),
        Some(BTreeMap::from([(publisher_key, SignatureScheme::Ed25519)]))
    );
    assert_eq!(
        load_manifest(root.path()).expect("the manifest"),
        manifest,
        "the manifest reads back"
    );
}

// What `init` refuses, and that it writes nothing into a directory that
// is not empty.
#[test]
fn what_init_refuses() {
    let refused = |spec: &DevnetSpec| {
        let root = tempfile::tempdir().expect("a directory");
        let error = init(root.path(), spec, &clock()).expect_err("refused");
        assert!(matches!(error, DevnetError::Spec(_)), "{error}");
        assert!(files(root.path()).is_empty(), "nothing written");
        error.to_string()
    };
    refused(&spec(0));
    refused(&spec(65));
    refused(&DevnetSpec {
        topics: vec![
            "a".parse().expect("a topic"),
            "a:restricted".parse().expect("a topic"),
        ],
        ..spec(2)
    });
    refused(&DevnetSpec {
        publishers: vec!["t0=0".parse().expect("a publisher")],
        ..spec(2)
    });
    refused(&DevnetSpec {
        topics: vec!["n:restricted".parse().expect("a topic")],
        publishers: vec![PublisherSpec {
            topic: "n".to_owned(),
            holder: 2,
            scheme: SignatureScheme::Ed25519,
        }],
        ..spec(2)
    });
    refused(&DevnetSpec {
        base_port: 65_535,
        ..spec(2)
    });
    refused(&DevnetSpec {
        epoch_slots: 4,
        ..spec(2)
    });

    let root = tempfile::tempdir().expect("a directory");
    std::fs::write(root.path().join("something"), b"here").expect("a file");
    let error = init(root.path(), &spec(1), &clock()).expect_err("refused");
    assert!(matches!(error, DevnetError::Exists));
    assert!(!error.to_string().contains(&*root.path().to_string_lossy()));
    assert_eq!(files(root.path()).len(), 1);
}

#[test]
fn topics_and_publishers_are_read_from_the_command_line() {
    assert_eq!(
        "news:restricted".parse::<TopicSpec>(),
        Ok(TopicSpec {
            alias: "news".to_owned(),
            policy: PolicyKind::Restricted
        })
    );
    assert_eq!(
        "t1".parse::<TopicSpec>().map(|topic| topic.policy),
        Ok(PolicyKind::Open)
    );
    assert!("t1:closed".parse::<TopicSpec>().is_err());
    assert!("".parse::<TopicSpec>().is_err());
    assert!("a b".parse::<TopicSpec>().is_err());
    assert_eq!(
        "news=3".parse::<PublisherSpec>(),
        Ok(PublisherSpec {
            topic: "news".to_owned(),
            holder: 3,
            scheme: SignatureScheme::Ed25519,
        })
    );
    assert_eq!(
        "news=3:slh-dsa-sha2-128s".parse::<PublisherSpec>(),
        Ok(PublisherSpec {
            topic: "news".to_owned(),
            holder: 3,
            scheme: SignatureScheme::SlhDsaSha2_128s,
        })
    );
    assert!("news=3:rsa".parse::<PublisherSpec>().is_err());
    assert!("news=3:".parse::<PublisherSpec>().is_err());
    assert!("news".parse::<PublisherSpec>().is_err());
    assert!("news=x".parse::<PublisherSpec>().is_err());
}

// An endpoint is host:port: an IPv4 address, a bracketed IPv6 address or
// a host name, and a port that is not 0.
#[test]
fn endpoints_parse_as_host_and_port() {
    use crate::chain::{Endpoint, HostAddr};
    let at = |host, port| Some(Endpoint { host, port });
    assert_eq!(
        super::parse_endpoint("127.0.0.1:4100"),
        at(HostAddr::V4([127, 0, 0, 1]), 4100)
    );
    assert_eq!(
        super::parse_endpoint("[::1]:9"),
        at(HostAddr::V6(std::net::Ipv6Addr::LOCALHOST.octets()), 9)
    );
    assert_eq!(
        super::parse_endpoint("relay-1.example:443"),
        at(HostAddr::Name("relay-1.example".to_owned()), 443)
    );
    for bad in [
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "::1:9",
        "[::1]9",
        ":9",
        "under_score:9",
        "[nonsense]:9",
    ] {
        assert_eq!(super::parse_endpoint(bad), None, "{bad}");
    }
    let longest = "a".repeat(255);
    assert!(super::parse_endpoint(&format!("{longest}:1")).is_some());
    assert_eq!(super::parse_endpoint(&format!("{longest}a:1")), None);
}

// However long the genesis takes to write, every record of it is at the
// slot it starts at, before the first epoch's cutoff.
#[test]
fn the_genesis_is_written_at_one_slot_on_a_clock_that_moves() {
    /// A clock that is a slot later at every reading.
    struct Racing(std::sync::atomic::AtomicU64);
    impl WallClock for Racing {
        fn now_unix_ms(&self) -> u64 {
            self.0.fetch_add(1_000, std::sync::atomic::Ordering::SeqCst)
        }
    }
    let root = tempfile::tempdir().expect("a directory");
    let racing: Arc<dyn WallClock> = Arc::new(Racing(START_MS.into()));
    let spec = DevnetSpec {
        ghosts: 20,
        ..restricted_spec()
    };
    init(root.path(), &spec, &racing).expect("a devnet");
    let mut chain = DevnetChain::open(&root.path().join("chain"), clock(), Durability::NoSync)
        .expect("the chain");
    let tip = chain.tip().expect("a tip");
    assert!(tip.height > 20, "{tip:?}");
    assert_eq!(tip.slot, Slot(0));
}

/// A one-node devnet of the system's clock in `dir`, made now.
fn system_devnet(dir: &Path) -> super::Manifest {
    let wall: Arc<dyn WallClock> = Arc::new(crate::epoch::SystemClock);
    init(
        dir,
        &DevnetSpec {
            base_port: 0,
            ..spec(1)
        },
        &wall,
    )
    .expect("a devnet")
}

fn create(turn: &mut super::Turn<'_>, alias: &str) -> Result<(DevnetTx, ()), DevnetError> {
    let registries = turn.manifest().registries()?;
    let (tx, id) = super::tx::create_topic(&registries, DatumPolicy::Open, 2, turn.fuel)?;
    turn.add_topic(super::ManifestTopic {
        alias: alias.to_owned(),
        id: hex::encode(id),
        policy: PolicyKind::Open,
    });
    Ok((tx, ()))
}

// On the system's clock a transaction is written at the slot the clock
// reads, or at the chain's last slot if that is later: never before what
// the chain already holds.
#[test]
fn a_transaction_is_not_written_before_the_chains_last_slot() {
    let root = tempfile::tempdir().expect("a directory");
    let manifest = system_devnet(root.path());
    let tip = super::tick(&chain_dir(root.path(), &manifest), 1_000).expect("a tick");
    assert!(tip.0 >= 1_000);
    let (slot, ()) = super::transact(root.path(), |turn| create(turn, "late")).expect("written");
    assert_eq!(slot, tip);
}

// A transaction written whose manifest could not be: the error says what
// the manifest misses, and the chain holds it.
#[test]
fn a_manifest_that_cannot_be_written_is_named_with_what_it_misses() {
    let root = tempfile::tempdir().expect("a directory");
    system_devnet(root.path());
    // Where the manifest's temporary file would go, a directory.
    std::fs::create_dir(
        root.path()
            .join(format!("{}.{}.new", MANIFEST_FILE, std::process::id())),
    )
    .expect("a directory in the way");
    let error = super::transact(root.path(), |turn| create(turn, "lost")).expect_err("refused");
    let DevnetError::Unrecorded { note, .. } = &error else {
        panic!("{error:?}");
    };
    assert!(note.starts_with("topic lost "), "{note}");
    let (manifest, ledger, _) = super::read(root.path()).expect("the devnet");
    assert_eq!(manifest.topics.len(), 1, "the manifest is as it was");
    assert_eq!(ledger.topics().len(), 2, "the chain has the topic");
    assert!(!error
        .to_string()
        .contains(&root.path().display().to_string()));
}

/// The registries the genesis of the devnet in `root` wrote, read twice
/// as the reader does: the parameter output names the registries.
#[cfg(feature = "pq-signatures")]
fn genesis_view(root: &Path, manifest: &super::Manifest) -> crate::chain::RegistryView {
    let mut chain =
        DevnetChain::open(&root.join("chain"), clock(), Durability::NoSync).expect("the chain");
    let tip = chain.tip().expect("a tip");
    let mut read = |watched: Option<Vec<crate::chain::Hash28>>| {
        let mut index = RegistryIndex::new(
            manifest.deployment().expect("a deployment"),
            Arc::new(CipRules),
        );
        let watched = watched.unwrap_or_else(|| index.watched());
        for tx in chain
            .transactions(&watched, 0, tip.height)
            .expect("the genesis")
        {
            index.apply(&tx).expect("in order");
        }
        index
    };
    let first = read(None);
    read(Some(first.watched())).view().expect("a view")
}

// A restricted topic with a publisher of each scheme: the genesis lists
// both keys under their schemes, the manifest names each scheme, and the
// holding node is configured with the SLH-DSA key's file, which reads back.
#[cfg(feature = "pq-signatures")]
#[test]
fn a_topic_lists_a_publisher_of_each_scheme() {
    use crate::crypto::keyfile::read_publisher_secret;

    let root = tempfile::tempdir().expect("a directory");
    let spec = DevnetSpec {
        publishers: vec![
            "news=1".parse().expect("a publisher"),
            "news=2:slh-dsa-sha2-128s".parse().expect("a publisher"),
        ],
        ..restricted_spec()
    };
    let manifest = init(root.path(), &spec, &clock()).expect("a devnet");
    let schemes: Vec<(&str, &str, u16)> = manifest
        .publishers
        .iter()
        .map(|publisher| {
            (
                publisher.scheme.as_str(),
                publisher.key_file.as_str(),
                publisher.held_by,
            )
        })
        .collect();
    assert_eq!(
        schemes,
        [
            ("ed25519", "keys/publisher-news.sk", 1),
            (
                "slh-dsa-sha2-128s",
                "keys/publisher-news-slh-dsa-sha2-128s.sk",
                2
            ),
        ]
    );
    let mut listed = BTreeMap::new();
    for publisher in &manifest.publishers {
        let signer = read_publisher_secret(&root.path().join(&publisher.key_file))
            .expect("the key file reads");
        assert_eq!(
            hex::encode(signer.public_key().as_bytes()),
            publisher.public
        );
        assert_eq!(signer.scheme().name(), publisher.scheme);
        let key: [u8; 32] = signer.public_key().as_bytes().try_into().expect("32 bytes");
        listed.insert(key, signer.scheme());
    }
    let news = manifest.topic_id("news").expect("a topic");
    let view = genesis_view(root.path(), &manifest);
    assert_eq!(view.topics[&news].policy.publishers(), Some(listed));
    for node in &manifest.nodes {
        let path = root.path().join(&node.config);
        let config = config::parse(
            &std::fs::read_to_string(&path).expect("the file"),
            path.parent().expect("a directory"),
        )
        .expect("valid");
        assert_eq!(config.publishers.len(), usize::from(node.index >= 1));
    }
    assert_eq!(
        load_manifest(root.path()).expect("the manifest"),
        manifest,
        "the manifest reads back"
    );
    // A second key of one scheme on one topic is refused.
    let twice = DevnetSpec {
        publishers: vec![
            "news=1:slh-dsa-sha2-128s".parse().expect("a publisher"),
            "news=2:slh-dsa-sha2-128s".parse().expect("a publisher"),
        ],
        ..restricted_spec()
    };
    let other = tempfile::tempdir().expect("a directory");
    assert!(matches!(
        init(other.path(), &twice, &clock()),
        Err(DevnetError::Spec(_))
    ));
}

#[cfg(not(feature = "pq-signatures"))]
#[test]
fn a_build_without_the_feature_makes_no_slh_dsa_publisher() {
    let root = tempfile::tempdir().expect("a directory");
    let spec = DevnetSpec {
        publishers: vec!["news=1:slh-dsa-sha2-128s".parse().expect("a publisher")],
        ..restricted_spec()
    };
    let error = init(root.path(), &spec, &clock()).expect_err("refused");
    assert!(error.to_string().contains("pq-signatures"), "{error}");
    assert!(files(root.path()).is_empty());
}

// A manifest written before keys had a scheme lists Ed25519 keys.
#[test]
fn a_manifest_publisher_without_a_scheme_is_ed25519() {
    let publisher: super::ManifestPublisher = toml::from_str(
        "alias = \"news\"\npublic = \"00\"\nkey_file = \"keys/publisher-news.sk\"\nheld_by = 1\n",
    )
    .expect("an older manifest entry");
    assert_eq!(publisher.scheme, "ed25519");
}
