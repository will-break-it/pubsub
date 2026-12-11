//! `pubsub-node devnet`: makes a local devnet and acts as its operator.
//!
//! | Command | What it does |
//! | --- | --- |
//! | `init --dir D --nodes N …` | writes a whole devnet into the new or empty directory `D` |
//! | `tx --dir D <op> …` | appends one registry transaction to the devnet's chain |
//! | `tick --dir D --slots n` | moves the time of a chain-log devnet `n` slots on |
//! | `show --dir D [--json]` | prints the manifest and the registries as the chain holds them now |
//!
//! The transactions are `register-node`, `update-node`, `retire-node`,
//! `claim-node`, `create-topic`, `set-policy`, `announce-end` and
//! `cancel-end`. Each is built by the devnet's own builders, which refuse
//! what a registry's validator would refuse; such a refusal exits 2 and
//! nothing is written. A transaction is written at the slot the devnet's
//! clock reads: the system's, or the slot of the last record of a
//! chain-log devnet's log.
//!
//! A topic is named by its alias in the manifest or by 64 hexadecimal
//! digits; a node by its index in the manifest, by its `pubsub1…` key or
//! by 64 hexadecimal digits; a publisher key by `pubsub1…` or 64
//! hexadecimal digits; an endpoint is `host:port`.
//!
//! Starting the devnet's nodes (`devnet up`) comes with the process tests.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;

use super::EXIT_OK;
use crate::chain::{DatumPolicy, Endpoint, HostAddr, NodeEntryState, TopicEntryState};
use crate::cip::bech32::encode_public_key;
use crate::config::DevnetClockKind;
use crate::crypto::keyfile;
use crate::devnet::{
    self, tx, DevnetError, DevnetSpec, Manifest, ManifestClock, ManifestTopic, PolicyKind,
    PublisherSpec, TopicSpec, Writer,
};
use crate::epoch::{SystemClock, WallClock};

/// One command on a devnet.
#[derive(clap::Subcommand, Clone, Debug)]
pub enum DevnetCommand {
    /// Write a new devnet into a new or empty directory.
    Init(DevnetInitArgs),
    /// Append one registry transaction.
    Tx {
        /// The devnet's directory.
        #[arg(long)]
        dir: PathBuf,
        /// The transaction.
        #[command(subcommand)]
        op: DevnetTxCommand,
    },
    /// Advance a chain-log devnet's time by `slots`.
    Tick {
        /// The devnet's directory.
        #[arg(long)]
        dir: PathBuf,
        /// How many slots.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        slots: u64,
    },
    /// Print the manifest and the current registry view.
    Show {
        /// The devnet's directory.
        #[arg(long)]
        dir: PathBuf,
        /// Print one JSON object.
        #[arg(long)]
        json: bool,
    },
}

/// The arguments of `devnet init`.
#[derive(clap::Args, Clone, Debug)]
pub struct DevnetInitArgs {
    /// The directory, new or empty.
    #[arg(long)]
    pub dir: PathBuf,
    /// How many node processes.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=i64::from(devnet::MAX_NODES)))]
    pub nodes: u16,
    /// `alias`, `alias:open` or `alias:restricted`; repeatable. Default: one open topic `t0`.
    #[arg(long = "topic")]
    pub topics: Vec<TopicSpec>,
    /// `alias=<node index>`: a fresh publisher key, held by that node, on the restricted topic `alias`. Repeatable.
    #[arg(long = "publisher")]
    pub publishers: Vec<PublisherSpec>,
    /// Registered identities with no process and no endpoint.
    #[arg(long, default_value_t = 0)]
    pub ghosts: u16,
    /// What tells the nodes the time: the system's clock, or the chain's log.
    #[arg(long, value_enum, default_value = "system")]
    pub clock: DevnetClockKind,
    /// The length of a slot in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub slot_ms: u64,
    /// The length of an epoch in slots.
    #[arg(long, default_value_t = 30)]
    pub epoch_slots: u64,
    /// For how many complete epochs a message is retained.
    #[arg(long, default_value_t = 2)]
    pub retention: u64,
    /// The profile's pick count.
    #[arg(long, default_value_t = 10)]
    pub pick_count: usize,
    /// The profile's admission budget.
    #[arg(long, default_value_t = 24)]
    pub admission_budget: usize,
    /// Node i listens on this port plus i; 0: every node binds a port of
    /// the system's choosing and registers no endpoint.
    #[arg(long, default_value_t = 4100)]
    pub base_port: u16,
    /// Derive every key and the devnet's identifier from this value.
    #[arg(long)]
    pub seed: Option<u64>,
}

impl DevnetInitArgs {
    /// What `init` is asked to make.
    #[must_use]
    pub fn spec(&self) -> DevnetSpec {
        DevnetSpec {
            nodes: self.nodes,
            ghosts: self.ghosts,
            topics: self.topics.clone(),
            publishers: self.publishers.clone(),
            clock: self.clock,
            slot_ms: self.slot_ms,
            epoch_slots: self.epoch_slots,
            retention: self.retention,
            pick_count: self.pick_count,
            admission_budget: self.admission_budget,
            base_port: self.base_port,
            seed: self.seed,
        }
    }
}

/// One registry transaction.
#[derive(clap::Subcommand, Clone, Debug)]
pub enum DevnetTxCommand {
    /// Register the node whose secret key file is `--key`.
    RegisterNode {
        /// The node's secret key file.
        #[arg(long)]
        key: PathBuf,
        /// The topics it serves.
        #[arg(long, value_delimiter = ',', required = true)]
        topics: Vec<String>,
        /// Where it is reached, `host:port`; repeatable.
        #[arg(long)]
        endpoint: Vec<String>,
    },
    /// Change a node's topics or endpoints.
    UpdateNode {
        /// The node.
        #[arg(long)]
        node: String,
        /// Its topics from now on.
        #[arg(long, value_delimiter = ',')]
        topics: Option<Vec<String>>,
        /// Its endpoints from now on; repeatable.
        #[arg(long)]
        endpoint: Option<Vec<String>>,
    },
    /// Begin a node's withdrawal.
    RetireNode {
        /// The node.
        #[arg(long)]
        node: String,
    },
    /// Close a withdrawn node's entry and refund its deposit.
    ClaimNode {
        /// The node.
        #[arg(long)]
        node: String,
    },
    /// Create a topic and add it to the manifest under `--alias`.
    CreateTopic {
        /// The topic's alias.
        #[arg(long)]
        alias: String,
        /// Who may publish on it.
        #[arg(long, value_enum)]
        policy: PolicyKind,
        /// A publisher key of a restricted topic; repeatable.
        #[arg(long)]
        publisher: Vec<String>,
        /// For how many complete epochs a message is retained.
        #[arg(long, default_value_t = 2)]
        retention: u64,
    },
    /// Replace a topic's policy.
    SetPolicy {
        /// The topic.
        #[arg(long)]
        topic: String,
        /// Who may publish on it from now on.
        #[arg(long, value_enum)]
        policy: PolicyKind,
        /// A publisher key of a restricted topic; repeatable.
        #[arg(long)]
        publisher: Vec<String>,
    },
    /// Announce the epoch a topic ends at.
    AnnounceEnd {
        /// The topic.
        #[arg(long)]
        topic: String,
        /// The first epoch the topic no longer has.
        #[arg(long)]
        at_epoch: u64,
    },
    /// Withdraw a topic's announced end.
    CancelEnd {
        /// The topic.
        #[arg(long)]
        topic: String,
    },
}

/// Runs a devnet command. What was asked for goes to `out`, a failure to
/// `err`; the exit code is returned.
pub fn run(command: &DevnetCommand, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let wall: Arc<dyn WallClock> = Arc::new(SystemClock);
    run_at(command, &wall, out, err)
}

/// [`run`], with `init` writing the genesis at the time `wall` reads.
pub fn run_at(
    command: &DevnetCommand,
    wall: &Arc<dyn WallClock>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let done = match command {
        DevnetCommand::Init(args) => init(args, wall, out),
        DevnetCommand::Tx { dir, op } => transaction(dir, op, out),
        DevnetCommand::Tick { dir, slots } => tick(dir, *slots, out),
        DevnetCommand::Show { dir, json } => show(dir, *json, out),
    };
    match done {
        Ok(()) => EXIT_OK,
        Err(error) => {
            let _ = writeln!(err, "pubsub-node: {error}");
            error.exit_code()
        }
    }
}

fn output(error: std::io::Error) -> DevnetError {
    DevnetError::Io {
        what: "cannot write to standard output",
        source: error,
    }
}

fn spec_error(why: impl Into<String>) -> DevnetError {
    DevnetError::Spec(why.into())
}

fn init(
    args: &DevnetInitArgs,
    wall: &Arc<dyn WallClock>,
    out: &mut dyn Write,
) -> Result<(), DevnetError> {
    let manifest = devnet::init(&args.dir, &args.spec(), wall)?;
    writeln!(
        out,
        "devnet {}: {} node(s), {} topic(s), {} clock",
        manifest.devnet_id,
        manifest.nodes.len(),
        manifest.topics.len(),
        clock_name(manifest.clock)
    )
    .map_err(output)?;
    for node in &manifest.nodes {
        writeln!(
            out,
            "node {} {} listens on {}, configuration {}",
            node.index, node.bech32, node.listen, node.config
        )
        .map_err(output)?;
    }
    Ok(())
}

const fn clock_name(clock: ManifestClock) -> &'static str {
    match clock {
        ManifestClock::System => "system",
        ManifestClock::ChainLog => "chain-log",
    }
}

fn topics(manifest: &Manifest, texts: &[String]) -> Result<BTreeSet<[u8; 32]>, DevnetError> {
    texts.iter().map(|text| manifest.topic_id(text)).collect()
}

fn endpoints(texts: &[String]) -> Result<Vec<Endpoint>, DevnetError> {
    texts
        .iter()
        .map(|text| {
            devnet::parse_endpoint(text).ok_or_else(|| {
                spec_error(
                    "an endpoint is host:port: an IPv4 address, an IPv6 address in brackets \
                     or a host name, and a port that is not 0",
                )
            })
        })
        .collect()
}

fn policy(kind: PolicyKind, publishers: &[String]) -> Result<DatumPolicy, DevnetError> {
    match kind {
        PolicyKind::Open if publishers.is_empty() => Ok(DatumPolicy::Open),
        PolicyKind::Open => Err(spec_error("an open topic takes no publisher key")),
        PolicyKind::Restricted => publishers
            .iter()
            .map(|text| {
                devnet::public_key(text).ok_or_else(|| {
                    spec_error("a publisher key is a pubsub1… key or 64 hexadecimal digits")
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()
            .map(DatumPolicy::Restricted),
    }
}

fn transaction(dir: &Path, op: &DevnetTxCommand, out: &mut dyn Write) -> Result<(), DevnetError> {
    let mut writer = Writer::open(dir)?;
    let registries = writer.manifest().registries()?;
    let ledger = writer.ledger()?;
    let now = writer.now();
    let epoch = tx::epoch_now(&ledger, now)?;
    let manifest = writer.manifest().clone();
    let what = match op {
        DevnetTxCommand::RegisterNode {
            key,
            topics: names,
            endpoint,
        } => {
            let signer = keyfile::read_secret(key)
                .map_err(|_| DevnetError::Key("the node's key file cannot be read"))?;
            let topics = topics(&manifest, names)?;
            let endpoints = endpoints(endpoint)?;
            let fuel = writer.fuel()?;
            let built = tx::register_node(
                &registries,
                &ledger,
                &signer,
                topics,
                endpoints,
                epoch,
                fuel,
            )?;
            writer.submit(built)?;
            format!(
                "registered {}",
                encode_public_key(&signer.public_key_bytes())
            )
        }
        DevnetTxCommand::UpdateNode {
            node,
            topics: names,
            endpoint,
        } => {
            let id = manifest.node_id(node)?;
            let topics = names
                .as_deref()
                .map(|names| topics(&manifest, names))
                .transpose()?;
            let endpoints = endpoint.as_deref().map(endpoints).transpose()?;
            if topics.is_none() && endpoints.is_none() {
                return Err(spec_error(
                    "update-node changes --topics, --endpoint or both",
                ));
            }
            writer.submit(tx::update_node(
                &registries,
                &ledger,
                &id,
                topics,
                endpoints,
                epoch,
            )?)?;
            "updated the node".to_owned()
        }
        DevnetTxCommand::RetireNode { node } => {
            let id = manifest.node_id(node)?;
            writer.submit(tx::retire_node(&registries, &ledger, &id, now)?)?;
            "the node is withdrawing".to_owned()
        }
        DevnetTxCommand::ClaimNode { node } => {
            let id = manifest.node_id(node)?;
            writer.submit(tx::claim_node(&registries, &ledger, &id, now)?)?;
            "the node's entry is closed".to_owned()
        }
        DevnetTxCommand::CreateTopic {
            alias,
            policy: kind,
            publisher,
            retention,
        } => create_topic(&mut writer, dir, alias, *kind, publisher, *retention)?,
        DevnetTxCommand::SetPolicy {
            topic,
            policy: kind,
            publisher,
        } => {
            let id = manifest.topic_id(topic)?;
            let policy = policy(*kind, publisher)?;
            writer.submit(tx::set_policy(&registries, &ledger, &id, policy)?)?;
            format!("the topic is {kind}")
        }
        DevnetTxCommand::AnnounceEnd { topic, at_epoch } => {
            let id = manifest.topic_id(topic)?;
            let ends_at = crate::epoch::EpochIndex::new(*at_epoch);
            writer.submit(tx::announce_end(&registries, &ledger, &id, ends_at, now)?)?;
            format!("the topic ends at epoch {at_epoch}")
        }
        DevnetTxCommand::CancelEnd { topic } => {
            let id = manifest.topic_id(topic)?;
            writer.submit(tx::cancel_end(&registries, &ledger, &id, now)?)?;
            "the topic's end is withdrawn".to_owned()
        }
    };
    writeln!(out, "{what} at slot {}", now.0).map_err(output)
}

fn create_topic(
    writer: &mut Writer,
    dir: &Path,
    alias: &str,
    kind: PolicyKind,
    publishers: &[String],
    retention: u64,
) -> Result<String, DevnetError> {
    devnet::check_alias(alias).map_err(DevnetError::Spec)?;
    if writer
        .manifest()
        .topics
        .iter()
        .any(|topic| topic.alias == alias)
    {
        return Err(spec_error(format!(
            "topic {alias} is in the manifest already"
        )));
    }
    let policy = policy(kind, publishers)?;
    let registries = writer.manifest().registries()?;
    let fuel = writer.fuel()?;
    let (built, id) = tx::create_topic(&registries, policy, retention, fuel)?;
    writer.submit(built)?;
    writer.manifest_mut().topics.push(ManifestTopic {
        alias: alias.to_owned(),
        id: hex::encode(id),
        policy: kind,
    });
    devnet::save_manifest(dir, writer.manifest())?;
    Ok(format!("created topic {alias} {}", hex::encode(id)))
}

fn tick(dir: &Path, slots: u64, out: &mut dyn Write) -> Result<(), DevnetError> {
    let manifest = devnet::load_manifest(dir)?;
    if manifest.clock != ManifestClock::ChainLog {
        return Err(spec_error(
            "the devnet runs on the system's clock; only a chain-log devnet is ticked",
        ));
    }
    let slot = devnet::tick(&devnet::chain_dir(dir, &manifest), slots)?;
    writeln!(out, "slot {}", slot.0).map_err(output)
}

/// What `show --json` prints.
#[derive(Serialize)]
struct Shown<'a> {
    manifest: &'a Manifest,
    tip_slot: u64,
    epoch: u64,
    topics: Vec<ShownTopic>,
    nodes: Vec<ShownNode>,
}

#[derive(Serialize)]
struct ShownTopic {
    id: String,
    alias: Option<String>,
    policy: PolicyKind,
    publishers: Vec<String>,
    retention: u64,
    ends_at: Option<u64>,
}

#[derive(Serialize)]
struct ShownNode {
    id: String,
    bech32: String,
    index: Option<u16>,
    topics: Vec<String>,
    endpoints: Vec<String>,
    claimable_from: Option<u64>,
}

fn endpoint_text(endpoint: &Endpoint) -> String {
    match &endpoint.host {
        HostAddr::Name(name) => format!("{name}:{}", endpoint.port),
        HostAddr::V4(octets) => format!("{}:{}", std::net::Ipv4Addr::from(*octets), endpoint.port),
        HostAddr::V6(octets) => {
            format!("[{}]:{}", std::net::Ipv6Addr::from(*octets), endpoint.port)
        }
    }
}

fn show(dir: &Path, json: bool, out: &mut dyn Write) -> Result<(), DevnetError> {
    let mut writer = Writer::open(dir)?;
    let ledger = writer.ledger()?;
    let tip = writer.tip()?;
    let epoch = tx::epoch_now(&ledger, tip)?;
    let manifest = writer.manifest();
    let alias_of = |id: &[u8; 32]| {
        let id = hex::encode(id);
        manifest
            .topics
            .iter()
            .find(|topic| topic.id == id)
            .map(|topic| topic.alias.clone())
    };
    let topics: Vec<ShownTopic> = ledger
        .topics()
        .iter()
        .map(|(id, (_, _, datum))| {
            let (policy, publishers) = match &datum.policy {
                DatumPolicy::Open => (PolicyKind::Open, Vec::new()),
                DatumPolicy::Restricted(keys) => (
                    PolicyKind::Restricted,
                    keys.iter().map(hex::encode).collect(),
                ),
            };
            ShownTopic {
                id: hex::encode(id),
                alias: alias_of(id),
                policy,
                publishers,
                retention: datum.retention,
                ends_at: match datum.state {
                    TopicEntryState::Live => None,
                    TopicEntryState::Ending { ends_at } => Some(ends_at.get()),
                },
            }
        })
        .collect();
    let nodes: Vec<ShownNode> = ledger
        .nodes()
        .iter()
        .map(|(id, (_, _, datum))| {
            let hex_id = hex::encode(id);
            ShownNode {
                bech32: encode_public_key(id),
                index: manifest
                    .nodes
                    .iter()
                    .find(|node| node.id == hex_id)
                    .map(|node| node.index),
                id: hex_id,
                topics: datum
                    .topics
                    .iter()
                    .map(|topic| alias_of(topic).unwrap_or_else(|| hex::encode(topic)))
                    .collect(),
                endpoints: datum.endpoints.iter().map(endpoint_text).collect(),
                claimable_from: match datum.state {
                    NodeEntryState::Active => None,
                    NodeEntryState::Withdrawing { claimable_from } => Some(claimable_from.get()),
                },
            }
        })
        .collect();
    let shown = Shown {
        manifest,
        tip_slot: tip.0,
        epoch: epoch.get(),
        topics,
        nodes,
    };
    if json {
        let line = serde_json::to_string(&shown).expect("the view serialises");
        return writeln!(out, "{line}").map_err(output);
    }
    print_text(&shown, out).map_err(output)
}

fn print_text(shown: &Shown<'_>, out: &mut dyn Write) -> std::io::Result<()> {
    let manifest = shown.manifest;
    writeln!(
        out,
        "devnet {} ({} clock, {} ms slots): slot {}, epoch {}",
        manifest.devnet_id,
        clock_name(manifest.clock),
        manifest.slot_ms,
        shown.tip_slot,
        shown.epoch
    )?;
    writeln!(out, "operator {}", manifest.operator)?;
    for topic in &shown.topics {
        let mut line = format!(
            "topic {} {} {}, retention {}",
            topic.alias.as_deref().unwrap_or("-"),
            topic.id,
            topic.policy,
            topic.retention
        );
        if !topic.publishers.is_empty() {
            write!(line, ", {} publisher key(s)", topic.publishers.len())
                .expect("a String takes text");
        }
        if let Some(ends_at) = topic.ends_at {
            write!(line, ", ends at epoch {ends_at}").expect("a String takes text");
        }
        writeln!(out, "{line}")?;
    }
    for node in &shown.nodes {
        let index = node
            .index
            .map_or_else(|| "-".to_owned(), |index| index.to_string());
        let mut line = format!(
            "node {index} {} topics [{}] endpoints [{}]",
            node.bech32,
            node.topics.join(","),
            node.endpoints.join(",")
        );
        if let Some(epoch) = node.claimable_from {
            write!(line, ", withdrawing, claimable from epoch {epoch}")
                .expect("a String takes text");
        }
        writeln!(out, "{line}")?;
    }
    Ok(())
}
