//! A node that reads the chain through two indexers, each a stub on a
//! loopback port answering with the recorded answers.
//!
//! Its own process: the tokens are handed to the node through environment
//! variables, which this binary alone sets.
#![cfg(feature = "indexer")]

use std::time::Duration;

use pubsub_node::config::{self, NodeConfig};
use pubsub_node::crypto::keyfile;
use pubsub_node::runtime::{self, RunningNode};

#[path = "common/koios_stub.rs"]
mod koios_stub;
use koios_stub::{from_fixtures, recorded, Reply, Request, Stub};

const PATIENCE: Duration = Duration::from_secs(60);

/// The environment variables that hold the two tokens, and the tokens.
const FIRST_ENV: &str = "PUBSUB_TEST_FIRST_INDEXER_TOKEN";
const FIRST_TOKEN: &str = "token-of-the-first";
const SECOND_ENV: &str = "PUBSUB_TEST_SECOND_INDEXER_TOKEN";
const SECOND_TOKEN: &str = "token-of-the-second";

/// Sets the two variables, once for the whole binary: before any node of
/// its tests runs, so that none reads the environment as it changes.
fn set_tokens() {
    static SET: std::sync::Once = std::sync::Once::new();
    SET.call_once(|| {
        std::env::set_var(FIRST_ENV, FIRST_TOKEN);
        std::env::set_var(SECOND_ENV, SECOND_TOKEN);
    });
}

/// The configuration of a node that reads `first` and checks it against
/// `second`, each with its own token.
fn config(dir: &tempfile::TempDir, first: &Stub, second: &Stub) -> NodeConfig {
    config_with(dir, first, second, SECOND_ENV)
}

/// [`config`], with the second token in the variable `second_env`.
fn config_with(
    dir: &tempfile::TempDir,
    first: &Stub,
    second: &Stub,
    second_env: &str,
) -> NodeConfig {
    let signer = pubsub_node::Ed25519Signer::from_seed(&[7; 32]);
    keyfile::write_new_secret(&dir.path().join("node.sk"), &signer).expect("the key file");
    let text = format!(
        r#"
[node]
key_file = "node.sk"
data_dir = "data"

[deployment]
parameter_script_hash = "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"
parameter_token = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b.706172616d73"
network_magic = 2

[chain]
source = "koios"
indexer_url = "{first}"
indexer_token_env = "{FIRST_ENV}"
indexer_url_secondary = "{second}"
indexer_token_env_secondary = "{second_env}"
poll_interval_ms = 50

[transport]
listen = "127.0.0.1:0"
allow_private_addresses = true

[profile]
pick_count = 10
admission_budget = 24
adversarial_fraction = "1/5"
failure_target = "1/10000"
honest_downtime = "0/1"
adversary_identities = "all"
confirmation_depth = 10
population_min = 1
population_max = 40
beacon_bias_bits = 0
"#,
        first = first.url(),
        second = second.url(),
    );
    config::parse(&text, dir.path()).expect("the configuration is valid")
}

/// Waits until `reached` holds of what the two stubs were asked.
async fn until_asked(
    first: &Stub,
    second: &Stub,
    what: &str,
    reached: impl Fn(&[Request], &[Request]) -> bool,
) {
    let waited = tokio::time::timeout(PATIENCE, async {
        while !reached(&first.asked(), &second.asked()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "{what}: not reached");
}

fn asked_for(requests: &[Request], path: &str) -> usize {
    requests
        .iter()
        .filter(|request| request.path == path)
        .count()
}

/// The tokens `requests` carried, each once.
fn tokens(requests: &[Request]) -> Vec<Option<String>> {
    let mut tokens: Vec<_> = requests
        .iter()
        .map(|request| request.headers.get("authorization").cloned())
        .collect();
    tokens.sort();
    tokens.dedup();
    tokens
}

/// Waits until the node has read the chain's clock.
async fn until_running(node: &RunningNode) {
    let waited = tokio::time::timeout(PATIENCE, async {
        while node.is_starting() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "the node reads the clock");
}

async fn start(config: NodeConfig) -> RunningNode {
    runtime::start(config).await.expect("the node starts")
}

// The second indexer may be another party's: it is asked with its own
// token, and never sees the first's. Both are asked, for the clock and for
// the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_indexer_is_asked_with_its_own_token() {
    set_tokens();
    let first = Stub::serve(from_fixtures);
    let second = Stub::serve(from_fixtures);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let node = start(config(&dir, &first, &second)).await;

    // The two clocks agree.
    until_running(&node).await;
    until_asked(
        &first,
        &second,
        "both indexers asked for the tip",
        |one, other| asked_for(one, "/tip") > 0 && asked_for(other, "/tip") > 0,
    )
    .await;
    assert_eq!(
        tokens(&first.asked()),
        [Some(format!("Bearer {FIRST_TOKEN}"))]
    );
    assert_eq!(
        tokens(&second.asked()),
        [Some(format!("Bearer {SECOND_TOKEN}"))]
    );
    node.shutdown().await;
}

// Two indexers that place the chain's slots at different times give the
// node no clock: it asks both again, and does not begin to read the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indexers_that_disagree_on_the_clock_hold_the_node() {
    set_tokens();
    let tip: serde_json::Value =
        serde_json::from_slice(&recorded("tip.json")).expect("the recorded tip");
    let mut later = tip.clone();
    later[0]["block_time"] = serde_json::json!(tip[0]["block_time"].as_u64().expect("a time") + 1);
    let first = Stub::serve(from_fixtures);
    let second = Stub::serve(move |request: &Request| {
        if request.path == "/tip" {
            Reply::json(&later)
        } else {
            from_fixtures(request)
        }
    });
    let dir = tempfile::tempdir().expect("a temporary directory");
    let node = start(config(&dir, &first, &second)).await;

    until_asked(
        &first,
        &second,
        "both indexers asked for the clock again",
        |one, other| asked_for(one, "/tip") >= 2 && asked_for(other, "/tip") >= 2,
    )
    .await;
    assert!(node.is_starting(), "the node has no clock");
    assert!(node.node().watch_status().borrow().chain.is_none());
    node.shutdown().await;
}

// A token variable that is not set refuses the start, and the refusal
// names the key that names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_token_that_is_not_set_is_named() {
    set_tokens();
    let first = Stub::serve(from_fixtures);
    let second = Stub::serve(from_fixtures);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = config_with(
        &dir,
        &first,
        &second,
        "PUBSUB_TEST_INDEXER_TOKEN_NOBODY_SETS",
    );
    let refused = runtime::start(config)
        .await
        .err()
        .expect("the start is refused");
    assert!(
        matches!(
            refused,
            runtime::RuntimeError::TokenEnv("chain.indexer_token_env_secondary")
        ),
        "{refused}"
    );
    assert_eq!(refused.exit_code(), 2);
    assert!(!refused.to_string().contains("NOBODY_SETS"));
}
