//! The indexer-backed chain reader against a stub of the indexer.
//!
//! [`KoiosClient`] is run against an HTTP server on a loopback port, in
//! this process. The server answers in one of two ways: with the recorded
//! answers under `tests/fixtures/koios/`, one for each endpoint, or from a
//! scripted history that a [`MemoryChain`] holds as well, so that what the
//! client reads over HTTP can be compared with what the chain in memory
//! gives for the same blocks.
//!
//! The recorded answers were written from the interface's published
//! shapes, not recorded from an instance; `tests/fixtures/koios/README.md`
//! says what they hold.
#![cfg(feature = "indexer")]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use minicbor::data::Tag;
use minicbor::Encoder;
use proptest::prelude::*;
use pubsub_node::chain::koios::{check_base_url, KoiosTip, MAX_DATUM_LEN, MAX_TX_CBOR_LEN};
use pubsub_node::chain::{
    build_snapshot, encode_node, encode_parameters, encode_topic, Authority, BeaconSource,
    BlockRef, ChainError, ChainSource, ChainTx, CipRules, ClockAnchor, Credential, DatumPolicy,
    DeploymentConfig, Hash28, Hash32, KoiosClient, KoiosConfig, KoiosConfigError, KoiosGenesis,
    MemoryChain, MemoryOutput, MemoryTx, NetworkKind, NodeDatum, NodeEntryState, OutputRef,
    ParametersDatum, RegistryIndex, RegistryView, Slot, Token, TopicDatum, TopicEntryState,
    TxOutput, TxPosition,
};
use pubsub_node::cip::{registration, topic_id};
use pubsub_node::epoch::LedgerNonceSource;
use pubsub_node::{DeploymentId, Ed25519Signer, EpochIndex};
use serde_json::{json, Value};

// ---- the stub ---------------------------------------------------------------

/// One request as the stub received it.
#[derive(Clone, Debug)]
struct Request {
    method: String,
    /// The path below the stub's prefix, such as `/tip`.
    path: String,
    query: BTreeMap<String, String>,
    /// The headers, their names in lower case.
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    fn param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }
}

/// What the stub answers.
#[derive(Clone, Debug)]
struct Reply {
    status: u16,
    body: Vec<u8>,
    /// The length the answer states, if it is not the body's.
    stated_length: Option<usize>,
    location: Option<String>,
    /// The connection is closed with nothing written.
    silent: bool,
}

impl Reply {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            stated_length: None,
            location: None,
            silent: false,
        }
    }

    fn json(value: &Value) -> Self {
        Self::ok(serde_json::to_vec(value).expect("JSON"))
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::ok(*b"{\"message\":\"no\"}")
        }
    }

    /// No answer: the request is read and the connection closed.
    fn none() -> Self {
        Self {
            silent: true,
            ..Self::ok(Vec::new())
        }
    }
}

type Handler = Box<dyn FnMut(&Request) -> Reply + Send>;

/// The path every address of a stub begins with, as an instance's does.
const PREFIX: &str = "/api/v1";

/// An HTTP server on a loopback port that answers one request for each
/// connection, from a function, and keeps what it was asked.
struct Stub {
    address: SocketAddr,
    asked: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Stub {
    fn serve(mut handler: impl FnMut(&Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let address = listener.local_addr().expect("the port");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let asked = Arc::clone(&asked);
            let stop = Arc::clone(&stop);
            let mut handler: Handler = Box::new(move |request| handler(request));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(mut stream) = stream else { continue };
                    let Some(request) = read_request(&mut stream) else {
                        continue;
                    };
                    asked.lock().expect("the log").push(request.clone());
                    let reply = if request.path.is_empty() {
                        Reply::status(404)
                    } else {
                        handler(&request)
                    };
                    write_reply(&mut stream, &reply);
                }
            })
        };
        Self {
            address,
            asked,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://{}{PREFIX}", self.address)
    }

    /// A configuration for this stub: the test network, and waits short
    /// enough for a test.
    fn config(&self) -> KoiosConfig {
        let mut config = KoiosConfig::new(self.url(), MAGIC);
        config.timeout = Duration::from_secs(10);
        config.backoff = Duration::from_millis(1);
        config
    }

    fn client(&self) -> KoiosClient {
        KoiosClient::new(self.config()).expect("a client")
    }

    fn asked(&self) -> Vec<Request> {
        self.asked.lock().expect("the log").clone()
    }

    /// The requests for `path`, in order.
    fn asked_for(&self, path: &str) -> Vec<Request> {
        self.asked()
            .into_iter()
            .filter(|request| request.path == path)
            .collect()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the thread, which waits for a connection.
        drop(TcpStream::connect(self.address));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let mut received = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            break at;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8(received[..head_end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?;
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .map_or(Some(0), |length| length.parse().ok())?;
    let mut body = received[head_end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decoded(name), percent_decoded(value))
        })
        .collect();
    Some(Request {
        method,
        path: path.strip_prefix(PREFIX).unwrap_or("").to_owned(),
        query,
        headers,
        body,
    })
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match (bytes[at], escaped) {
            (_, Some(byte)) => {
                decoded.push(byte);
                at += 3;
            }
            (b'+', None) => {
                decoded.push(b' ');
                at += 1;
            }
            (byte, None) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(decoded).expect("a query in UTF-8")
}

fn write_reply(stream: &mut TcpStream, reply: &Reply) {
    if reply.silent {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    let location = reply
        .location
        .as_ref()
        .map(|location| format!("Location: {location}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {} Stub\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{location}\r\n",
        reply.status,
        reply.stated_length.unwrap_or(reply.body.len()),
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&reply.body);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

// ---- the recorded answers ----------------------------------------------------

/// The network the recorded answers are of.
const MAGIC: u32 = 2;

fn recorded(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/koios")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The recorded answer to a request. The list of transactions has one
/// page.
fn from_fixtures(request: &Request) -> Reply {
    let file = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/tip") => "tip.json",
        ("GET", "/genesis") => "genesis.json",
        ("GET", "/blocks") => "blocks.json",
        ("GET", "/epoch_params") => "epoch_params.json",
        ("POST", "/credential_txs") if request.param("offset") == Some("0") => {
            "credential_txs.json"
        }
        ("POST", "/credential_txs") => return Reply::ok(*b"[]"),
        ("POST", "/tx_info") => "tx_info.json",
        ("POST", "/tx_cbor") => "tx_cbor.json",
        _ => return Reply::status(404),
    };
    Reply::ok(recorded(file))
}

/// The recorded answers, with the answer to `path` replaced.
fn fixtures_but(path: &'static str, reply: Reply) -> impl FnMut(&Request) -> Reply + Send {
    move |request| {
        if request.path == path {
            reply.clone()
        } else {
            from_fixtures(request)
        }
    }
}

fn hex28(text: &str) -> Hash28 {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("28 bytes")
}

fn hex32(text: &str) -> Hash32 {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

// What the recorded answers hold.
const NODE_REGISTRY: &str = "99fb90792120e46545bf48e25ee7d522d057b65615e43de4425b3b8a";
const TOPIC_REGISTRY: &str = "82a497aa630b87e9026c0c939dbc154f1dfb12004e2d74b5c843b530";
const OPERATOR: &str = "ae2ec39cefb71c71bf70e8bbf87e7a1651b24f9d318668878f150146";
const POLICY: &str = "79d5a9cb2f3f9d826ffb815d6d29c65aa853e36e1d705f234b4f5850";
const FUNDING: &str = "b7b3ab64ebcef8a3d963abacd35e0393942d81afdca695652e58d26096229741";
const DATUM: &str = "d8799f581c9c59b1d87fbce3d90561d354f2142204c32a82514470c744836be4070aff";
const TX_A: &str = "c6b1252b450905692e015005d965422f698047f504040eb0397c487bc633b2ce";
const TX_B: &str = "9f04e1409827489338af3b5c670a19d8d0f14ea39e2403320a90c311847b56b3";
const TX_C: &str = "f2aaaaa92b5e9669f17220b965ca89a208c0f07eefdbfebbd7ea4bac3f6df70f";
const TIP_HASH: &str = "20f2e3aeac633283b050fd42a85ff6e7febc97762664270f5dabd3d09a4ac49a";
const BLOCK_HASH: &str = "6a32c598da4386f4c4abdb8472d0c5448e57fe79a02f50d757d7864acb230fde";
const NONCE: &str = "566b3105ce3e4700a4736db3c4c866f0f29449a37791a99bde373cd28bd88a9e";

fn recorded_tip() -> BlockRef {
    BlockRef {
        height: 3_000_012,
        slot: Slot(70_070_599),
        hash: hex32(TIP_HASH),
    }
}

/// The two transactions of the recorded answers that were applied in
/// full, as the reader is to give them when both registries are watched.
fn recorded_transactions() -> Vec<ChainTx> {
    let funding = hex32(FUNDING);
    vec![
        ChainTx {
            position: TxPosition {
                height: 3_000_004,
                tx_index: 2,
            },
            slot: Slot(70_070_400),
            tx_hash: hex32(TX_A),
            inputs: vec![OutputRef {
                tx_id: funding,
                index: 1,
            }],
            outputs: vec![TxOutput {
                index: 0,
                payment: hex28(NODE_REGISTRY),
                lovelace: 5_000_000,
                tokens: vec![Token {
                    policy: hex28(POLICY),
                    name: b"ENTRY".to_vec(),
                    quantity: 1,
                }],
                inline_datum: Some(hex::decode(DATUM).expect("hex")),
            }],
            required_signers: vec![hex28(OPERATOR)],
        },
        ChainTx {
            position: TxPosition {
                height: 3_000_007,
                tx_index: 0,
            },
            slot: Slot(70_070_466),
            tx_hash: hex32(TX_B),
            inputs: vec![
                OutputRef {
                    tx_id: hex32(TX_A),
                    index: 0,
                },
                OutputRef {
                    tx_id: funding,
                    index: 2,
                },
            ],
            outputs: vec![TxOutput {
                index: 0,
                payment: hex28(TOPIC_REGISTRY),
                lovelace: 2_000_000,
                tokens: Vec::new(),
                inline_datum: None,
            }],
            required_signers: Vec::new(),
        },
    ]
}

fn both_registries() -> [Hash28; 2] {
    [hex28(NODE_REGISTRY), hex28(TOPIC_REGISTRY)]
}

// ---- tip, block, genesis and the clock ----------------------------------------

#[test]
fn the_tip_is_read() {
    let stub = Stub::serve(from_fixtures);
    assert_eq!(stub.client().tip().expect("a tip"), recorded_tip());
}

#[test]
fn the_tip_is_read_under_the_name_its_height_had_before() {
    let stub = Stub::serve(fixtures_but(
        "/tip",
        Reply::ok(recorded("tip_before_1_3_2.json")),
    ));
    assert_eq!(stub.client().tip().expect("a tip"), recorded_tip());
}

#[test]
fn the_block_at_a_height_is_asked_for_by_its_height() {
    let stub = Stub::serve(from_fixtures);
    let block = stub.client().block_at(3_000_010).expect("a block");
    assert_eq!(
        block,
        BlockRef {
            height: 3_000_010,
            slot: Slot(70_070_533),
            hash: hex32(BLOCK_HASH),
        }
    );
    let asked = stub.asked_for("/blocks");
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].method, "GET");
    assert_eq!(asked[0].param("block_height"), Some("eq.3000010"));
    assert_eq!(asked[0].param("limit"), Some("1"));
}

#[test]
fn a_block_of_another_height_is_not_the_block_asked_for() {
    let stub = Stub::serve(from_fixtures);
    let error = stub
        .client()
        .block_at(3_000_011)
        .expect_err("another block");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

#[test]
fn a_height_without_a_block_is_unavailable() {
    let stub = Stub::serve(fixtures_but("/blocks", Reply::ok(*b"[]")));
    let error = stub.client().block_at(3_000_010).expect_err("no block");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
}

/// Height 0 is the chain before any block, as on every other source: it
/// is not asked for.
#[test]
fn the_chain_before_any_block_is_at_height_zero() {
    let stub = Stub::serve(from_fixtures);
    assert_eq!(
        stub.client().block_at(0).expect("height 0"),
        BlockRef {
            height: 0,
            slot: Slot(0),
            hash: [0; 32],
        }
    );
    assert!(stub.asked_for("/blocks").is_empty());
}

/// The tip states the ledger epoch it is in and its slot in it, under
/// either name of its height.
#[test]
fn the_tip_states_its_ledger_epoch() {
    for file in ["tip.json", "tip_before_1_3_2.json"] {
        let stub = Stub::serve(fixtures_but("/tip", Reply::ok(recorded(file))));
        assert_eq!(
            stub.client().ledger_tip().expect("a tip"),
            KoiosTip {
                block: recorded_tip(),
                unix_ms: 1_736_726_599_000,
                ledger_epoch: 811,
                slot_in_ledger_epoch: 199,
            },
            "{file}"
        );
    }
}

#[test]
fn a_tip_without_its_ledger_epoch_is_malformed() {
    for field in ["epoch_no", "epoch_slot"] {
        let tip = edited("tip.json", 0, |row| {
            row.as_object_mut().expect("a row").remove(field);
        });
        let stub = Stub::serve(fixtures_but("/tip", tip));
        let error = stub.client().tip().expect_err("no ledger epoch");
        assert!(
            matches!(error, ChainError::Malformed(_)),
            "{field}: {error}"
        );
    }
}

#[test]
fn the_genesis_is_read() {
    let stub = Stub::serve(from_fixtures);
    let genesis: KoiosGenesis = stub.client().genesis().expect("a genesis");
    assert_eq!(genesis.network_magic, 2);
    assert_eq!(genesis.system_start, 1_666_656_000);
    assert_eq!(genesis.slot_length_ms, NonZeroU64::new(1000).expect("1000"));
    assert_eq!(
        genesis.epoch_length,
        NonZeroU64::new(86_400).expect("86400")
    );
    assert_eq!(genesis.security_parameter, 432);
    assert_eq!(genesis.active_slot_coefficient.numerator(), 5);
    assert_eq!(genesis.active_slot_coefficient.denominator().get(), 100);
}

#[test]
fn the_clock_is_anchored_at_the_tip_with_the_genesis_slot_length() {
    let stub = Stub::serve(from_fixtures);
    let anchor = stub.client().clock_anchor().expect("an anchor");
    assert_eq!(
        anchor,
        ClockAnchor {
            slot: Slot(70_070_599),
            unix_ms: 1_736_726_599_000,
            slot_length_ms: 1000,
        }
    );
}

/// The slot length is the genesis's: a network with slots of a fifth of a
/// second, and one with slots of twenty seconds.
#[test]
fn the_clock_takes_its_slot_length_from_the_genesis() {
    for (stated, ms) in [("0.2", 200), ("20", 20_000)] {
        let genesis = edited("genesis.json", 0, |row| row["slotlength"] = json!(stated));
        let stub = Stub::serve(fixtures_but("/genesis", genesis));
        let anchor = stub.client().clock_anchor().expect("an anchor");
        assert_eq!(
            anchor,
            ClockAnchor {
                slot: Slot(70_070_599),
                unix_ms: 1_736_726_599_000,
                slot_length_ms: ms,
            },
            "a slot of {stated} s"
        );
    }
}

#[test]
fn the_network_is_the_configured_one() {
    let stub = Stub::serve(from_fixtures);
    assert_eq!(
        stub.client().network(),
        NetworkKind::Cardano { magic: MAGIC }
    );
    assert!(stub.asked().is_empty(), "naming the network asks nothing");
}

#[test]
fn the_genesis_is_asked_for_once_by_a_client_and_its_clones() {
    let stub = Stub::serve(from_fixtures);
    let mut client = stub.client();
    let mut clone = client.clone();
    client.tip().expect("a tip");
    clone.tip().expect("a tip");
    client.clock_anchor().expect("an anchor");
    assert_eq!(stub.asked_for("/genesis").len(), 1);
    assert_eq!(stub.asked_for("/tip").len(), 3);
}

#[test]
fn an_instance_of_another_network_is_refused_before_anything_is_read() {
    let other = json!([{
        "networkmagic": "1", "systemstart": 1_654_041_600, "slotlength": "1",
        "epochlength": "432000", "securityparam": "2160", "activeslotcoeff": "0.05",
    }]);
    let stub = Stub::serve(fixtures_but("/genesis", Reply::json(&other)));
    let mut client = stub.client();
    let nodes = [hex28(NODE_REGISTRY)];
    let errors = [
        client.tip().expect_err("another network"),
        client.block_at(3_000_010).expect_err("another network"),
        client.clock_anchor().expect_err("another network"),
        client
            .transactions(&nodes, 0, 1)
            .expect_err("another network"),
        client.ledger_epoch_nonce(811).expect_err("another network"),
    ];
    for error in errors {
        assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    }
    let asked: BTreeSet<String> = stub.asked().into_iter().map(|r| r.path).collect();
    assert_eq!(asked, BTreeSet::from(["/genesis".to_owned()]));
}

// ---- transactions --------------------------------------------------------------

#[test]
fn the_recorded_transactions_are_read() {
    let stub = Stub::serve(from_fixtures);
    let read = stub
        .client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    assert_eq!(read, recorded_transactions());
}

#[test]
fn an_inline_datum_is_given_as_its_bytes() {
    let stub = Stub::serve(from_fixtures);
    let read = stub
        .client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    assert_eq!(
        read[0].outputs[0].inline_datum,
        Some(hex::decode(DATUM).expect("hex"))
    );
    // The second transaction's output states `null` for its datum.
    assert_eq!(read[1].outputs[0].inline_datum, None);
}

#[test]
fn the_required_signers_are_those_of_the_transaction_body() {
    let stub = Stub::serve(from_fixtures);
    let read = stub
        .client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    assert_eq!(read[0].required_signers, vec![hex28(OPERATOR)]);
    assert_eq!(read[1].required_signers, Vec::<Hash28>::new());
}

/// The second recorded transaction has a collateral input and a reference
/// input, and the answer that describes it lists them. Neither is among
/// the inputs the reader gives.
#[test]
fn collateral_and_reference_inputs_are_not_inputs() {
    let stub = Stub::serve(from_fixtures);
    let read = stub
        .client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    let funding = hex32(FUNDING);
    let indices: Vec<u32> = read[1]
        .inputs
        .iter()
        .filter(|input| input.tx_id == funding)
        .map(|input| input.index)
        .collect();
    assert_eq!(
        indices,
        vec![2],
        "inputs 3 and 4 are collateral and reference"
    );
}

/// The third recorded transaction is listed at the node registry, pays it
/// an output with a datum, and failed its scripts.
#[test]
fn a_transaction_whose_scripts_failed_is_left_out() {
    let stub = Stub::serve(from_fixtures);
    let read = stub
        .client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    let failed = hex32(TX_C);
    assert!(read.iter().all(|tx| tx.tx_hash != failed));
    let listed = String::from_utf8(recorded("credential_txs.json")).expect("text");
    assert!(listed.contains(TX_C), "the stub does list it");
}

#[test]
fn only_outputs_at_a_watched_credential_are_given() {
    let stub = Stub::serve(from_fixtures);
    let read = stub
        .client()
        .transactions(&[hex28(TOPIC_REGISTRY)], 3_000_000, 3_000_010)
        .expect("the transactions");
    let mut expected = recorded_transactions();
    expected[0].outputs.clear();
    assert_eq!(read, expected);
}

#[test]
fn the_transactions_are_asked_for_as_the_interface_takes_them() {
    let stub = Stub::serve(from_fixtures);
    stub.client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");

    let listed = stub.asked_for("/credential_txs");
    assert_eq!(listed.len(), 2, "a page, and the empty page that ends them");
    assert_eq!(listed[0].method, "POST");
    let mut credentials = [NODE_REGISTRY, TOPIC_REGISTRY];
    credentials.sort_unstable();
    assert_eq!(
        listed[0].json(),
        json!({ "_payment_credentials": credentials, "_after_block_height": 3_000_000 })
    );
    assert_eq!(listed[0].param("block_height"), Some("lte.3000010"));
    assert_eq!(
        listed[0].param("order"),
        Some("block_height.asc,tx_hash.asc")
    );
    assert_eq!(listed[0].param("limit"), Some("1000"));
    assert_eq!(listed[1].param("offset"), Some("3"));

    let mut hashes = [TX_A, TX_B, TX_C];
    hashes.sort_unstable();
    // Nothing of a transaction's inputs is read from this answer, so
    // they are not asked for, and of the row only what is read is.
    let info = stub.asked_for("/tx_info");
    assert_eq!(info.len(), 1);
    assert_eq!(
        info[0].json(),
        json!({
            "_tx_hashes": hashes, "_inputs": false, "_metadata": false, "_assets": true,
            "_withdrawals": false, "_certs": false, "_scripts": true, "_bytecode": false,
            "_governance": false,
        })
    );
    assert_eq!(
        info[0].param("select"),
        Some("tx_hash,block_height,absolute_slot,tx_block_index,outputs")
    );
    let raw = stub.asked_for("/tx_cbor");
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].json(), json!({ "_tx_hashes": hashes }));
}

#[test]
fn a_range_above_the_tip_is_refused() {
    let stub = Stub::serve(from_fixtures);
    let error = stub
        .client()
        .transactions(&both_registries(), 3_000_000, 3_000_013)
        .expect_err("above the tip");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    assert!(stub.asked_for("/credential_txs").is_empty());
}

#[test]
fn an_empty_range_or_nothing_watched_asks_for_no_transactions() {
    let stub = Stub::serve(from_fixtures);
    let mut client = stub.client();
    assert!(client
        .transactions(&both_registries(), 3_000_010, 3_000_010)
        .expect("an empty range")
        .is_empty());
    assert!(client
        .transactions(&[], 0, 3_000_010)
        .expect("nothing watched")
        .is_empty());
    assert!(stub.asked_for("/credential_txs").is_empty());
}

/// Replaces one field of one row of a recorded answer.
fn edited(file: &str, row: usize, edit: impl FnOnce(&mut Value)) -> Reply {
    let mut answer: Value = serde_json::from_slice(&recorded(file)).expect("JSON");
    edit(&mut answer[row]);
    Reply::json(&answer)
}

fn read_recorded(stub: &Stub) -> Result<Vec<ChainTx>, ChainError> {
    stub.client()
        .transactions(&both_registries(), 3_000_000, 3_000_010)
}

#[test]
fn an_inline_datum_over_the_limit_is_given_as_no_datum() {
    let at = "00".repeat(MAX_DATUM_LEN);
    let stub = Stub::serve(fixtures_but(
        "/tx_info",
        edited("tx_info.json", 0, |row| {
            row["outputs"][0]["inline_datum"]["bytes"] = json!(at);
        }),
    ));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(
        read[0].outputs[0].inline_datum,
        Some(vec![0; MAX_DATUM_LEN])
    );

    let over = "00".repeat(MAX_DATUM_LEN + 1);
    let stub = Stub::serve(fixtures_but(
        "/tx_info",
        edited("tx_info.json", 0, |row| {
            row["outputs"][0]["inline_datum"]["bytes"] = json!(over);
        }),
    ));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(read[0].outputs[0].inline_datum, None);
    assert_eq!(read[0].outputs[0].lovelace, 5_000_000, "the output stays");
}

/// The datums and token names kept of one transaction are at most the
/// greatest length of a transaction: its outputs are in its own bytes.
#[test]
fn what_is_kept_of_one_transaction_is_bounded_by_its_greatest_length() {
    let outputs_of = |count: usize| {
        edited("tx_info.json", 0, move |row| {
            let first = row["outputs"][0].clone();
            let outputs: Vec<Value> = (0..count)
                .map(|index| {
                    let mut output = first.clone();
                    output["tx_index"] = json!(index);
                    output["inline_datum"]["bytes"] = json!("00".repeat(MAX_DATUM_LEN));
                    output
                })
                .collect();
            row["outputs"] = Value::Array(outputs);
        })
    };
    let within = MAX_TX_CBOR_LEN / (MAX_DATUM_LEN + 32);
    let stub = Stub::serve(fixtures_but("/tx_info", outputs_of(within)));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(read[0].outputs.len(), within);

    let over = MAX_TX_CBOR_LEN / MAX_DATUM_LEN + 1;
    let stub = Stub::serve(fixtures_but("/tx_info", outputs_of(over)));
    let error = read_recorded(&stub).expect_err("more than a transaction holds");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// The outputs and tokens kept of one transaction are bounded by its
/// greatest length as well, and not only their datums and names: an
/// output takes at least the 29 bytes of its address and one of its value
/// in the transaction, a token at least its name and two bytes more.
#[test]
fn the_outputs_and_tokens_kept_of_one_transaction_are_bounded_by_its_greatest_length() {
    let with = |outputs: usize, tokens: usize| {
        edited("tx_info.json", 0, move |row| {
            let mut first = row["outputs"][0].clone();
            first["inline_datum"] = Value::Null;
            let asset = first["asset_list"][0].clone();
            first["asset_list"] = Value::Array(
                (0..tokens)
                    .map(|index| {
                        let mut asset = asset.clone();
                        asset["asset_name"] = json!(format!("{index:064x}"));
                        asset
                    })
                    .collect(),
            );
            row["outputs"] = Value::Array(
                (0..outputs)
                    .map(|index| {
                        let mut output = first.clone();
                        output["tx_index"] = json!(index);
                        output
                    })
                    .collect(),
            );
        })
    };

    // Outputs with neither a datum nor a token.
    let within = MAX_TX_CBOR_LEN / 64;
    let stub = Stub::serve(fixtures_but("/tx_info", with(within, 0)));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(read[0].outputs.len(), within);
    let over = MAX_TX_CBOR_LEN / 30 + 1;
    let stub = Stub::serve(fixtures_but("/tx_info", with(over, 0)));
    let error = read_recorded(&stub).expect_err("more outputs than a transaction holds");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");

    // Tokens of 32-byte names in one output.
    let within = MAX_TX_CBOR_LEN / 64;
    let stub = Stub::serve(fixtures_but("/tx_info", with(1, within)));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(read[0].outputs[0].tokens.len(), within);
    let over = MAX_TX_CBOR_LEN / 34 + 1;
    let stub = Stub::serve(fixtures_but("/tx_info", with(1, over)));
    let error = read_recorded(&stub).expect_err("more tokens than a transaction holds");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// A token's name is at most 32 bytes, the ledger's limit, or no name.
#[test]
fn a_token_name_is_read_up_to_its_length_on_the_ledger() {
    let stub = Stub::serve(fixtures_but(
        "/tx_info",
        edited("tx_info.json", 0, |row| {
            row["outputs"][0]["asset_list"][0]["asset_name"] = json!("ab".repeat(32));
        }),
    ));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(read[0].outputs[0].tokens[0].name, vec![0xab; 32]);

    let stub = Stub::serve(fixtures_but(
        "/tx_info",
        edited("tx_info.json", 0, |row| {
            row["outputs"][0]["asset_list"][0]["asset_name"] = Value::Null;
        }),
    ));
    let read = read_recorded(&stub).expect("the transactions");
    assert_eq!(read[0].outputs[0].tokens[0].name, Vec::<u8>::new());
}

#[test]
fn content_that_is_not_as_the_interface_states_it_is_malformed() {
    type Edit = fn(&mut Value);
    let cases: [(&str, &str, usize, Edit); 16] = [
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["payment_addr"]["cred"] = json!("99fb");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["value"] = json!("-5");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["value"] = json!(5.5);
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["inline_datum"]["bytes"] = json!("d8799fzz");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]
                .as_object_mut()
                .expect("an output")
                .remove("inline_datum");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]
                .as_object_mut()
                .expect("an output")
                .remove("asset_list");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["asset_list"][0]["asset_name"] = json!("ab".repeat(33));
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["asset_list"][0]["quantity"] = json!("18446744073709551616");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["tx_index"] = json!(4_294_967_296_u64);
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["tx_block_index"] = json!(4_294_967_296_u64);
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row.as_object_mut().expect("a row").remove("outputs");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["asset_list"][0]["asset_name"] = json!("zz");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["payment_addr"]
                .as_object_mut()
                .expect("an address")
                .remove("cred");
        }),
        ("/tx_info", "tx_info.json", 0, |row| {
            row["outputs"][0]["asset_list"][0]
                .as_object_mut()
                .expect("an asset")
                .remove("asset_name");
        }),
        ("/tx_cbor", "tx_cbor.json", 1, |row| {
            row["cbor"] = json!("84a0a0f5f6");
        }),
        ("/tx_cbor", "tx_cbor.json", 1, |row| {
            row["cbor"] = json!("84a0a0f5zz");
        }),
    ];
    for (number, (path, file, row, edit)) in cases.into_iter().enumerate() {
        let stub = Stub::serve(fixtures_but(path, edited(file, row, edit)));
        let error = read_recorded(&stub).expect_err("malformed content");
        assert!(
            matches!(error, ChainError::Malformed(_)),
            "case {number}: {error}"
        );
    }
}

/// The CBOR of one transaction under the identifier of another is not the
/// content of the transaction asked for.
#[test]
fn a_transaction_given_for_another_is_malformed() {
    let stub = Stub::serve(|request: &Request| {
        if request.path != "/tx_cbor" {
            return from_fixtures(request);
        }
        let mut answer: Value = serde_json::from_slice(&recorded("tx_cbor.json")).expect("JSON");
        let first = answer[0]["cbor"].clone();
        answer[0]["cbor"] = answer[1]["cbor"].clone();
        answer[1]["cbor"] = first;
        Reply::json(&answer)
    });
    let error = read_recorded(&stub).expect_err("swapped content");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// Between the list and the content the chain can change. What does not
/// fit together is not an answer, and asking again may give one.
#[test]
fn content_that_does_not_fit_the_list_is_unavailable() {
    let drop_row = |file: &'static str| {
        let mut answer: Value = serde_json::from_slice(&recorded(file)).expect("JSON");
        answer.as_array_mut().expect("rows").remove(1);
        Reply::json(&answer)
    };
    let replies = [
        ("/tx_info", drop_row("tx_info.json")),
        ("/tx_cbor", drop_row("tx_cbor.json")),
        (
            "/tx_info",
            edited("tx_info.json", 0, |row| {
                row["block_height"] = json!(3_000_005);
            }),
        ),
    ];
    for (path, reply) in replies {
        let stub = Stub::serve(fixtures_but(path, reply));
        let error = read_recorded(&stub).expect_err("content that does not fit");
        assert!(
            matches!(error, ChainError::Unavailable(_)),
            "{path}: {error}"
        );
    }
}

/// A transaction listed at two heights is a chain that changed while its
/// pages were read, whichever of the two the content then agrees with.
#[test]
fn a_transaction_listed_at_two_heights_is_unavailable() {
    // Below the first listing, then above it, each in the order of height.
    for (other, at) in [(3_000_002_u64, 0), (3_000_008, 2)] {
        let mut answer: Value =
            serde_json::from_slice(&recorded("credential_txs.json")).expect("JSON");
        let rows = answer.as_array_mut().expect("rows");
        let mut again = rows[0].clone();
        again["block_height"] = json!(other);
        rows.insert(at, again);
        let listed = Reply::json(&answer);
        let stub = Stub::serve(move |request: &Request| {
            if request.path == "/credential_txs" && request.param("offset") == Some("0") {
                listed.clone()
            } else {
                from_fixtures(request)
            }
        });
        let error = read_recorded(&stub).expect_err("one transaction at two heights");
        assert!(
            matches!(error, ChainError::Unavailable(_)),
            "at {other}: {error}"
        );
    }
}

/// An instance that gives more rows than a page was asked to hold is not
/// taken at its word.
#[test]
fn a_page_with_more_rows_than_asked_for_is_malformed() {
    let stub = Stub::serve(from_fixtures);
    let mut config = stub.config();
    config.page_size = 3;
    let read = KoiosClient::new(config)
        .expect("a client")
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("three rows in a page of three");
    assert_eq!(read, recorded_transactions());

    let mut config = stub.config();
    config.page_size = 2;
    let error = KoiosClient::new(config)
        .expect("a client")
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect_err("three rows in a page of two");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// A transaction that was listed and is then in neither answer.
#[test]
fn a_listed_transaction_that_neither_answer_holds_is_unavailable() {
    let without_second = |file: &str| {
        let mut answer: Value = serde_json::from_slice(&recorded(file)).expect("JSON");
        answer.as_array_mut().expect("rows").remove(1);
        Reply::json(&answer)
    };
    let info = without_second("tx_info.json");
    let raw = without_second("tx_cbor.json");
    let stub = Stub::serve(move |request: &Request| match request.path.as_str() {
        "/tx_info" => info.clone(),
        "/tx_cbor" => raw.clone(),
        _ => from_fixtures(request),
    });
    let error = read_recorded(&stub).expect_err("a transaction is missing");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
}

#[test]
fn a_transaction_that_was_not_asked_for_or_is_given_twice_is_malformed() {
    let twice = |file: &'static str| {
        let mut answer: Value = serde_json::from_slice(&recorded(file)).expect("JSON");
        let row = answer[0].clone();
        answer.as_array_mut().expect("rows").push(row);
        Reply::json(&answer)
    };
    // With only the first transaction listed, the other two were not asked
    // for.
    let one_listed = |request: &Request| {
        if request.path == "/credential_txs" && request.param("offset") == Some("0") {
            let mut answer: Value =
                serde_json::from_slice(&recorded("credential_txs.json")).expect("JSON");
            answer.as_array_mut().expect("rows").truncate(1);
            Reply::json(&answer)
        } else {
            from_fixtures(request)
        }
    };
    // The same, with one of the two answers holding the listed one alone:
    // the other answer has the two that were not asked for.
    let only_first = |file: &str| {
        let mut answer: Value = serde_json::from_slice(&recorded(file)).expect("JSON");
        answer.as_array_mut().expect("rows").truncate(1);
        Reply::json(&answer)
    };
    let one_listed_but = |path: &'static str, reply: Reply| {
        move |request: &Request| {
            if request.path == path {
                reply.clone()
            } else {
                one_listed(request)
            }
        }
    };
    let stubs = [
        Stub::serve(fixtures_but("/tx_info", twice("tx_info.json"))),
        Stub::serve(fixtures_but("/tx_cbor", twice("tx_cbor.json"))),
        Stub::serve(one_listed),
        Stub::serve(one_listed_but("/tx_info", only_first("tx_info.json"))),
        Stub::serve(one_listed_but("/tx_cbor", only_first("tx_cbor.json"))),
    ];
    for stub in stubs {
        let error = read_recorded(&stub).expect_err("rows that were not asked for");
        assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    }
}

/// Two transactions cannot stand at one place of a block. The second
/// recorded transaction is here listed and described at the first's
/// height and index.
#[test]
fn two_transactions_at_one_place_of_the_chain_are_malformed() {
    let listed = edited("credential_txs.json", 1, |row| {
        row["block_height"] = json!(3_000_004);
    });
    let at_one_place = |index: u64| {
        let info = edited("tx_info.json", 1, |row| {
            row["block_height"] = json!(3_000_004);
            row["tx_block_index"] = json!(index);
        });
        let listed = listed.clone();
        Stub::serve(move |request: &Request| match request.path.as_str() {
            "/credential_txs" if request.param("offset") == Some("0") => listed.clone(),
            "/tx_info" => info.clone(),
            _ => from_fixtures(request),
        })
    };
    // The control: in the same block at another index, both are read.
    let read = read_recorded(&at_one_place(3)).expect("two places in one block");
    let places: Vec<(u64, u32)> = read
        .iter()
        .map(|tx| (tx.position.height, tx.position.tx_index))
        .collect();
    assert_eq!(places, vec![(3_000_004, 2), (3_000_004, 3)]);

    let error = read_recorded(&at_one_place(2)).expect_err("one place twice");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

// ---- the ledger nonce ------------------------------------------------------------

#[test]
fn the_ledger_epoch_nonce_is_read() {
    let stub = Stub::serve(from_fixtures);
    let nonce = stub.client().ledger_epoch_nonce(811).expect("an answer");
    assert_eq!(nonce, Some(hex32(NONCE)));
    let asked = stub.asked_for("/epoch_params");
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].param("_epoch_no"), Some("811"));
}

#[test]
fn a_ledger_epoch_that_has_not_begun_has_no_nonce() {
    let stub = Stub::serve(fixtures_but(
        "/epoch_params",
        Reply::ok(recorded("epoch_params_not_begun.json")),
    ));
    assert_eq!(
        stub.client().ledger_epoch_nonce(812).expect("an answer"),
        None
    );

    let stub = Stub::serve(fixtures_but(
        "/epoch_params",
        edited("epoch_params.json", 0, |row| row["nonce"] = Value::Null),
    ));
    assert_eq!(
        stub.client().ledger_epoch_nonce(811).expect("an answer"),
        None
    );
}

#[test]
fn the_nonce_of_another_ledger_epoch_is_not_an_answer() {
    let stub = Stub::serve(from_fixtures);
    let error = stub
        .client()
        .ledger_epoch_nonce(812)
        .expect_err("the row is of 811");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");

    let short = edited("epoch_params.json", 0, |row| row["nonce"] = json!("566b"));
    let stub = Stub::serve(fixtures_but("/epoch_params", short));
    let error = stub
        .client()
        .ledger_epoch_nonce(811)
        .expect_err("four digits");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// A row without the field is not a ledger epoch that has not begun: that
/// is a row whose nonce is `null`. Read as one, an interface that names
/// the field otherwise would hold the beacon back for good and say
/// nothing.
#[test]
fn a_row_without_the_nonce_field_is_malformed() {
    let without = edited("epoch_params.json", 0, |row| {
        row.as_object_mut().expect("a row").remove("nonce");
    });
    let stub = Stub::serve(fixtures_but("/epoch_params", without));
    let error = stub
        .client()
        .ledger_epoch_nonce(811)
        .expect_err("no nonce field");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

// ---- answers that are no answers ---------------------------------------------------

#[test]
fn an_answer_that_is_not_the_stated_shape_is_malformed() {
    let bodies: [&[u8]; 6] = [
        b"<html>busy</html>",
        b"",
        b"{\"hash\":\"00\"}",
        b"[]",
        b"[{\"hash\":5}]",
        b"[{\"abs_slot\":1,\"block_height\":1,\"block_time\":1}]",
    ];
    for body in bodies {
        let stub = Stub::serve(fixtures_but("/tip", Reply::ok(body)));
        let error = stub.client().tip().expect_err("no tip");
        assert!(matches!(error, ChainError::Malformed(_)), "{error}");
        assert_eq!(stub.asked_for("/tip").len(), 1, "not asked again");
    }
}

#[test]
fn two_tips_are_no_tip() {
    let mut rows: Value = serde_json::from_slice(&recorded("tip.json")).expect("JSON");
    let row = rows[0].clone();
    rows.as_array_mut().expect("rows").push(row);
    let stub = Stub::serve(fixtures_but("/tip", Reply::json(&rows)));
    let error = stub.client().tip().expect_err("two tips");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// The recorded tip, followed by spaces up to `length` bytes: still the
/// same JSON.
fn padded_tip(length: usize) -> Reply {
    let mut body = recorded("tip.json");
    assert!(body.len() <= length);
    body.resize(length, b' ');
    Reply::ok(body)
}

#[test]
fn an_answer_is_read_up_to_the_limit_and_not_beyond() {
    const LIMIT: usize = 2048;
    let at = Stub::serve(fixtures_but("/tip", padded_tip(LIMIT)));
    let mut config = at.config();
    config.max_body_bytes = LIMIT as u64;
    let mut client = KoiosClient::new(config).expect("a client");
    assert_eq!(client.tip().expect("a tip"), recorded_tip());

    let over = Stub::serve(fixtures_but("/tip", padded_tip(LIMIT + 1)));
    let mut config = over.config();
    config.max_body_bytes = LIMIT as u64;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client.tip().expect_err("one byte too many");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    assert_eq!(over.asked_for("/tip").len(), 1, "not asked again");
}

/// An answer longer than the limit is given up at the limit. This one
/// states a gibibyte and ends after four kibibytes: read to its end it
/// would be an answer cut short, which is asked for again.
#[test]
fn an_answer_over_the_limit_is_not_read_to_its_end() {
    const LIMIT: usize = 2048;
    let mut reply = padded_tip(2 * LIMIT);
    reply.stated_length = Some(1 << 30);
    let stub = Stub::serve(fixtures_but("/tip", reply));
    let mut config = stub.config();
    config.max_body_bytes = LIMIT as u64;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client.tip().expect_err("too long");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    assert_eq!(stub.asked_for("/tip").len(), 1, "not asked again");
}

/// An answer that states a length it does not have is cut short, and is
/// asked for again as often as the configuration says.
#[test]
fn an_answer_cut_short_is_asked_for_again_and_then_unavailable() {
    let mut reply = Reply::ok(recorded("tip.json"));
    reply.stated_length = Some(reply.body.len() + 100);
    let stub = Stub::serve(fixtures_but("/tip", reply));
    let mut config = stub.config();
    config.attempts = 3;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client.tip().expect_err("a short answer");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    assert_eq!(stub.asked_for("/tip").len(), 3);
}

/// An answer cut short once is read at the next attempt.
#[test]
fn an_answer_cut_short_once_is_read_when_asked_for_again() {
    let mut short = Reply::ok(recorded("tip.json"));
    short.stated_length = Some(short.body.len() + 100);
    let mut first = true;
    let stub = Stub::serve(move |request: &Request| {
        if request.path == "/tip" && std::mem::take(&mut first) {
            short.clone()
        } else {
            from_fixtures(request)
        }
    });
    assert_eq!(stub.client().tip().expect("a tip"), recorded_tip());
    assert_eq!(stub.asked_for("/tip").len(), 2);
}

/// A request that gets no answer at all, the connection closed, is made
/// again as often as the configuration says.
#[test]
fn a_request_without_an_answer_is_made_again_and_then_unavailable() {
    let stub = Stub::serve(fixtures_but("/tip", Reply::none()));
    let mut config = stub.config();
    config.attempts = 3;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client.tip().expect_err("no answer");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    assert_eq!(stub.asked_for("/tip").len(), 3);

    let mut silent = 2;
    let stub = Stub::serve(move |request: &Request| {
        if request.path == "/tip" && silent > 0 {
            silent -= 1;
            Reply::none()
        } else {
            from_fixtures(request)
        }
    });
    assert_eq!(stub.client().tip().expect("a tip"), recorded_tip());
    assert_eq!(stub.asked_for("/tip").len(), 3);
}

/// An instance that takes a connection and never answers does not hold
/// the reader: the request ends when its time is up.
#[test]
fn a_request_ends_when_its_time_is_up() {
    // The system takes the connection for a listener that never accepts
    // it, so the request is sent and nothing ever comes back.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let address = listener.local_addr().expect("the port");
    let mut config = KoiosConfig::new(format!("http://{address}"), MAGIC);
    config.timeout = Duration::from_millis(300);
    config.attempts = 1;
    let mut client = KoiosClient::new(config).expect("a client");
    let (answered, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = answered.send(client.tip());
    });
    // The wait is no measure of the request's time: it only ends the
    // test if the request never does.
    let error = answer
        .recv_timeout(Duration::from_secs(60))
        .expect("the request ended")
        .expect_err("no answer");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    drop(listener);
}

#[test]
fn a_status_that_says_to_try_later_is_tried_again() {
    for status in [429, 500, 503] {
        let mut failures = 2;
        let stub = Stub::serve(move |request: &Request| {
            if request.path == "/tip" && failures > 0 {
                failures -= 1;
                Reply::status(status)
            } else {
                from_fixtures(request)
            }
        });
        assert_eq!(stub.client().tip().expect("a tip"), recorded_tip());
        assert_eq!(stub.asked_for("/tip").len(), 3, "status {status}");
    }
}

#[test]
fn a_source_that_keeps_failing_is_unavailable_after_the_attempts() {
    let stub = Stub::serve(fixtures_but("/tip", Reply::status(503)));
    let mut config = stub.config();
    config.attempts = 4;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client.tip().expect_err("no tip");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    assert_eq!(stub.asked_for("/tip").len(), 4);
}

#[test]
fn a_refusal_is_unavailable_and_is_not_asked_again() {
    for status in [400, 401, 403, 404] {
        let stub = Stub::serve(fixtures_but("/tip", Reply::status(status)));
        let error = stub.client().tip().expect_err("refused");
        assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
        assert_eq!(stub.asked_for("/tip").len(), 1, "status {status}");
    }
}

#[test]
fn a_redirect_is_not_followed() {
    let elsewhere = Stub::serve(from_fixtures);
    let mut reply = Reply::status(307);
    reply.location = Some(format!("{}/tip", elsewhere.url()));
    let stub = Stub::serve(fixtures_but("/tip", reply));
    let error = stub.client().tip().expect_err("a redirect");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    assert!(elsewhere.asked().is_empty(), "nothing is sent elsewhere");
}

#[test]
fn a_source_that_cannot_be_reached_is_unavailable() {
    // A port that was bound and is closed again.
    let address = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        listener.local_addr().expect("the port")
    };
    let mut config = KoiosConfig::new(format!("http://{address}"), MAGIC);
    config.attempts = 2;
    config.backoff = Duration::from_millis(1);
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client.tip().expect_err("nothing listens");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
}

// ---- the address and the token ---------------------------------------------------

#[test]
fn a_client_is_made_only_for_an_address_the_policy_allows() {
    let refused = |address: &str| KoiosClient::new(KoiosConfig::new(address, MAGIC)).err();
    assert_eq!(refused("https://indexer.example/api/v1"), None);
    assert_eq!(refused("http://127.0.0.1:8080"), None);
    assert_eq!(refused("http://[::1]:8080/api/v1"), None);
    assert_eq!(
        refused("http://indexer.example/api/v1"),
        Some(KoiosConfigError::NotLoopback)
    );
    assert_eq!(
        refused("http://localhost:8080"),
        Some(KoiosConfigError::NotLoopback)
    );
    assert_eq!(
        refused("http://192.168.1.10:8080"),
        Some(KoiosConfigError::NotLoopback)
    );
    assert_eq!(
        refused("ftp://indexer.example"),
        Some(KoiosConfigError::Scheme)
    );
    assert!(matches!(
        refused("https://user:secret@indexer.example"),
        Some(KoiosConfigError::Form(_))
    ));
    assert_eq!(
        check_base_url("https://indexer.example/api/v1/"),
        Ok("https://indexer.example/api/v1".to_owned())
    );
}

#[test]
fn the_token_is_sent_with_every_request_as_a_bearer_token() {
    let stub = Stub::serve(from_fixtures);
    let mut config = stub.config();
    config.bearer_token = Some("eyJhbGciOi.token-for-the-test".to_owned());
    let mut client = KoiosClient::new(config).expect("a client");
    client.tip().expect("a tip");
    client.block_at(3_000_010).expect("a block");
    client
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    client.ledger_epoch_nonce(811).expect("a nonce");

    let asked = stub.asked();
    let paths: BTreeSet<&str> = asked.iter().map(|request| request.path.as_str()).collect();
    assert_eq!(paths.len(), 7, "every endpoint was asked: {paths:?}");
    for request in &asked {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer eyJhbGciOi.token-for-the-test"),
            "{}",
            request.path
        );
    }
}

#[test]
fn without_a_token_no_authorisation_is_sent() {
    let stub = Stub::serve(from_fixtures);
    let mut client = stub.client();
    client.tip().expect("a tip");
    client
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect("the transactions");
    let asked = stub.asked();
    assert!(!asked.is_empty());
    assert!(asked
        .iter()
        .all(|request| !request.headers.contains_key("authorization")));
}

#[test]
fn a_token_that_a_header_cannot_carry_is_refused() {
    for token in ["", "two words", "line\r\nX-Other: 1", "caf\u{e9}"] {
        let mut config = KoiosConfig::new("https://indexer.example", MAGIC);
        config.bearer_token = Some(token.to_owned());
        assert_eq!(
            KoiosClient::new(config).err(),
            Some(KoiosConfigError::Token),
            "{token:?}"
        );
    }
}

#[test]
fn a_limit_of_zero_is_refused() {
    type Set = fn(&mut KoiosConfig);
    let cases: [(&str, Set); 7] = [
        ("timeout", |config| config.timeout = Duration::ZERO),
        ("page_size", |config| config.page_size = 0),
        ("tx_batch", |config| config.tx_batch = 0),
        ("max_body_bytes", |config| config.max_body_bytes = 0),
        ("max_range_txs", |config| config.max_range_txs = 0),
        ("max_range_bytes", |config| config.max_range_bytes = 0),
        ("attempts", |config| config.attempts = 0),
    ];
    for (name, set) in cases {
        let mut config = KoiosConfig::new("https://indexer.example", MAGIC);
        set(&mut config);
        assert_eq!(
            KoiosClient::new(config).err(),
            Some(KoiosConfigError::Limit(name))
        );
    }
}

// ---- a scripted history, served by the stub and held in memory ---------------------

type Blake2b256 = Blake2b<U32>;

/// A transaction of a scripted history: its content, and the bytes an
/// indexer would give for it.
#[derive(Clone, Debug)]
struct Scripted {
    hash: Hash32,
    cbor: Vec<u8>,
    inputs: Vec<OutputRef>,
    outputs: Vec<MemoryOutput>,
    signers: Vec<Hash28>,
    /// Whether the transaction's scripts passed.
    valid: bool,
}

impl Scripted {
    /// A transaction with this content. Its identifier is the hash of its
    /// body, as a ledger's is; `serial` goes into the body as the fee, so
    /// that two transactions with the same content differ.
    fn new(
        serial: u64,
        inputs: Vec<OutputRef>,
        outputs: Vec<MemoryOutput>,
        signers: Vec<Hash28>,
        valid: bool,
    ) -> Self {
        Self::written(serial, inputs, outputs, signers, valid, false)
    }

    /// As [`Scripted::new`]. With `no_lengths` the body, its inputs and
    /// each input are written without a stated length and end with a
    /// break, which the ledger reads as well.
    fn written(
        serial: u64,
        inputs: Vec<OutputRef>,
        outputs: Vec<MemoryOutput>,
        signers: Vec<Hash28>,
        valid: bool,
        no_lengths: bool,
    ) -> Self {
        let mut body = Vec::new();
        let mut encoder = Encoder::new(&mut body);
        let written = (|| {
            if no_lengths {
                encoder.begin_map()?.u8(0)?.begin_array()?;
                for input in &inputs {
                    encoder.begin_array()?.bytes(&input.tx_id)?;
                    encoder.u32(input.index)?.end()?;
                }
                encoder.end()?;
            } else {
                encoder.map(3 + u64::from(!signers.is_empty()))?;
                encoder.u8(0)?.tag(Tag::new(258))?;
                encoder.array(inputs.len() as u64)?;
                for input in &inputs {
                    encoder.array(2)?.bytes(&input.tx_id)?.u32(input.index)?;
                }
            }
            encoder.u8(1)?.array(outputs.len() as u64)?;
            for output in &outputs {
                let mut address = vec![0x70];
                address.extend_from_slice(&output.payment);
                encoder.map(2)?.u8(0)?.bytes(&address)?;
                encoder.u8(1)?.u64(output.lovelace)?;
            }
            encoder.u8(2)?.u64(serial)?;
            if !signers.is_empty() {
                encoder.u8(14)?.array(signers.len() as u64)?;
                for signer in &signers {
                    encoder.bytes(signer)?;
                }
            }
            if no_lengths {
                encoder.end()?;
            }
            Ok::<(), minicbor::encode::Error<std::convert::Infallible>>(())
        })();
        written.expect("a vector takes every byte");
        let hash: Hash32 = Blake2b256::digest(&body).into();
        // The transaction: the body, no witnesses, the flag, no auxiliary
        // data.
        let mut cbor = vec![0x84];
        cbor.extend_from_slice(&body);
        cbor.extend_from_slice(&[0xa0, if valid { 0xf5 } else { 0xf4 }, 0xf6]);
        Self {
            hash,
            cbor,
            inputs,
            outputs,
            signers,
            valid,
        }
    }

    fn output(&self, index: u32) -> OutputRef {
        OutputRef {
            tx_id: self.hash,
            index,
        }
    }

    fn in_memory(&self) -> MemoryTx {
        MemoryTx {
            tx_hash: self.hash,
            inputs: self.inputs.clone(),
            outputs: self.outputs.clone(),
            required_signers: self.signers.clone(),
        }
    }
}

struct LedgerBlock {
    slot: u64,
    hash: Hash32,
    txs: Vec<Scripted>,
}

/// What the stub of an indexer knows: the blocks of a scripted history.
#[derive(Default)]
struct Ledger {
    blocks: Vec<LedgerBlock>,
    nonces: BTreeMap<u64, Hash32>,
    /// The most rows the stub gives in one answer, whatever is asked for.
    row_cap: Option<usize>,
    /// The stub lists every row from the height asked for on, whatever
    /// last height the request filters by.
    unfiltered: bool,
    /// The stub lists the rows latest first, whatever order is asked for.
    descending: bool,
}

impl Ledger {
    /// The transactions with the height of their block and their index in
    /// it.
    fn placed(&self) -> impl Iterator<Item = (u64, u32, &LedgerBlock, &Scripted)> {
        self.blocks.iter().zip(1_u64..).flat_map(|(block, height)| {
            block
                .txs
                .iter()
                .zip(0_u32..)
                .map(move |(tx, index)| (height, index, block, tx))
        })
    }

    /// Where every output of a transaction that was applied pays to.
    fn created(&self) -> BTreeMap<OutputRef, Hash28> {
        self.placed()
            .filter(|(_, _, _, tx)| tx.valid)
            .flat_map(|(_, _, _, tx)| {
                tx.outputs
                    .iter()
                    .zip(0_u32..)
                    .map(|(output, index)| (tx.output(index), output.payment))
            })
            .collect()
    }

    fn block_row(height: u64, block: &LedgerBlock) -> Value {
        json!({
            "hash": hex::encode(block.hash), "epoch_no": 4, "abs_slot": block.slot,
            "epoch_slot": block.slot % 86_400, "block_height": height,
            "block_time": 1_700_000_000 + block.slot,
        })
    }

    fn answer(&self, request: &Request) -> Reply {
        let rows = match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/genesis") => vec![json!({
                "networkmagic": MAGIC.to_string(), "networkid": "Testnet",
                "epochlength": "86400", "slotlength": "1", "systemstart": 1_700_000_000,
                "activeslotcoeff": "0.05", "securityparam": "432",
            })],
            ("GET", "/tip") => {
                let height = self.blocks.len() as u64;
                self.blocks
                    .last()
                    .map(|block| Self::block_row(height, block))
                    .into_iter()
                    .collect()
            }
            ("GET", "/blocks") => {
                let height: u64 = request
                    .param("block_height")
                    .and_then(|filter| filter.strip_prefix("eq."))
                    .and_then(|height| height.parse().ok())
                    .expect("a block is asked for by its height");
                let index = usize::try_from(height).expect("a height").checked_sub(1);
                index
                    .and_then(|index| self.blocks.get(index))
                    .map(|block| Self::block_row(height, block))
                    .into_iter()
                    .collect()
            }
            ("GET", "/epoch_params") => {
                let epoch: u64 = request
                    .param("_epoch_no")
                    .and_then(|epoch| epoch.parse().ok())
                    .expect("a ledger epoch");
                self.nonces
                    .get(&epoch)
                    .map(|nonce| json!({ "epoch_no": epoch, "nonce": hex::encode(nonce) }))
                    .into_iter()
                    .collect()
            }
            ("POST", "/credential_txs") => self.credential_txs(request),
            ("POST", "/tx_info") => self.tx_info(&asked_hashes(request)),
            ("POST", "/tx_cbor") => self.tx_cbor(&asked_hashes(request)),
            _ => return Reply::status(404),
        };
        Reply::json(&Value::Array(rows))
    }

    /// The transactions that pay to or spend from one of the credentials
    /// asked for, from the height asked for on, that height included. A
    /// transaction whose scripts failed is listed where it would have
    /// paid. Without an order asked for the rows come latest first.
    fn credential_txs(&self, request: &Request) -> Vec<Value> {
        let body = request.json();
        let credentials: BTreeSet<Hash28> = body["_payment_credentials"]
            .as_array()
            .expect("credentials")
            .iter()
            .map(|credential| hex28(credential.as_str().expect("hex")))
            .collect();
        let from = body["_after_block_height"].as_u64().expect("a height");
        let upto = request
            .param("block_height")
            .and_then(|filter| filter.strip_prefix("lte."))
            .map(|height| height.parse::<u64>().expect("a height"))
            .filter(|_| !self.unfiltered);
        let created = self.created();
        let mut found: Vec<(u64, Hash32)> = self
            .placed()
            .filter(|(height, _, _, tx)| {
                let pays = tx
                    .outputs
                    .iter()
                    .any(|output| credentials.contains(&output.payment));
                let spends = tx.valid
                    && tx.inputs.iter().any(|input| {
                        created
                            .get(input)
                            .is_some_and(|payment| credentials.contains(payment))
                    });
                (pays || spends) && *height >= from && upto.is_none_or(|upto| *height <= upto)
            })
            .map(|(height, _, _, tx)| (height, tx.hash))
            .collect();
        match request.param("order") {
            _ if self.descending => found.sort_unstable_by(|a, b| b.cmp(a)),
            Some("block_height.asc,tx_hash.asc") => found.sort_unstable(),
            Some(other) => panic!("an order the stub does not know: {other}"),
            None => found.sort_unstable_by(|a, b| b.cmp(a)),
        }
        let offset: usize = request
            .param("offset")
            .map_or(0, |offset| offset.parse().expect("an offset"));
        let limit: usize = request
            .param("limit")
            .map_or(usize::MAX, |limit| limit.parse().expect("a limit"));
        found
            .into_iter()
            .skip(offset)
            .take(limit.min(self.row_cap.unwrap_or(usize::MAX)))
            .map(|(height, hash)| {
                json!({
                    "tx_hash": hex::encode(hash), "epoch_no": 4, "block_height": height,
                    "block_time": 1_700_000_000_u64,
                })
            })
            .collect()
    }

    fn tx_info(&self, asked: &BTreeSet<Hash32>) -> Vec<Value> {
        self.placed()
            .filter(|(_, _, _, tx)| asked.contains(&tx.hash))
            .map(|(height, index, block, tx)| {
                let outputs: Vec<Value> = tx
                    .outputs
                    .iter()
                    .zip(0_u32..)
                    .map(|(output, index)| {
                        let assets: Vec<Value> = output
                            .tokens
                            .iter()
                            .map(|token| {
                                json!({
                                    "policy_id": hex::encode(token.policy),
                                    "asset_name": hex::encode(&token.name),
                                    "fingerprint": "asset1stub", "decimals": 0,
                                    "quantity": token.quantity.to_string(),
                                })
                            })
                            .collect();
                        let datum = output.inline_datum.as_ref().map(|datum| {
                            json!({ "bytes": hex::encode(datum), "value": { "fields": [] } })
                        });
                        json!({
                            "payment_addr": {
                                "bech32": "addr_test1stub", "cred": hex::encode(output.payment),
                            },
                            "stake_addr": null, "tx_hash": hex::encode(tx.hash), "tx_index": index,
                            "value": output.lovelace.to_string(), "datum_hash": null,
                            "inline_datum": datum, "reference_script": null, "asset_list": assets,
                        })
                    })
                    .collect();
                json!({
                    "tx_hash": hex::encode(tx.hash), "block_hash": hex::encode(block.hash),
                    "block_height": height, "epoch_no": 4, "absolute_slot": block.slot,
                    "tx_block_index": index, "fee": "170000", "inputs": [], "outputs": outputs,
                })
            })
            .collect()
    }

    fn tx_cbor(&self, asked: &BTreeSet<Hash32>) -> Vec<Value> {
        self.placed()
            .filter(|(_, _, _, tx)| asked.contains(&tx.hash))
            .map(|(height, _, block, tx)| {
                json!({
                    "tx_hash": hex::encode(tx.hash), "block_hash": hex::encode(block.hash),
                    "block_height": height, "absolute_slot": block.slot,
                    "cbor": hex::encode(&tx.cbor),
                })
            })
            .collect()
    }
}

fn asked_hashes(request: &Request) -> BTreeSet<Hash32> {
    request.json()["_tx_hashes"]
        .as_array()
        .expect("hashes")
        .iter()
        .map(|hash| hex32(hash.as_str().expect("hex")))
        .collect()
}

/// One history, in a chain in memory and behind the stub of an indexer.
struct History {
    memory: MemoryChain,
    ledger: Arc<Mutex<Ledger>>,
    stub: Stub,
}

impl History {
    fn new() -> Self {
        let anchor = ClockAnchor {
            slot: Slot(0),
            unix_ms: 1_700_000_000_000,
            slot_length_ms: 1000,
        };
        let ledger = Arc::new(Mutex::new(Ledger::default()));
        let stub = {
            let ledger = Arc::clone(&ledger);
            Stub::serve(move |request: &Request| ledger.lock().expect("the ledger").answer(request))
        };
        Self {
            memory: MemoryChain::new(anchor, NetworkKind::Cardano { magic: MAGIC }),
            ledger,
            stub,
        }
    }

    /// Adds a block. The transactions whose scripts failed come last in
    /// it: the chain in memory is not given them, and the others keep
    /// their indices.
    fn push(&mut self, slot: u64, txs: Vec<Scripted>) {
        let first_failed = txs.iter().position(|tx| !tx.valid).unwrap_or(txs.len());
        assert!(txs[first_failed..].iter().all(|tx| !tx.valid));
        let applied = txs[..first_failed]
            .iter()
            .map(Scripted::in_memory)
            .collect();
        let block = self.memory.push_block(Slot(slot), applied);
        self.ledger
            .lock()
            .expect("the ledger")
            .blocks
            .push(LedgerBlock {
                slot: block.slot.0,
                hash: block.hash,
                txs,
            });
    }

    fn client(&self) -> KoiosClient {
        self.stub.client()
    }
}

fn funding(index: u32) -> OutputRef {
    OutputRef {
        tx_id: [0xf0; 32],
        index,
    }
}

fn pays(payment: Hash28, lovelace: u64, datum: Option<Vec<u8>>) -> MemoryOutput {
    MemoryOutput {
        payment,
        lovelace,
        tokens: Vec::new(),
        inline_datum: datum,
    }
}

const WATCHED_A: Hash28 = [0xa1; 28];
const WATCHED_B: Hash28 = [0xb2; 28];
const ELSEWHERE: Hash28 = [0xee; 28];

/// Seven transactions at the watched credential, over five blocks, with
/// one that touches nothing watched between them.
fn seven_transactions() -> History {
    let mut history = History::new();
    let mut serial = 0;
    let mut pay = |inputs: Vec<OutputRef>, payment: Hash28| {
        serial += 1;
        Scripted::new(
            serial,
            inputs,
            vec![pays(payment, 2_000_000, None)],
            Vec::new(),
            true,
        )
    };
    let first = pay(vec![funding(1)], WATCHED_A);
    let second = pay(vec![funding(2)], WATCHED_A);
    let unrelated = pay(vec![funding(3)], ELSEWHERE);
    let third = pay(vec![funding(4)], WATCHED_A);
    // Spends the first output at the credential and pays elsewhere.
    let fourth = pay(vec![first.output(0)], ELSEWHERE);
    let fifth = pay(vec![funding(5)], WATCHED_A);
    let sixth = pay(vec![funding(6)], WATCHED_A);
    let seventh = pay(vec![funding(7)], WATCHED_A);
    history.push(10, vec![first, second]);
    history.push(20, vec![unrelated, third]);
    history.push(30, Vec::new());
    history.push(40, vec![fourth, fifth, sixth]);
    history.push(50, vec![seventh]);
    history
}

#[test]
fn the_transactions_come_in_pages_and_in_the_order_of_the_chain() {
    let mut history = seven_transactions();
    let expected = history
        .memory
        .transactions(&[WATCHED_A], 0, 5)
        .expect("the chain in memory");
    assert_eq!(expected.len(), 7);

    let mut config = history.stub.config();
    config.page_size = 3;
    config.tx_batch = 2;
    let mut client = KoiosClient::new(config).expect("a client");
    let read = client.transactions(&[WATCHED_A], 0, 5).expect("the pages");
    assert_eq!(read, expected);
    let positions: Vec<(u64, u32)> = read
        .iter()
        .map(|tx| (tx.position.height, tx.position.tx_index))
        .collect();
    assert_eq!(
        positions,
        vec![(1, 0), (1, 1), (2, 1), (4, 0), (4, 1), (4, 2), (5, 0)]
    );

    let offsets: Vec<String> = history
        .stub
        .asked_for("/credential_txs")
        .iter()
        .map(|request| request.param("offset").expect("an offset").to_owned())
        .collect();
    assert_eq!(offsets, ["0", "3", "6", "7"]);
    assert_eq!(
        history.stub.asked_for("/tx_info").len(),
        4,
        "batches of two"
    );
    assert_eq!(history.stub.asked_for("/tx_cbor").len(), 4);
}

/// An instance may give fewer rows than were asked for. A short page is
/// then not the last one.
#[test]
fn a_page_shorter_than_asked_for_is_not_taken_for_the_last() {
    let mut history = seven_transactions();
    history.ledger.lock().expect("the ledger").row_cap = Some(2);
    let expected = history
        .memory
        .transactions(&[WATCHED_A], 0, 5)
        .expect("the chain in memory");
    let read = history
        .client()
        .transactions(&[WATCHED_A], 0, 5)
        .expect("the pages");
    assert_eq!(read, expected);
}

/// A transaction whose inputs state no length is on the chain like any
/// other, and anyone can pay a watched address with one. It is read, and
/// so is what stands beside it.
#[test]
fn a_transaction_written_without_lengths_is_read_like_any_other() {
    let mut history = History::new();
    let plain = Scripted::new(
        1,
        vec![funding(1)],
        vec![pays(WATCHED_A, 2_000_000, None)],
        Vec::new(),
        true,
    );
    let without = Scripted::written(
        2,
        vec![funding(2), plain.output(0)],
        vec![pays(WATCHED_A, 3_000_000, Some(vec![0x01]))],
        vec![[0x51; 28]],
        true,
        true,
    );
    assert!(
        without.cbor.windows(3).any(|at| at == [0x9f, 0x58, 0x20]),
        "an input that begins without a length"
    );
    history.push(10, vec![plain]);
    history.push(20, vec![without]);
    let expected = history
        .memory
        .transactions(&[WATCHED_A], 0, 2)
        .expect("the chain in memory");
    assert_eq!(expected.len(), 2);
    assert_eq!(expected[1].inputs.len(), 2);
    let read = history
        .client()
        .transactions(&[WATCHED_A], 0, 2)
        .expect("both transactions");
    assert_eq!(read, expected);
}

/// The range is held to here, whatever the instance does with the filter
/// it is asked to apply: an instance that lists the rows above the last
/// height as well gives the same range.
#[test]
fn a_range_is_above_its_first_height_and_up_to_its_last() {
    let mut history = seven_transactions();
    for unfiltered in [false, true] {
        history.ledger.lock().expect("the ledger").unfiltered = unfiltered;
        for (after, upto) in [
            (0, 1),
            (1, 2),
            (1, 4),
            (2, 4),
            (3, 4),
            (4, 5),
            (0, 0),
            (5, 5),
        ] {
            let expected = history
                .memory
                .transactions(&[WATCHED_A], after, upto)
                .expect("the chain in memory");
            let read = history
                .client()
                .transactions(&[WATCHED_A], after, upto)
                .expect("the range");
            assert_eq!(
                read, expected,
                "above {after} up to {upto}, unfiltered: {unfiltered}"
            );
        }
    }
}

/// The answer for a batch of transactions can be over the limit where the
/// answer for each of them is not: how long a row is is not the reader's
/// to bound. The batch is then asked for again in halves, down to one
/// transaction.
#[test]
fn a_batch_whose_answer_is_over_the_limit_is_asked_for_in_halves() {
    let mut history = seven_transactions();
    let expected = history
        .memory
        .transactions(&[WATCHED_A], 0, 5)
        .expect("the chain in memory");
    // What the stub answers for all seven, and the longest it answers
    // for one of them.
    let (all, longest) = {
        let ledger = history.ledger.lock().expect("the ledger");
        let hashes: BTreeSet<Hash32> = expected.iter().map(|tx| tx.tx_hash).collect();
        let length = |rows: Vec<Value>| serde_json::to_vec(&rows).expect("JSON").len();
        let all = length(ledger.tx_info(&hashes)).max(length(ledger.tx_cbor(&hashes)));
        let longest = hashes
            .iter()
            .map(|hash| {
                let one = BTreeSet::from([*hash]);
                length(ledger.tx_info(&one)).max(length(ledger.tx_cbor(&one)))
            })
            .max()
            .expect("seven");
        (all, longest)
    };
    assert!(2 * longest < all, "two fit where seven do not");

    let mut config = history.stub.config();
    config.page_size = 2;
    config.tx_batch = 7;
    config.max_body_bytes = 2 * longest as u64;
    let mut client = KoiosClient::new(config).expect("a client");
    let read = client
        .transactions(&[WATCHED_A], 0, 5)
        .expect("in smaller batches");
    assert_eq!(read, expected);
    let asked: Vec<usize> = history
        .stub
        .asked_for("/tx_info")
        .iter()
        .map(|request| asked_hashes(request).len())
        .collect();
    assert_eq!(asked[..2], [7, 3], "the batch, then its first half");
    assert!(asked.len() > 3 && asked.iter().all(|batch| *batch >= 1));

    // One transaction whose answer is over the limit is not asked for
    // in parts: there are none.
    let mut config = history.stub.config();
    config.page_size = 2;
    config.tx_batch = 7;
    config.max_body_bytes = longest as u64 - 1;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client
        .transactions(&[WATCHED_A], 0, 5)
        .expect_err("one answer too long");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
}

/// A range with more transactions than one answer may hold is too large,
/// with the range named, so that the caller can ask for it in parts.
#[test]
fn a_range_with_more_transactions_than_allowed_is_too_large() {
    let history = seven_transactions();
    let mut config = history.stub.config();
    config.max_range_txs = 6;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client
        .transactions(&[WATCHED_A], 0, 5)
        .expect_err("seven transactions");
    assert!(
        matches!(error, ChainError::RangeTooLarge { after: 0, upto: 5 }),
        "{error}"
    );
    // In two parts, each is within the bound.
    let mut parts = client.transactions(&[WATCHED_A], 0, 3).expect("three");
    parts.extend(client.transactions(&[WATCHED_A], 3, 5).expect("four"));
    assert_eq!(parts.len(), 7);

    let mut config = history.stub.config();
    config.max_range_txs = 7;
    let mut client = KoiosClient::new(config).expect("a client");
    assert_eq!(
        client
            .transactions(&[WATCHED_A], 0, 5)
            .expect("seven")
            .len(),
        7
    );
}

/// Only the transactions of the range count against its bound: not those
/// at its first height, which the instance lists as well, nor those above
/// its last, which an instance that does not apply the filter lists.
#[test]
fn only_the_transactions_of_the_range_count_against_its_bound() {
    let mut history = seven_transactions();
    for unfiltered in [false, true] {
        history.ledger.lock().expect("the ledger").unfiltered = unfiltered;
        let mut config = history.stub.config();
        config.max_range_txs = 1;
        let mut client = KoiosClient::new(config).expect("a client");
        for (after, upto) in [(4, 5), (1, 2)] {
            let read = client
                .transactions(&[WATCHED_A], after, upto)
                .expect("one transaction");
            assert_eq!(
                read,
                history
                    .memory
                    .transactions(&[WATCHED_A], after, upto)
                    .expect("the chain in memory"),
                "above {after} up to {upto}, unfiltered: {unfiltered}"
            );
            assert_eq!(read.len(), 1);
        }
        let error = client
            .transactions(&[WATCHED_A], 0, 1)
            .expect_err("two transactions");
        assert!(
            matches!(error, ChainError::RangeTooLarge { after: 0, upto: 1 }),
            "{error}"
        );
    }
}

/// The rows come in ascending order of height, so the first row above the
/// range's last height is the last row read: an instance that does not
/// apply the filter is not read to its tip.
#[test]
fn rows_are_read_up_to_the_first_above_the_range() {
    let mut history = seven_transactions();
    history.ledger.lock().expect("the ledger").unfiltered = true;
    let mut config = history.stub.config();
    config.page_size = 1;
    let mut client = KoiosClient::new(config).expect("a client");
    let read = client.transactions(&[WATCHED_A], 0, 2).expect("the range");
    assert_eq!(
        read,
        history
            .memory
            .transactions(&[WATCHED_A], 0, 2)
            .expect("the chain in memory")
    );
    let offsets: Vec<String> = history
        .stub
        .asked_for("/credential_txs")
        .iter()
        .map(|request| request.param("offset").expect("an offset").to_owned())
        .collect();
    // Heights 1, 1 and 2, then 4, above the range.
    assert_eq!(offsets, ["0", "1", "2", "3"]);
}

/// However many rows an instance that does not apply the filter lists
/// above the range, the range is read: they are not rows beside the range
/// that a block's bound applies to.
#[test]
fn rows_above_the_range_beyond_what_a_block_holds_are_not_malformed() {
    let mut history = seven_transactions();
    let ledger = Arc::clone(&history.ledger);
    let stub = Stub::serve(move |request: &Request| {
        let ledger = ledger.lock().expect("the ledger");
        if request.path != "/credential_txs" {
            return ledger.answer(request);
        }
        let mut rows = ledger.credential_txs(request);
        if request.param("offset") == Some("0") {
            rows.extend((0_u32..20_000).map(|n| {
                let mut hash = [0_u8; 32];
                hash[..4].copy_from_slice(&n.to_be_bytes());
                json!({ "tx_hash": hex::encode(hash), "block_height": 3 + u64::from(n / 4) })
            }));
        }
        Reply::json(&Value::Array(rows))
    });
    let mut config = stub.config();
    config.page_size = 100_000;
    let mut client = KoiosClient::new(config).expect("a client");
    let read = client.transactions(&[WATCHED_A], 0, 2).expect("the range");
    assert_eq!(
        read,
        history
            .memory
            .transactions(&[WATCHED_A], 0, 2)
            .expect("the chain in memory")
    );
}

/// Rows that are not in the ascending order asked for are malformed
/// within one answer. From one page to the next a lower height can be a
/// chain that changed between the requests, and is asked for again.
#[test]
fn rows_out_of_the_order_asked_for_are_refused() {
    let history = seven_transactions();
    history.ledger.lock().expect("the ledger").descending = true;
    let error = history
        .client()
        .transactions(&[WATCHED_A], 0, 5)
        .expect_err("rows latest first");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");

    let mut config = history.stub.config();
    config.page_size = 1;
    let error = KoiosClient::new(config)
        .expect("a client")
        .transactions(&[WATCHED_A], 0, 5)
        .expect_err("rows latest first");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
}

/// An instance that gives the same rows on every page would be asked for
/// pages for ever. The rows read are bounded, those beside the range
/// included.
#[test]
fn an_instance_that_gives_the_same_page_for_ever_is_malformed() {
    let rows: Value = serde_json::from_slice(&recorded("credential_txs.json")).expect("JSON");
    let row = rows[0].clone();
    let page = Value::Array(vec![row; 1000]);
    let stub = Stub::serve(fixtures_but("/credential_txs", Reply::json(&page)));
    let mut config = stub.config();
    config.max_range_txs = 10;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client
        .transactions(&both_registries(), 3_000_000, 3_000_010)
        .expect_err("pages without end");
    assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    assert!(stub.asked_for("/credential_txs").len() <= 12);
}

/// What one range makes the reader hold is bounded in bytes as well, over
/// all its batches together, and no batch is asked for once it is over.
#[test]
fn a_range_over_its_bytes_is_too_large() {
    let history = seven_transactions();
    let mut config = history.stub.config();
    config.tx_batch = 1;
    config.max_range_bytes = 1000;
    let mut client = KoiosClient::new(config).expect("a client");
    // One transaction of one input and one output is a few hundred bytes.
    assert_eq!(
        client
            .transactions(&[WATCHED_A], 4, 5)
            .expect("one transaction")
            .len(),
        1
    );
    let asked_before = history.stub.asked_for("/tx_info").len();
    let error = client
        .transactions(&[WATCHED_A], 0, 5)
        .expect_err("seven transactions");
    assert!(
        matches!(error, ChainError::RangeTooLarge { after: 0, upto: 5 }),
        "{error}"
    );
    let asked = history.stub.asked_for("/tx_info").len() - asked_before;
    assert!(asked < 7, "{asked} batches asked for");

    let mut client = history.client();
    assert_eq!(
        client
            .transactions(&[WATCHED_A], 0, 5)
            .expect("seven")
            .len(),
        7
    );
}

/// The bytes of a range are counted as each smaller batch is read, when a
/// batch is asked for in halves: no further half is asked for once they
/// are over.
#[test]
fn a_batch_asked_for_in_halves_stops_at_the_bytes_of_the_range() {
    let history = seven_transactions();
    // The longest answer the stub gives for one of the seven.
    let longest = {
        let ledger = history.ledger.lock().expect("the ledger");
        let length = |rows: Vec<Value>| serde_json::to_vec(&rows).expect("JSON").len();
        ledger
            .placed()
            .map(|(_, _, _, tx)| {
                let one = BTreeSet::from([tx.hash]);
                length(ledger.tx_info(&one)).max(length(ledger.tx_cbor(&one)))
            })
            .max()
            .expect("transactions")
    };
    let mut config = history.stub.config();
    config.page_size = 1;
    config.tx_batch = 7;
    // Only an answer for one transaction is within the limit.
    config.max_body_bytes = longest as u64;
    config.max_range_bytes = 1000;
    let mut client = KoiosClient::new(config).expect("a client");
    let error = client
        .transactions(&[WATCHED_A], 0, 5)
        .expect_err("seven transactions");
    assert!(
        matches!(error, ChainError::RangeTooLarge { after: 0, upto: 5 }),
        "{error}"
    );
    let read: BTreeSet<Hash32> = history
        .stub
        .asked_for("/tx_cbor")
        .iter()
        .flat_map(asked_hashes)
        .collect();
    assert!(
        read.len() < 7,
        "{} of the seven transactions fetched",
        read.len()
    );
}

#[test]
fn a_ledger_epoch_nonce_is_read_once_its_ledger_epoch_has_one() {
    let mut history = seven_transactions();
    let mut client = history.client();
    assert_eq!(client.ledger_epoch_nonce(7).expect("an answer"), None);
    history.memory.set_ledger_nonce(7, [0x77; 32]);
    history
        .ledger
        .lock()
        .expect("the ledger")
        .nonces
        .insert(7, [0x77; 32]);
    assert_eq!(
        client.ledger_epoch_nonce(7).expect("an answer"),
        history.memory.ledger_epoch_nonce(7).expect("in memory")
    );
    assert_eq!(
        client.ledger_epoch_nonce(7).expect("an answer"),
        Some([0x77; 32])
    );
}

#[test]
fn the_tip_and_the_blocks_are_those_of_the_chain_in_memory() {
    let mut history = seven_transactions();
    let mut client = history.client();
    assert_eq!(
        client.tip().expect("a tip"),
        history.memory.tip().expect("a tip")
    );
    for height in 0..=5 {
        assert_eq!(
            client.block_at(height).expect("a block"),
            history.memory.block_at(height).expect("a block")
        );
    }
    let error = client.block_at(6).expect_err("above the tip");
    assert!(matches!(error, ChainError::Unavailable(_)), "{error}");
    // The anchor is the tip's slot, at the time the stub states for it.
    assert_eq!(
        client.clock_anchor().expect("an anchor"),
        ClockAnchor {
            slot: Slot(50),
            unix_ms: 1_700_000_050_000,
            slot_length_ms: 1000,
        }
    );
}

// ---- the registries, read from both ------------------------------------------------

const PARAMETER_SCRIPT: Hash28 = [0x50; 28];
const NODES: Hash28 = [0x4e; 28];
const TOPICS: Hash28 = [0x70; 28];
const TOKEN_POLICY: Hash28 = [0x99; 28];
const DEPOSIT: u64 = 5_000_000;

fn deployment() -> DeploymentConfig {
    DeploymentConfig {
        parameter_script: PARAMETER_SCRIPT,
        parameter_token: Some((TOKEN_POLICY, b"PARAMS".to_vec())),
    }
}

fn parameters() -> ParametersDatum {
    ParametersDatum {
        node_registry: NODES,
        topic_registry: TOPICS,
        t_epoch: 600,
        anchor_epoch: EpochIndex::new(2),
        anchor_slot: Slot(1000),
        pending: None,
        authority: Authority::Authorised(Credential::Key([0xa7; 28])),
        cutoff_margin: 5,
        min_notice: 20,
        deposit: DEPOSIT,
        withdrawal_delay: 2,
        beacon: BeaconSource::LedgerEpochNonce {
            zero_epoch: 4,
            zero_slot: 0,
            epoch_length: 86_400,
            stabilisation_window: 34_560,
        },
    }
}

fn node_key(n: u8) -> [u8; 32] {
    Ed25519Signer::from_seed(&[n; 32]).public_key_bytes()
}

/// The registration of node `n` by the operator with the key hash
/// `operator`, with the node's proof.
fn registration(n: u8, operator: Hash28, topic: [u8; 32]) -> NodeDatum {
    let signer = Ed25519Signer::from_seed(&[n; 32]);
    NodeDatum {
        node_id: signer.public_key_bytes(),
        operator: Credential::Key(operator),
        topics: BTreeSet::from([topic]),
        endpoints: Vec::new(),
        deposit: DEPOSIT,
        registered_epoch: EpochIndex::new(3),
        state: NodeEntryState::Active,
        proof: registration::sign_proof(&signer, &operator).expect("an Ed25519 signer"),
    }
}

fn topic(id: [u8; 32], policy: DatumPolicy) -> TopicDatum {
    TopicDatum {
        topic_id: id,
        owner: Credential::Key([0x0e; 28]),
        policy,
        retention: 3,
        state: TopicEntryState::Live,
    }
}

/// Reads all of a source into an index as a reader that follows a chain
/// does: it asks for the credentials the index says to watch, and when
/// what it is given names the registries, it asks for the same blocks
/// again with the registries watched.
fn read_registries(source: &mut dyn ChainSource) -> RegistryIndex {
    let tip = source.tip().expect("a tip").height;
    let empty = RegistryIndex::new(deployment(), Arc::new(CipRules));
    let mut watched = empty.watched();
    loop {
        let mut index = empty.clone();
        for tx in source.transactions(&watched, 0, tip).expect("the range") {
            index.apply(&tx).expect("the order of the chain");
        }
        if index.watched() == watched {
            return index;
        }
        watched = index.watched();
    }
}

/// A deployment's history: the parameter output, three registrations of
/// which one is by a transaction whose scripts failed, a topic and a
/// change of its policy, a retirement that pays nothing back to the
/// registry, and a transaction that touches nothing of the deployment.
fn registry_history() -> (History, [u8; 32]) {
    let mut history = History::new();
    let operator = |n: u8| [n; 28];

    let mut parameter_output = pays(
        PARAMETER_SCRIPT,
        2_000_000,
        Some(encode_parameters(&parameters())),
    );
    parameter_output.tokens = vec![Token {
        policy: TOKEN_POLICY,
        name: b"PARAMS".to_vec(),
        quantity: 1,
    }];
    let deploy = Scripted::new(
        1,
        vec![funding(0)],
        vec![parameter_output],
        Vec::new(),
        true,
    );

    let topic_inputs = vec![funding(9), funding(4)];
    let topic_id = topic_id::derive_from_inputs(&topic_inputs).expect("inputs");
    let create_topic = Scripted::new(
        2,
        topic_inputs,
        vec![
            pays(ELSEWHERE, 1_000_000, None),
            pays(
                TOPICS,
                2_000_000,
                Some(encode_topic(&topic(
                    topic_id,
                    DatumPolicy::Restricted(BTreeSet::from([node_key(1)])),
                ))),
            ),
        ],
        Vec::new(),
        true,
    );
    let register = |serial: u64, n: u8, valid: bool| {
        Scripted::new(
            serial,
            vec![funding(10 + u32::from(n))],
            vec![pays(
                NODES,
                DEPOSIT,
                Some(encode_node(&registration(n, operator(n), topic_id))),
            )],
            vec![operator(n)],
            valid,
        )
    };
    let first_node = register(3, 1, true);
    let second_node = register(4, 2, true);
    let failed_node = register(5, 3, false);
    let open_topic = Scripted::new(
        6,
        vec![create_topic.output(1)],
        vec![pays(
            TOPICS,
            2_000_000,
            Some(encode_topic(&topic(topic_id, DatumPolicy::Open))),
        )],
        Vec::new(),
        true,
    );
    let unrelated = Scripted::new(
        7,
        vec![create_topic.output(0)],
        vec![pays(ELSEWHERE, 900_000, None)],
        Vec::new(),
        true,
    );
    let retire_second = Scripted::new(
        8,
        vec![second_node.output(0)],
        vec![pays(ELSEWHERE, DEPOSIT, None)],
        vec![operator(2)],
        true,
    );

    history.push(100, vec![deploy]);
    history.push(120, vec![create_topic, first_node]);
    history.push(140, vec![second_node, failed_node]);
    history.push(160, Vec::new());
    history.push(180, vec![unrelated, open_topic]);
    history.push(200, vec![retire_second]);
    history.push(220, Vec::new());
    (history, topic_id)
}

#[test]
fn the_same_history_gives_the_same_snapshot_digest_from_the_stub_and_from_memory() {
    let (mut history, topic_id) = registry_history();
    let from_memory = read_registries(&mut history.memory);
    let from_stub = read_registries(&mut history.client());

    let view: RegistryView = from_stub.view().expect("a view");
    assert_eq!(view, from_memory.view().expect("a view"));
    // The history is read in full: the second node retired, the third
    // never registered, the topic's policy was opened.
    assert_eq!(view.parameters, parameters());
    assert_eq!(
        view.nodes.keys().copied().collect::<Vec<_>>(),
        vec![node_key(1)]
    );
    assert_eq!(view.topics.len(), 1);
    assert_eq!(view.topics[&topic_id].policy, DatumPolicy::Open);
    assert_eq!(from_stub.unread(), from_memory.unread());

    let id = DeploymentId::from_script_hash(PARAMETER_SCRIPT);
    let cutoff = Slot(210);
    let of_stub = build_snapshot(&view, id, cutoff).expect("a snapshot");
    let of_memory =
        build_snapshot(&from_memory.view().expect("a view"), id, cutoff).expect("a snapshot");
    assert_eq!(of_stub.digest, of_memory.digest);
    assert_ne!(of_stub.digest, [0; 32]);
    assert_eq!(of_stub, of_memory);
}

/// The digest does tell histories apart: before the retirement the
/// snapshot has the second node, and another digest.
#[test]
fn a_history_read_to_an_earlier_block_gives_another_digest() {
    let (mut history, _) = registry_history();
    let whole = read_registries(&mut history.client());
    history.memory.rollback_to(5);
    history
        .ledger
        .lock()
        .expect("the ledger")
        .blocks
        .truncate(5);
    let earlier = read_registries(&mut history.client());
    assert_eq!(
        earlier.view().expect("a view"),
        read_registries(&mut history.memory).view().expect("a view")
    );
    assert_eq!(earlier.view().expect("a view").nodes.len(), 2);

    let id = DeploymentId::from_script_hash(PARAMETER_SCRIPT);
    let digest = |index: &RegistryIndex| {
        build_snapshot(&index.view().expect("a view"), id, Slot(210))
            .expect("a snapshot")
            .digest
    };
    assert_ne!(digest(&whole), digest(&earlier));
}

// ---- generated histories ------------------------------------------------------------

/// One output of a generated transaction: which of three credentials it
/// pays, its lovelace, its datum and whether it holds a token.
type OutputSpec = (u8, u64, Option<Vec<u8>>, bool);

/// A generated transaction.
#[derive(Clone, Debug)]
struct TxSpec {
    /// Which unspent outputs it spends, as places in the list of them.
    spends: Vec<prop::sample::Index>,
    /// How many inputs it has that no transaction of the history created.
    fresh: u8,
    outputs: Vec<OutputSpec>,
    signers: Vec<u8>,
    valid: bool,
    /// Written without stated lengths: see [`Scripted::written`].
    no_lengths: bool,
}

fn any_tx() -> impl Strategy<Value = TxSpec> {
    let output = (
        0_u8..3,
        1_u64..10_000_000,
        prop::option::of(prop::collection::vec(any::<u8>(), 0..40)),
        any::<bool>(),
    );
    (
        prop::collection::vec(any::<prop::sample::Index>(), 0..3),
        0_u8..3,
        prop::collection::vec(output, 0..4),
        prop::collection::vec(1_u8..5, 0..3),
        prop::bool::weighted(0.85),
        any::<bool>(),
    )
        .prop_map(
            |(spends, fresh, outputs, signers, valid, no_lengths)| TxSpec {
                spends,
                fresh,
                outputs,
                signers,
                valid,
                no_lengths,
            },
        )
}

const CREDENTIALS: [Hash28; 3] = [WATCHED_A, WATCHED_B, ELSEWHERE];

/// Writes the generated blocks as a history. A transaction spends
/// outputs that are unspent, and one whose scripts failed spends none.
fn written(blocks: &[Vec<TxSpec>]) -> History {
    let mut history = History::new();
    let mut unspent: Vec<OutputRef> = Vec::new();
    let mut serial = 0_u32;
    for (specs, slot) in blocks.iter().zip(1_u64..) {
        let mut txs = Vec::new();
        for spec in specs {
            serial += 1;
            let mut inputs: Vec<OutputRef> = (0..spec.fresh)
                .map(|n| OutputRef {
                    tx_id: [0xf0; 32],
                    index: serial * 8 + u32::from(n),
                })
                .collect();
            if spec.valid {
                for place in &spec.spends {
                    if !unspent.is_empty() {
                        inputs.push(unspent.swap_remove(place.index(unspent.len())));
                    }
                }
            }
            let outputs: Vec<MemoryOutput> = spec
                .outputs
                .iter()
                .map(|(credential, lovelace, datum, token)| MemoryOutput {
                    payment: CREDENTIALS[usize::from(*credential)],
                    lovelace: *lovelace,
                    tokens: if *token {
                        vec![Token {
                            policy: [0x77; 28],
                            name: vec![*credential; usize::from(*credential)],
                            quantity: *lovelace,
                        }]
                    } else {
                        Vec::new()
                    },
                    inline_datum: datum.clone(),
                })
                .collect();
            let signers = spec.signers.iter().map(|n| [*n; 28]).collect();
            let tx = Scripted::written(
                u64::from(serial),
                inputs,
                outputs,
                signers,
                spec.valid,
                spec.no_lengths,
            );
            if tx.valid {
                unspent.extend(
                    (0_u32..)
                        .zip(&tx.outputs)
                        .map(|(index, _)| tx.output(index)),
                );
            }
            txs.push(tx);
        }
        // The transactions that were applied come first, in their order.
        txs.sort_by_key(|tx| !tx.valid);
        history.push(slot * 10, txs);
    }
    history
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever the history, the range, the credentials watched, the
    /// sizes of the pages and batches, and whether the instance applies
    /// the filter by height: the reader gives over HTTP exactly the
    /// transactions the chain in memory gives.
    #[test]
    fn the_reader_gives_what_the_chain_in_memory_gives(
        blocks in prop::collection::vec(prop::collection::vec(any_tx(), 0..4), 1..7),
        range in (any::<prop::sample::Index>(), any::<prop::sample::Index>()),
        watched in prop::sample::subsequence(CREDENTIALS.to_vec(), 0..=3),
        page_size in 1_usize..5,
        tx_batch in 1_usize..4,
        row_cap in prop::option::of(1_usize..4),
        unfiltered in any::<bool>(),
    ) {
        let mut history = written(&blocks);
        {
            let mut ledger = history.ledger.lock().expect("the ledger");
            ledger.row_cap = row_cap;
            ledger.unfiltered = unfiltered;
        }
        let tip = blocks.len();
        let upto = range.1.index(tip + 1);
        let after = range.0.index(upto + 1);
        let (after, upto) = (after as u64, upto as u64);

        let expected = history.memory.transactions(&watched, after, upto).expect("in memory");
        let mut config = history.stub.config();
        config.page_size = page_size;
        config.tx_batch = tx_batch;
        let mut client = KoiosClient::new(config).expect("a client");
        let read = client.transactions(&watched, after, upto);
        prop_assert_eq!(read.as_ref().ok(), Some(&expected), "{:?}", read);
    }
}

// The descriptor of the recorded preview network is no mismatch: ledger
// epochs of 86,400 slots, a window of ⌈4 · 432 / 0.05⌉ = 34,560 slots, and
// an origin that places the recorded tip in ledger epoch 811 at its slot
// 199. Another window, or an origin a slot off, is one.
#[test]
fn a_ledger_descriptor_is_compared_with_the_genesis_and_the_tip() {
    let stub = Stub::serve(from_fixtures);
    let mut client = stub.client();
    let tip = recorded_tip().slot.0;
    let descriptor = |zero_slot, stabilisation_window| BeaconSource::LedgerEpochNonce {
        zero_epoch: 0,
        zero_slot,
        epoch_length: 86_400,
        stabilisation_window,
    };
    let origin = tip - 811 * 86_400 - 199;
    assert_eq!(
        client
            .beacon_mismatch(&descriptor(origin, 34_560))
            .expect("asked"),
        None
    );
    for wrong in [descriptor(origin, 129_600), descriptor(origin + 1, 34_560)] {
        let mismatch = client.beacon_mismatch(&wrong).expect("asked");
        assert!(mismatch.is_some(), "{wrong:?}");
    }
}
