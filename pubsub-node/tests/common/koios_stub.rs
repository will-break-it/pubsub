//! A stub of the indexer's HTTP interface on a loopback port, and the
//! recorded answers under `tests/fixtures/koios/`.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;

// ---- the stub ---------------------------------------------------------------

/// One request as the stub received it.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    /// The path below the stub's prefix, such as `/tip`.
    pub path: String,
    pub query: BTreeMap<String, String>,
    /// The headers, their names in lower case.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }
}

/// What the stub answers.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
    /// The length the answer states, if it is not the body's.
    pub stated_length: Option<usize>,
    pub location: Option<String>,
    /// The connection is closed with nothing written.
    pub silent: bool,
}

impl Reply {
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            stated_length: None,
            location: None,
            silent: false,
        }
    }

    pub fn json(value: &Value) -> Self {
        Self::ok(serde_json::to_vec(value).expect("JSON"))
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::ok(*b"{\"message\":\"no\"}")
        }
    }

    /// No answer: the request is read and the connection closed.
    pub fn none() -> Self {
        Self {
            silent: true,
            ..Self::ok(Vec::new())
        }
    }
}

pub type Handler = Box<dyn FnMut(&Request) -> Reply + Send>;

/// The path every address of a stub begins with, as an instance's does.
pub const PREFIX: &str = "/api/v1";

/// An HTTP server on a loopback port that answers one request for each
/// connection, from a function, and keeps what it was asked.
pub struct Stub {
    address: SocketAddr,
    asked: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Stub {
    pub fn serve(mut handler: impl FnMut(&Request) -> Reply + Send + 'static) -> Self {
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

    pub fn url(&self) -> String {
        format!("http://{}{PREFIX}", self.address)
    }

    pub fn asked(&self) -> Vec<Request> {
        self.asked.lock().expect("the log").clone()
    }

    /// The requests for `path`, in order.
    pub fn asked_for(&self, path: &str) -> Vec<Request> {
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

pub fn read_request(stream: &mut TcpStream) -> Option<Request> {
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

pub fn percent_decoded(text: &str) -> String {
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

pub fn write_reply(stream: &mut TcpStream, reply: &Reply) {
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
pub const MAGIC: u32 = 2;

pub fn recorded(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/koios")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The recorded answer to a request. The list of transactions has one
/// page.
pub fn from_fixtures(request: &Request) -> Reply {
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
pub fn fixtures_but(path: &'static str, reply: Reply) -> impl FnMut(&Request) -> Reply + Send {
    move |request| {
        if request.path == path {
            reply.clone()
        } else {
            from_fixtures(request)
        }
    }
}
