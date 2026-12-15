//! The chain of a Cardano network, read through a Koios indexer.
//!
//! [`KoiosClient`] is a [`ChainSource`] and a [`LedgerNonceSource`] over the
//! HTTP interface of a Koios instance. It is compiled only with the
//! `indexer` feature, which adds the HTTP client and a TLS stack.
//!
//! # Nothing here has been checked against a live instance
//!
//! Every endpoint, parameter and field below is **unverified**. The
//! machine this was built on has no route to a Koios instance, and the
//! interface's own documentation is served by those instances, so it could
//! not be read either. What was read instead, on 2026-12-06: the change
//! log of the Koios query layer, the request and response types of a
//! published client library, and a copy of an older specification
//! (version 1.1.0). They agree with what is written here, and each of
//! them is second hand. ADR 0054 has the table, with what each line rests
//! on. The first run against an instance has to confirm every line, and
//! the fixtures under `tests/fixtures/koios/` have to be recorded again
//! from it.
//!
//! | Use | Request | Fields read |
//! | --- | --- | --- |
//! | tip | `GET /tip` | `hash`, `epoch_no`, `abs_slot`, `epoch_slot`, `block_time`, `block_height` (`block_no` before version 1.3.2) |
//! | block at a height | `GET /blocks?block_height=eq.{h}&select=hash,abs_slot,block_height&limit=1` | `hash`, `abs_slot`, `block_height` |
//! | network | `GET /genesis` | `networkmagic`, `systemstart`, `slotlength`, `epochlength`, `securityparam`, `activeslotcoeff` |
//! | transactions at a credential | `POST /credential_txs?order=block_height.asc,tx_hash.asc&block_height=lte.{upto}&offset={n}&limit={page}`, body `_payment_credentials`, `_after_block_height` | `tx_hash`, `block_height` |
//! | outputs and position | `POST /tx_info?select=tx_hash,block_height,absolute_slot,tx_block_index,outputs`, body `_tx_hashes`, `_assets`, `_scripts` true, the other flags false | `tx_hash`, `block_height`, `absolute_slot`, `tx_block_index`, `outputs[]`: `payment_addr.cred`, `tx_index`, `value`, `inline_datum.bytes`, `asset_list[]`: `policy_id`, `asset_name`, `quantity` |
//! | inputs, required signers, validity | `POST /tx_cbor`, body `_tx_hashes` | `tx_hash`, `cbor` |
//! | ledger epoch nonce | `GET /epoch_params?_epoch_no={E}` | `epoch_no`, `nonce` |
//!
//! # What is taken from where
//!
//! The reader's rules take three things from a source on trust: that a
//! transaction's inputs are all of its ordinary spending inputs and none
//! of its reference or collateral inputs, that its required signers are
//! those its body states, and that it was applied in full. `tx_info` has
//! no required signers, so the transaction itself is fetched (`tx_cbor`)
//! and all three are read from it: the inputs are field 0 of its body, the
//! required signers field 14, and the flag beside the body says whether its
//! scripts passed. The body's hash has to be the transaction identifier
//! asked for, so what is read is the content of that transaction and of no
//! other. A transaction whose scripts failed is left out: it spends its
//! collateral and creates none of its outputs. The collateral return such
//! a transaction can pay is left out with it, as on every other source.
//!
//! The outputs, with their payment credential, value, tokens and inline
//! datum, and the transaction's place in its block come from `tx_info`.
//!
//! # What a response can do
//!
//! A response is written by a third party. Its body is read up to
//! [`KoiosConfig::max_body_bytes`] and not beyond, whatever length it
//! states; its JSON is read into types with the fields above and nothing
//! else is kept; every hash is of its length, every number fits its type.
//! A transaction's CBOR is at most [`MAX_TX_CBOR_LEN`] bytes, and so are
//! the fewest bytes of it that the outputs kept of one transaction take:
//! the address and value of each, its datum, and each token's name, the
//! name's length and the quantity. So what one transaction makes the
//! reader hold is bounded with its length, its outputs and tokens
//! included. An inline datum longer than [`MAX_DATUM_LEN`] is given as no
//! datum, so that the output is read as nothing by every node alike: the
//! registry reader decodes a datum into up to about 128 bytes for each of
//! its bytes. Of a transaction's bytes every encoding the ledger reads is
//! read, and only what it cannot read is refused, since a transaction the
//! ledger applied and this reader refused would stop every reader at its
//! block.
//!
//! A range is answered with at most [`KoiosConfig::max_range_txs`]
//! transactions, which hold at most [`KoiosConfig::max_range_bytes`] in
//! memory; over either it is [`ChainError::RangeTooLarge`], and the caller
//! asks for it in narrower parts. The bytes are counted as each batch, or
//! each half of one, is read, and nothing more is asked for once they are
//! over: beyond the bound the reader holds only the answers for the one
//! batch being read and what is read from them. Anything else that is
//! not as the table says is [`ChainError::Malformed`]; no answer, or an
//! answer with an error status, is [`ChainError::Unavailable`].
//!
//! # One instance
//!
//! The tip and the list of transactions are separate requests, and
//! nothing in the answers ties the list to an instance that has the last
//! block of the range. The reader assumes that a client reads one
//! consistent instance. Behind an address that balances requests over
//! several instances, one that lags can answer the list without the
//! blocks it does not have yet; such an address is safe only with a
//! confirmation depth above the greatest lag its balancer allows.
//!
//! The indexer is trusted for the content of confirmed history. It can
//! show a node a history that is not the chain's; it cannot forge a
//! signature a node checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use minicbor::data::Type;
use minicbor::Decoder;
use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use serde::Deserialize;
use serde_json::json;

use super::datum::BeaconSource;
use super::source::{ChainError, ChainSource};
use super::types::{
    BlockRef, ChainTx, ClockAnchor, Hash28, Hash32, NetworkKind, OutputRef, Slot, Token, TxOutput,
    TxPosition,
};
use crate::epoch::LedgerNonceSource;

/// The most bytes of an inline datum that are handed on: the bound a
/// devnet's chain has. A longer datum is given as no datum.
pub const MAX_DATUM_LEN: usize = super::devnet::MAX_DATUM_LEN;

/// The most bytes the CBOR of one transaction has: 256 KiB, sixteen times
/// what the protocol parameters in force when this was written allow a
/// transaction.
pub const MAX_TX_CBOR_LEN: usize = 256 * 1024;

/// The most bytes an asset name has on the ledger.
const MAX_ASSET_NAME_LEN: usize = 32;

/// The most characters of a parser's own words that go into an error.
const MAX_REASON_LEN: usize = 160;

/// The limits of a [`KoiosConfig`]'s settings.
const MAX_PAGE_SIZE: usize = 100_000;
const MAX_TX_BATCH: usize = 10_000;
const MAX_ATTEMPTS: u32 = 16;
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

/// The longest wait between two attempts at a request, and the greatest
/// [`KoiosConfig::backoff`].
const MAX_WAIT: Duration = Duration::from_secs(30);

/// The most rows of a list of transactions at or below the height a range
/// is above that are read: the instance lists those at that height as
/// well. One block holds far fewer transactions. The rows above the
/// range's last height, which an instance that does not apply the filter
/// lists, end the reading at the first of them.
const MAX_ROWS_BESIDE_RANGE: usize = 10_000;

/// The fewest bytes an output kept takes in its transaction: the 29 bytes
/// of an address with a payment credential and one byte of its value.
const MIN_OUTPUT_LEN: usize = 30;

/// The fewest bytes a token takes in its transaction beside its name: one
/// for the name's length and one for its quantity.
const MIN_TOKEN_LEN: usize = 2;

type Blake2b256 = Blake2b<U32>;

/// How a Koios instance is reached, and how much is taken from it.
#[derive(Clone)]
pub struct KoiosConfig {
    /// Where the interface is, without a trailing endpoint, such as
    /// `https://indexer.example/api/v1`. It is `https://`, or `http://` to
    /// a loopback address.
    pub base_url: String,
    /// A token sent with every request as a bearer token, if the instance
    /// asks for one.
    pub bearer_token: Option<String>,
    /// The network magic the instance has to state.
    pub network_magic: u32,
    /// How long one request may take, from connecting to the last byte of
    /// the answer. At most five minutes.
    pub timeout: Duration,
    /// How many rows are asked for at a time where an answer comes in
    /// pages.
    pub page_size: usize,
    /// How many transactions are asked for in one request for their
    /// content.
    pub tx_batch: usize,
    /// The most bytes of an answer that are read. A longer answer is
    /// malformed.
    pub max_body_bytes: u64,
    /// The most transactions one range of blocks is answered with. A range
    /// with more is [`ChainError::RangeTooLarge`].
    pub max_range_txs: usize,
    /// The most bytes the transactions of one range make the reader hold,
    /// counted as they are held in memory. A range over it is
    /// [`ChainError::RangeTooLarge`].
    pub max_range_bytes: u64,
    /// How many times a request is made before the source is unavailable:
    /// once, and again after no answer, an answer cut short, or a status
    /// that says to try later.
    pub attempts: u32,
    /// How long is waited before the second attempt, at most 30 seconds.
    /// The wait doubles with every further one, up to 30 seconds.
    pub backoff: Duration,
}

impl KoiosConfig {
    /// A configuration for the instance at `base_url` on the network with
    /// `network_magic`, with no token and the default limits: 20 seconds
    /// for a request, 1000 rows in a page, 50 transactions in a request,
    /// 32 MiB in an answer, 100,000 transactions and 256 MiB in a range,
    /// five attempts half a second apart at first.
    #[must_use]
    pub fn new(base_url: impl Into<String>, network_magic: u32) -> Self {
        Self {
            base_url: base_url.into(),
            bearer_token: None,
            network_magic,
            timeout: Duration::from_secs(20),
            page_size: 1000,
            tx_batch: 50,
            max_body_bytes: 32 * 1024 * 1024,
            max_range_txs: 100_000,
            max_range_bytes: 256 * 1024 * 1024,
            attempts: 5,
            backoff: Duration::from_millis(500),
        }
    }
}

/// The token is not shown.
impl fmt::Debug for KoiosConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KoiosConfig")
            .field("base_url", &self.base_url)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "…"))
            .field("network_magic", &self.network_magic)
            .field("timeout", &self.timeout)
            .field("page_size", &self.page_size)
            .field("tx_batch", &self.tx_batch)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_range_txs", &self.max_range_txs)
            .field("max_range_bytes", &self.max_range_bytes)
            .field("attempts", &self.attempts)
            .field("backoff", &self.backoff)
            .finish()
    }
}

/// Why a [`KoiosConfig`] is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KoiosConfigError {
    /// The address does not begin with `https://` or `http://`.
    #[error("the indexer address must begin with https://, or with http:// for an indexer on this machine")]
    Scheme,
    /// The address is `http://` and its host is not a loopback address
    /// written out.
    #[error("an indexer reached over http:// must be at a loopback address written out, such as 127.0.0.1 or [::1]; any other needs https://")]
    NotLoopback,
    /// The address is not a scheme, a host, an optional port and an
    /// optional path.
    #[error("the indexer address is not of the form scheme://host[:port][/path]: {0}")]
    Form(&'static str),
    /// The token is empty or holds a character that cannot be sent in a
    /// request header.
    #[error(
        "the indexer token is empty or holds a character that cannot be sent in a request header"
    )]
    Token,
    /// A limit is zero or beyond what the reader allows.
    #[error("the indexer setting `{0}` is zero or too large")]
    Limit(&'static str),
}

/// Checks an indexer address against the policy and returns it as the
/// client uses it, without trailing slashes.
///
/// The address is `https://host[:port][/path]`, or `http://` with a
/// loopback address written out as its host: an IPv4 address in
/// `127.0.0.0/8` or `[::1]`. A name is not taken for one over `http://`,
/// `localhost` included, since what a name resolves to is not the node's
/// to decide. User information, a query and a fragment are refused, and so
/// is every character outside letters, digits and `-._~` in a host or a
/// path.
pub fn check_base_url(address: &str) -> Result<String, KoiosConfigError> {
    let (scheme, rest) = if let Some(rest) = address.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = address.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(KoiosConfigError::Scheme);
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    let host = parse_authority(authority)?;
    if scheme == "http" && !host.is_loopback() {
        return Err(KoiosConfigError::NotLoopback);
    }
    let path = path.trim_end_matches('/');
    for segment in path.split('/').skip(1) {
        let plain = segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
        if !plain {
            return Err(KoiosConfigError::Form("a character the path cannot hold"));
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(KoiosConfigError::Form("an empty or relative path segment"));
        }
    }
    Ok(format!("{scheme}://{authority}{path}"))
}

/// The host of an indexer address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Host {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Name,
}

impl Host {
    fn is_loopback(self) -> bool {
        match self {
            Self::V4(address) => address.is_loopback(),
            Self::V6(address) => address.is_loopback(),
            Self::Name => false,
        }
    }
}

/// The host of `authority`, which is `host` or `host:port`.
fn parse_authority(authority: &str) -> Result<Host, KoiosConfigError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(KoiosConfigError::Form(
            "an address in brackets that is not closed",
        ))?;
        let address = inside
            .parse::<Ipv6Addr>()
            .map_err(|_| KoiosConfigError::Form("brackets that hold no IPv6 address"))?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(KoiosConfigError::Form(
                "something other than a port after the host",
            ))?),
        };
        (Host::V6(address), port)
    } else {
        let (name, port) = match authority.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (authority, None),
        };
        let host = if let Ok(address) = name.parse::<Ipv4Addr>() {
            Host::V4(address)
        } else {
            check_host_name(name)?;
            Host::Name
        };
        (host, port)
    };
    if let Some(port) = port {
        let digits =
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit());
        let number = if digits {
            port.parse::<u16>().ok()
        } else {
            None
        };
        if number.is_none_or(|number| number == 0) {
            return Err(KoiosConfigError::Form(
                "a port that is not a number from 1 to 65535",
            ));
        }
    }
    Ok(host)
}

/// A host name: labels of letters, digits and hyphens, separated by dots.
fn check_host_name(name: &str) -> Result<(), KoiosConfigError> {
    if name.is_empty() {
        return Err(KoiosConfigError::Form("no host"));
    }
    if name.len() > 253 {
        return Err(KoiosConfigError::Form(
            "a host name of more than 253 characters",
        ));
    }
    let labels_ok = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    if labels_ok {
        Ok(())
    } else {
        Err(KoiosConfigError::Form(
            "a host that is neither a name nor an address",
        ))
    }
}

/// A fraction between zero and one, zero excluded, as a network states its
/// active slot coefficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fraction {
    numerator: u64,
    denominator: NonZeroU64,
}

impl Fraction {
    /// The fraction a decimal such as `0.05` writes: 5 over 100. `None`
    /// unless the text is digits, a point and one to eighteen digits, and
    /// the value is above zero and at most one.
    fn from_decimal(text: &str) -> Option<Self> {
        let (whole, part) = split_decimal(text)?;
        let whole = digits_u64(whole)?;
        if part.len() > 18 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let scale = 10_u64.checked_pow(u32::try_from(part.len()).ok()?)?;
        let part = if part.is_empty() {
            0
        } else {
            part.parse::<u64>().ok()?
        };
        let numerator = whole.checked_mul(scale)?.checked_add(part)?;
        let denominator = NonZeroU64::new(scale)?;
        (numerator > 0 && numerator <= scale).then_some(Self {
            numerator,
            denominator,
        })
    }

    /// The numerator. Never zero, never above the denominator.
    #[must_use]
    pub fn numerator(self) -> u64 {
        self.numerator
    }

    /// The denominator, a power of ten.
    #[must_use]
    pub fn denominator(self) -> NonZeroU64 {
        self.denominator
    }
}

/// What a Koios instance states of its network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KoiosGenesis {
    /// The network magic.
    pub network_magic: u32,
    /// When the network started, in seconds since the Unix epoch.
    pub system_start: u64,
    /// The length of a slot, in milliseconds.
    pub slot_length_ms: NonZeroU64,
    /// The length of a ledger epoch, in slots.
    pub epoch_length: NonZeroU64,
    /// The security parameter: how many blocks back the chain is final.
    pub security_parameter: u64,
    /// The active slot coefficient: the share of slots that have a block.
    pub active_slot_coefficient: Fraction,
}

/// What a client keeps of its configuration.
#[derive(Clone, Copy, Debug)]
struct Limits {
    page_size: usize,
    tx_batch: usize,
    max_body_bytes: u64,
    max_range_txs: usize,
    max_range_bytes: usize,
    attempts: u32,
    backoff: Duration,
}

/// A reader of a Cardano network over a Koios instance. See the
/// [module documentation](self).
///
/// A clone reads from the same instance and shares what the first request
/// learned of the network.
#[derive(Clone)]
pub struct KoiosClient {
    agent: ureq::Agent,
    base: Arc<str>,
    /// The value of the authorisation header, if a token is configured.
    authorisation: Option<Arc<str>>,
    network_magic: u32,
    limits: Limits,
    genesis: Arc<OnceLock<KoiosGenesis>>,
}

/// The token is not shown.
impl fmt::Debug for KoiosClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KoiosClient")
            .field("base", &self.base)
            .field("token", &self.authorisation.is_some())
            .field("network_magic", &self.network_magic)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl KoiosClient {
    /// A client for the instance `config` names. Nothing is sent: an
    /// instance that cannot be reached is found out by the first question.
    ///
    /// The address is held to [`check_base_url`], the token to what a
    /// header can carry, and every limit to being above zero and within
    /// its greatest value.
    pub fn new(config: KoiosConfig) -> Result<Self, KoiosConfigError> {
        let KoiosConfig {
            base_url,
            bearer_token,
            network_magic,
            timeout,
            page_size,
            tx_batch,
            max_body_bytes,
            max_range_txs,
            max_range_bytes,
            attempts,
            backoff,
        } = config;
        let base = check_base_url(&base_url)?;
        let authorisation = match bearer_token {
            None => None,
            Some(token) => {
                let sendable =
                    !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
                if !sendable {
                    return Err(KoiosConfigError::Token);
                }
                Some(Arc::from(format!("Bearer {token}")))
            }
        };
        let within = |name, ok: bool| ok.then_some(()).ok_or(KoiosConfigError::Limit(name));
        within("timeout", !timeout.is_zero() && timeout <= MAX_TIMEOUT)?;
        within("page_size", (1..=MAX_PAGE_SIZE).contains(&page_size))?;
        within("tx_batch", (1..=MAX_TX_BATCH).contains(&tx_batch))?;
        within(
            "max_body_bytes",
            max_body_bytes > 0 && usize::try_from(max_body_bytes).is_ok(),
        )?;
        within("max_range_txs", max_range_txs > 0)?;
        let max_range_bytes = usize::try_from(max_range_bytes)
            .ok()
            .filter(|bytes| *bytes > 0)
            .ok_or(KoiosConfigError::Limit("max_range_bytes"))?;
        within("attempts", (1..=MAX_ATTEMPTS).contains(&attempts))?;
        within("backoff", backoff <= MAX_WAIT)?;

        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .https_only(base.starts_with("https://"))
            .try_proxy_from_env(false)
            .user_agent("pubsub-node")
            .build();
        Ok(Self {
            agent,
            base: Arc::from(base),
            authorisation,
            network_magic,
            limits: Limits {
                page_size,
                tx_batch,
                max_body_bytes,
                max_range_txs,
                max_range_bytes,
                attempts,
                backoff,
            },
            genesis: Arc::new(OnceLock::new()),
        })
    }

    /// What the instance states of its network. Asked once and kept.
    ///
    /// An instance of another network than the configured one is refused
    /// here, and every other question asks this one first, so nothing is
    /// read from the chain of another network.
    pub fn genesis(&self) -> Result<KoiosGenesis, ChainError> {
        if let Some(genesis) = self.genesis.get() {
            return Ok(*genesis);
        }
        let body = self.fetch("GET", "/genesis", &[], None)?;
        let genesis = parse_genesis(&body)?;
        if genesis.network_magic != self.network_magic {
            return Err(ChainError::Malformed(format!(
                "the indexer serves the network with magic {}, not {}",
                genesis.network_magic, self.network_magic
            )));
        }
        Ok(*self.genesis.get_or_init(|| genesis))
    }

    /// The tip, with the time its slot began and where it stands in its
    /// ledger epoch, for a beacon descriptor to be compared with.
    pub fn ledger_tip(&self) -> Result<KoiosTip, ChainError> {
        self.genesis()?;
        let body = self.fetch("GET", "/tip", &[], None)?;
        parse_tip(&body)
    }

    /// The identifier of every transaction in the blocks above `after` up
    /// to `upto` that pays to or spends from one of `watched`, with the
    /// height of its block.
    ///
    /// The rows are asked for in ascending order of height, so that a
    /// block added while the pages are read moves no row to another page.
    /// A page is asked for until one comes back empty, or has a row above
    /// `upto`: a full page is not taken for the sign that more follow,
    /// since an instance may give fewer rows than were asked for, and an
    /// instance that does not apply the filter is read up to the first row
    /// above the range and not to its tip. Rows out of that order within
    /// one answer are malformed; a lower height on the next page is a
    /// chain that changed between the two requests.
    ///
    /// More than [`KoiosConfig::max_range_txs`] transactions in the range
    /// is [`ChainError::RangeTooLarge`]. The rows at the height the range is
    /// above do not count against that bound and are bounded on their own,
    /// and so are the rows read, so that an instance cannot keep the reader
    /// asking for pages.
    fn touching(
        &self,
        watched: &BTreeSet<Hash28>,
        after: u64,
        upto: u64,
    ) -> Result<BTreeMap<Hash32, u64>, ChainError> {
        const ENDPOINT: &str = "/credential_txs";
        let credentials: Vec<String> = watched.iter().map(hex::encode).collect();
        let body = json!({
            "_payment_credentials": credentials,
            "_after_block_height": after,
        });
        let mut listed = BTreeMap::new();
        let mut offset = 0_usize;
        let mut beside = 0_usize;
        // The height of the last row read.
        let mut last = 0_u64;
        loop {
            let query = [
                ("order", "block_height.asc,tx_hash.asc".to_owned()),
                ("block_height", format!("lte.{upto}")),
                ("offset", offset.to_string()),
                ("limit", self.limits.page_size.to_string()),
            ];
            let answer = self.fetch("POST", ENDPOINT, &query, Some(&body))?;
            let rows: Vec<TxRefRow> = parse_rows(ENDPOINT, &answer)?;
            if rows.is_empty() {
                return Ok(listed);
            }
            if rows.len() > self.limits.page_size {
                return Err(malformed(ENDPOINT, "more rows than were asked for"));
            }
            offset = offset.saturating_add(rows.len());
            let mut first = true;
            for row in rows {
                let height = row.block_height.0;
                if height < last {
                    // Within one answer the instance did not keep the
                    // order; from one page to the next its chain can have
                    // changed between the two requests.
                    return Err(if first {
                        changed()
                    } else {
                        malformed(ENDPOINT, "rows out of the order asked for")
                    });
                }
                first = false;
                last = height;
                if height > upto {
                    // Every row after it is above the range as well.
                    return Ok(listed);
                }
                if height <= after {
                    beside = beside.saturating_add(1);
                    if beside > MAX_ROWS_BESIDE_RANGE {
                        return Err(malformed(
                            ENDPOINT,
                            "more rows at the edge of the range than a block holds",
                        ));
                    }
                    continue;
                }
                if listed
                    .insert(row.tx_hash.0, height)
                    .is_some_and(|before| before != height)
                {
                    return Err(changed());
                }
                if listed.len() > self.limits.max_range_txs {
                    return Err(ChainError::RangeTooLarge { after, upto });
                }
            }
            // The same rows on every page would be asked for without end.
            if offset
                > self
                    .limits
                    .max_range_txs
                    .saturating_add(MAX_ROWS_BESIDE_RANGE)
            {
                return Err(malformed(
                    ENDPOINT,
                    "more rows than the range and its edges hold",
                ));
            }
        }
    }

    /// The transactions of `batch` that were applied in full, each reduced
    /// to what the reader needs, kept in `held`.
    ///
    /// How long the answer for a batch is is not the reader's to bound: a
    /// row describes its transaction at a length the instance chooses. A
    /// batch whose answer is over the limit is therefore asked for again
    /// in two halves, down to one transaction, and only an answer for one
    /// transaction that is over the limit is malformed. What each smaller
    /// batch read holds is counted against the range's bound before the
    /// next is asked for.
    fn content(
        &self,
        batch: &[Hash32],
        listed: &BTreeMap<Hash32, u64>,
        watched: &BTreeSet<Hash28>,
        held: &mut Held,
    ) -> Result<(), ChainError> {
        // The batches still to ask for, the next one last.
        let mut waiting = vec![batch];
        while let Some(batch) = waiting.pop() {
            match self.content_of(batch, listed, watched)? {
                Content::Read(txs) => held.keep(txs)?,
                Content::TooLong(endpoint) => {
                    if batch.len() < 2 {
                        return Err(self.too_long(endpoint));
                    }
                    let (first, second) = batch.split_at(batch.len() / 2);
                    waiting.push(second);
                    waiting.push(first);
                }
            }
        }
        Ok(())
    }

    /// The transactions of `batch`, unless one of the two answers that
    /// hold them is over the limit.
    ///
    /// Nothing of a transaction's inputs is read from `tx_info`, so they
    /// are not asked for, and of a row only the fields that are read are
    /// selected. An instance describes each input, reference input and
    /// collateral input with the output it spends, datum included, so a
    /// row with them is as long as outputs made by other transactions
    /// make it.
    fn content_of(
        &self,
        batch: &[Hash32],
        listed: &BTreeMap<Hash32, u64>,
        watched: &BTreeSet<Hash28>,
    ) -> Result<Content, ChainError> {
        const INFO: &str = "/tx_info";
        const RAW: &str = "/tx_cbor";
        let hashes: Vec<String> = batch.iter().map(hex::encode).collect();
        let selected = [(
            "select",
            "tx_hash,block_height,absolute_slot,tx_block_index,outputs".to_owned(),
        )];
        let Some(info) = self.fetch_within(
            "POST",
            INFO,
            &selected,
            Some(&json!({
                "_tx_hashes": hashes,
                "_inputs": false,
                "_metadata": false,
                "_assets": true,
                "_withdrawals": false,
                "_certs": false,
                "_scripts": true,
                "_bytecode": false,
                "_governance": false,
            })),
        )?
        else {
            return Ok(Content::TooLong(INFO));
        };
        let Some(raw) =
            self.fetch_within("POST", RAW, &[], Some(&json!({ "_tx_hashes": hashes })))?
        else {
            return Ok(Content::TooLong(RAW));
        };
        assemble(batch, listed, watched, &info, &raw).map(Content::Read)
    }

    /// The body of the answer to one request. An answer over the limit is
    /// malformed.
    fn fetch(
        &self,
        method: &str,
        endpoint: &'static str,
        query: &[(&str, String)],
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, ChainError> {
        self.fetch_within(method, endpoint, query, body)?
            .ok_or_else(|| self.too_long(endpoint))
    }

    fn too_long(&self, endpoint: &str) -> ChainError {
        malformed(
            endpoint,
            &format!(
                "an answer of more than {} bytes",
                self.limits.max_body_bytes
            ),
        )
    }

    /// The body of the answer to one request, made up to the configured
    /// number of times, or `None` if the answer is over the limit.
    fn fetch_within(
        &self,
        method: &str,
        endpoint: &'static str,
        query: &[(&str, String)],
        body: Option<&serde_json::Value>,
    ) -> Result<Option<Vec<u8>>, ChainError> {
        let mut wait = self.limits.backoff;
        let mut attempt = 1;
        loop {
            match self.fetch_once(method, endpoint, query, body) {
                Ok(answer) => return Ok(Some(answer)),
                Err(Failed::TooLong) => return Ok(None),
                Err(Failed::TryAgain(_)) if attempt < self.limits.attempts => {
                    std::thread::sleep(wait);
                    wait = next_wait(wait);
                    attempt += 1;
                }
                Err(Failed::TryAgain(error) | Failed::Final(error)) => return Err(error),
            }
        }
    }

    fn fetch_once(
        &self,
        method: &str,
        endpoint: &'static str,
        query: &[(&str, String)],
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, Failed> {
        let mut request = self
            .agent
            .request(method, &format!("{}{endpoint}", self.base))
            .set("Accept", "application/json");
        if let Some(value) = &self.authorisation {
            request = request.set("Authorization", value);
        }
        for (name, value) in query {
            request = request.query(name, value);
        }
        let sent = match body {
            None => request.call(),
            Some(body) => request.send_json(body),
        };
        let response = match sent {
            Ok(response) => response,
            Err(ureq::Error::Status(status, _)) => {
                let error = ChainError::Unavailable(format!(
                    "the indexer answered {endpoint} with status {status}"
                ));
                return Err(if status == 429 || status >= 500 {
                    Failed::TryAgain(error)
                } else {
                    Failed::Final(error)
                });
            }
            Err(ureq::Error::Transport(transport)) => {
                return Err(Failed::TryAgain(ChainError::Unavailable(format!(
                    "the indexer did not answer {endpoint}: {}",
                    transport.kind()
                ))));
            }
        };
        let status = response.status();
        if !(200..300).contains(&status) {
            return Err(Failed::Final(ChainError::Unavailable(format!(
                "the indexer answered {endpoint} with status {status}"
            ))));
        }
        let limit = self.limits.max_body_bytes;
        let mut answer = Vec::new();
        let read = response
            .into_reader()
            .take(limit.saturating_add(1))
            .read_to_end(&mut answer);
        if read.is_err() {
            return Err(Failed::TryAgain(ChainError::Unavailable(format!(
                "the indexer's answer to {endpoint} was cut short"
            ))));
        }
        if u64::try_from(answer.len()).is_ok_and(|length| length <= limit) {
            Ok(answer)
        } else {
            Err(Failed::TooLong)
        }
    }
}

/// How a request failed: in a way that may pass, for good, or with an
/// answer over the limit, which is not asked for again as it was.
enum Failed {
    TryAgain(ChainError),
    Final(ChainError),
    TooLong,
}

/// The transactions of one range read so far, and what they make the
/// reader hold against the range's bound.
struct Held {
    after: u64,
    upto: u64,
    txs: Vec<ChainTx>,
    /// What `txs` holds, counted by [`held_bytes`].
    bytes: usize,
    limit: usize,
}

impl Held {
    /// Keeps `txs`, unless the range then holds more than its bound.
    fn keep(&mut self, txs: Vec<ChainTx>) -> Result<(), ChainError> {
        self.bytes = txs
            .iter()
            .map(held_bytes)
            .fold(self.bytes, usize::saturating_add);
        if self.bytes > self.limit {
            return Err(ChainError::RangeTooLarge {
                after: self.after,
                upto: self.upto,
            });
        }
        self.txs.extend(txs);
        Ok(())
    }
}

/// The answers for a batch of transactions.
enum Content {
    Read(Vec<ChainTx>),
    /// The answer of this endpoint is over the limit.
    TooLong(&'static str),
}

impl ChainSource for KoiosClient {
    fn network(&self) -> NetworkKind {
        NetworkKind::Cardano {
            magic: self.network_magic,
        }
    }

    fn beacon_mismatch(&mut self, beacon: &BeaconSource) -> Result<Option<String>, ChainError> {
        if !matches!(beacon, BeaconSource::LedgerEpochNonce { .. }) {
            return Ok(None);
        }
        let genesis = self.genesis()?;
        let tip = self.ledger_tip()?;
        Ok(descriptor_mismatch(beacon, &genesis, &tip))
    }

    /// The tip's slot and the time it began, with the network's slot
    /// length. A block's time is the start of its slot, so the anchor
    /// needs no table of the eras before it.
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        let genesis = self.genesis()?;
        let tip = self.ledger_tip()?;
        Ok(ClockAnchor {
            slot: tip.block.slot,
            unix_ms: tip.unix_ms,
            slot_length_ms: genesis.slot_length_ms.get(),
        })
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        Ok(self.ledger_tip()?.block)
    }

    /// Height 0 is the chain before any block, as on every other source,
    /// and is not asked for. A height the instance has no block at is
    /// unavailable: it may have one later.
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        const ENDPOINT: &str = "/blocks";
        self.genesis()?;
        if height == 0 {
            return Ok(BlockRef {
                height: 0,
                slot: Slot(0),
                hash: [0; 32],
            });
        }
        let query = [
            ("block_height", format!("eq.{height}")),
            ("select", "hash,abs_slot,block_height".to_owned()),
            ("limit", "1".to_owned()),
        ];
        let answer = self.fetch("GET", ENDPOINT, &query, None)?;
        let rows: Vec<BlockRow> = parse_rows(ENDPOINT, &answer)?;
        match rows.as_slice() {
            [] => Err(no_block(height)),
            [row] if row.block_height.0 == height => Ok(BlockRef {
                height,
                slot: Slot(row.abs_slot.0),
                hash: row.hash.0,
            }),
            _ => Err(malformed(ENDPOINT, "not the one block that was asked for")),
        }
    }

    /// An `upto` above the instance's tip is refused, as on every other
    /// source: the answer would otherwise read as if the chain had those
    /// blocks and nothing was in them.
    ///
    /// A range with more than [`KoiosConfig::max_range_txs`] transactions,
    /// or whose transactions would make the reader hold more than
    /// [`KoiosConfig::max_range_bytes`], is [`ChainError::RangeTooLarge`],
    /// and no further batch, nor half of one, is asked for once it is
    /// over. With the default limits a range of one block never is.
    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        let tip = self.ledger_tip()?;
        if upto > tip.block.height {
            return Err(no_block(upto));
        }
        if watched.is_empty() || upto <= after {
            return Ok(Vec::new());
        }
        let watched: BTreeSet<Hash28> = watched.iter().copied().collect();
        let listed = self.touching(&watched, after, upto)?;
        let hashes: Vec<Hash32> = listed.keys().copied().collect();
        let mut held = Held {
            after,
            upto,
            txs: Vec::new(),
            bytes: 0,
            limit: self.limits.max_range_bytes,
        };
        for batch in hashes.chunks(self.limits.tx_batch) {
            self.content(batch, &listed, &watched, &mut held)?;
        }
        let mut found = held.txs;
        found.sort_by_key(|tx| tx.position);
        let ordered = found
            .windows(2)
            .all(|pair| matches!(pair, [first, second] if first.position < second.position));
        if ordered {
            Ok(found)
        } else {
            Err(malformed(
                "/tx_info",
                "two transactions at one place of the chain",
            ))
        }
    }
}

impl LedgerNonceSource for KoiosClient {
    /// No row for the ledger epoch, or a row without a nonce, is a ledger
    /// epoch that has not begun.
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError> {
        const ENDPOINT: &str = "/epoch_params";
        self.genesis()?;
        let query = [("_epoch_no", ledger_epoch.to_string())];
        let answer = self.fetch("GET", ENDPOINT, &query, None)?;
        let rows: Vec<EpochParamsRow> = parse_rows(ENDPOINT, &answer)?;
        match rows.as_slice() {
            [] => Ok(None),
            [row] if row.epoch_no.0 == ledger_epoch => Ok(row.nonce.map(|nonce| nonce.0)),
            _ => Err(malformed(
                ENDPOINT,
                "not the one ledger epoch that was asked for",
            )),
        }
    }
}

/// The wait before the attempt after one that was preceded by `wait`.
fn next_wait(wait: Duration) -> Duration {
    wait.saturating_mul(2).min(MAX_WAIT)
}

/// About how many bytes the reader holds for `tx`: the value itself and
/// what its lists hold, each item at its size in memory.
fn held_bytes(tx: &ChainTx) -> usize {
    let output = |output: &TxOutput| {
        let tokens = output
            .tokens
            .iter()
            .map(|token| size_of::<Token>().saturating_add(token.name.len()))
            .fold(0, usize::saturating_add);
        size_of::<TxOutput>()
            .saturating_add(output.inline_datum.as_ref().map_or(0, Vec::len))
            .saturating_add(tokens)
    };
    let outputs = tx.outputs.iter().map(output).fold(0, usize::saturating_add);
    size_of::<ChainTx>()
        .saturating_add(tx.inputs.len().saturating_mul(size_of::<OutputRef>()))
        .saturating_add(
            tx.required_signers
                .len()
                .saturating_mul(size_of::<Hash28>()),
        )
        .saturating_add(outputs)
}

fn no_block(height: u64) -> ChainError {
    ChainError::Unavailable(format!("the indexer has no block at height {height}"))
}

/// The answers to two requests do not fit together. Between two requests
/// the instance's chain can change; asking again reads it as it then is.
fn changed() -> ChainError {
    ChainError::Unavailable("the indexer's chain changed while it was read".to_owned())
}

fn malformed(endpoint: &str, reason: &str) -> ChainError {
    let reason: String = reason.chars().take(MAX_REASON_LEN).collect();
    ChainError::Malformed(format!("the indexer's answer to {endpoint}: {reason}"))
}

/// The rows of an answer, which is a JSON array of objects.
fn parse_rows<T: DeserializeOwned>(endpoint: &str, answer: &[u8]) -> Result<Vec<T>, ChainError> {
    serde_json::from_slice(answer).map_err(|error| malformed(endpoint, &error.to_string()))
}

/// The one row of an answer that has exactly one.
fn single<T: DeserializeOwned>(endpoint: &str, answer: &[u8]) -> Result<T, ChainError> {
    let mut rows: Vec<T> = parse_rows(endpoint, answer)?;
    match (rows.pop(), rows.is_empty()) {
        (Some(row), true) => Ok(row),
        _ => Err(malformed(endpoint, "not exactly one row")),
    }
}

/// The tip as a Koios instance states it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KoiosTip {
    /// The last block.
    pub block: BlockRef,
    /// When the block's slot began, in milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// The ledger epoch the block is in.
    pub ledger_epoch: u64,
    /// The block's slot, counted from the first slot of its ledger epoch.
    pub slot_in_ledger_epoch: u64,
}

/// What differs between the descriptor of a ledger beacon and the network
/// a Koios instance serves, if anything (epochs-chain 2.8): the length of
/// a ledger epoch, the stabilisation window, `⌈4·k / f⌉` for the
/// security parameter `k` and the active slot coefficient `f`, and where
/// the descriptor places the tip, which has to be in the ledger epoch the
/// instance says, at the slot of it that the instance says. A
/// deterministic descriptor names no ledger and has nothing to differ.
#[must_use]
pub fn descriptor_mismatch(
    beacon: &BeaconSource,
    genesis: &KoiosGenesis,
    tip: &KoiosTip,
) -> Option<String> {
    let BeaconSource::LedgerEpochNonce {
        zero_epoch,
        zero_slot,
        epoch_length,
        stabilisation_window,
    } = *beacon
    else {
        return None;
    };
    if epoch_length != genesis.epoch_length.get() {
        return Some(format!(
            "a ledger epoch of {epoch_length} slots, where the network's is {}",
            genesis.epoch_length
        ));
    }
    let coefficient = genesis.active_slot_coefficient;
    let window =
        (4 * u128::from(genesis.security_parameter) * u128::from(coefficient.denominator.get()))
            .div_ceil(u128::from(coefficient.numerator));
    if u128::from(stabilisation_window) != window {
        return Some(format!(
            "a stabilisation window of {stabilisation_window} slots, where the network's is {window}"
        ));
    }
    let slot = tip.block.slot.0;
    let placed = slot.checked_sub(zero_slot).map(|since| {
        let epochs = since / epoch_length;
        (zero_epoch.saturating_add(epochs), since % epoch_length)
    });
    if placed != Some((tip.ledger_epoch, tip.slot_in_ledger_epoch)) {
        return Some(format!(
            "slot {slot} placed in ledger epoch {} at its slot {}, where the network has it in \
             ledger epoch {} at its slot {}",
            placed.map_or_else(|| "none".to_owned(), |(epoch, _)| epoch.to_string()),
            placed.map_or_else(|| "none".to_owned(), |(_, at)| at.to_string()),
            tip.ledger_epoch,
            tip.slot_in_ledger_epoch
        ));
    }
    None
}

fn parse_tip(answer: &[u8]) -> Result<KoiosTip, ChainError> {
    const ENDPOINT: &str = "/tip";
    let row: TipRow = single(ENDPOINT, answer)?;
    let height = row
        .block_height
        .or(row.block_no)
        .ok_or_else(|| malformed(ENDPOINT, "a tip without a height"))?;
    let unix_ms = row
        .block_time
        .0
        .checked_mul(1000)
        .ok_or_else(|| malformed(ENDPOINT, "a block time out of range"))?;
    Ok(KoiosTip {
        block: BlockRef {
            height: height.0,
            slot: Slot(row.abs_slot.0),
            hash: row.hash.0,
        },
        unix_ms,
        ledger_epoch: row.epoch_no.0,
        slot_in_ledger_epoch: row.epoch_slot.0,
    })
}

fn parse_genesis(answer: &[u8]) -> Result<KoiosGenesis, ChainError> {
    const ENDPOINT: &str = "/genesis";
    let row: GenesisRow = single(ENDPOINT, answer)?;
    let bad = |what| malformed(ENDPOINT, what);
    Ok(KoiosGenesis {
        network_magic: u32::try_from(row.networkmagic.0)
            .map_err(|_| bad("a network magic out of range"))?,
        system_start: row.systemstart.0,
        slot_length_ms: slot_length_ms(&row.slotlength)
            .ok_or_else(|| bad("a slot length that is not a positive number of milliseconds"))?,
        epoch_length: NonZeroU64::new(row.epochlength.0)
            .ok_or_else(|| bad("ledger epochs of no length"))?,
        security_parameter: row.securityparam.0,
        active_slot_coefficient: Fraction::from_decimal(&row.activeslotcoeff)
            .ok_or_else(|| bad("an active slot coefficient that is not a fraction above zero"))?,
    })
}

/// A slot length written in seconds, with up to three decimals, as
/// milliseconds.
fn slot_length_ms(seconds: &str) -> Option<NonZeroU64> {
    let (whole, part) = split_decimal(seconds)?;
    if part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let scale = 10_u64.checked_pow(3 - u32::try_from(part.len()).ok()?)?;
    let part = if part.is_empty() {
        0
    } else {
        part.parse::<u64>().ok()?
    };
    let ms = digits_u64(whole)?
        .checked_mul(1000)?
        .checked_add(part.checked_mul(scale)?)?;
    NonZeroU64::new(ms)
}

/// The part of a decimal before its point and the part after it. A
/// decimal without a point has nothing after it; a point with nothing
/// after it is no decimal.
fn split_decimal(text: &str) -> Option<(&str, &str)> {
    match text.split_once('.') {
        Some((_, "")) => None,
        Some(parts) => Some(parts),
        None => Some((text, "")),
    }
}

/// The number `text` writes, if it is one to twenty decimal digits and
/// nothing else, and fits 64 bits.
fn digits_u64(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit());
    if digits {
        text.parse().ok()
    } else {
        None
    }
}

/// A non-negative integer of at most 64 bits, written as a JSON number or
/// as its decimal digits in a string. The interface writes heights and
/// slots as numbers and amounts as strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Num(u64);

impl<'de> Deserialize<'de> for Num {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NumVisitor;

        impl Visitor<'_> for NumVisitor {
            type Value = Num;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative integer of at most 64 bits, or its decimal digits")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Num, E> {
                Ok(Num(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Num, E> {
                u64::try_from(value)
                    .map(Num)
                    .map_err(|_| E::custom("a negative number"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Num, E> {
                digits_u64(value)
                    .map(Num)
                    .ok_or_else(|| E::custom("a string that is not a number of at most 64 bits"))
            }
        }

        deserializer.deserialize_any(NumVisitor)
    }
}

/// Exactly `N` bytes, written as `2 × N` hexadecimal digits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Hex<const N: usize>([u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Hex<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HexVisitor<const N: usize>;

        impl<const N: usize> Visitor<'_> for HexVisitor<N> {
            type Value = Hex<N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{N} bytes as hexadecimal digits")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Hex<N>, E> {
                let mut bytes = [0; N];
                hex::decode_to_slice(value, &mut bytes)
                    .map(|()| Hex(bytes))
                    .map_err(|_| E::custom(format_args!("not {N} bytes as hexadecimal digits")))
            }
        }

        deserializer.deserialize_str(HexVisitor::<N>)
    }
}

/// A field that has to be there and may be `null`. A plain optional field
/// would also pass when it is missing, and a field under another name
/// would then read as empty.
fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Deserialize)]
struct TipRow {
    hash: Hex<32>,
    epoch_no: Num,
    abs_slot: Num,
    epoch_slot: Num,
    block_time: Num,
    /// The height, under the name it has from version 1.3.2.
    #[serde(default)]
    block_height: Option<Num>,
    /// The height, under the name it had before.
    #[serde(default)]
    block_no: Option<Num>,
}

#[derive(Deserialize)]
struct BlockRow {
    hash: Hex<32>,
    abs_slot: Num,
    block_height: Num,
}

#[derive(Deserialize)]
struct GenesisRow {
    networkmagic: Num,
    systemstart: Num,
    slotlength: String,
    epochlength: Num,
    securityparam: Num,
    activeslotcoeff: String,
}

#[derive(Deserialize)]
struct TxRefRow {
    tx_hash: Hex<32>,
    block_height: Num,
}

#[derive(Deserialize)]
struct TxInfoRow {
    tx_hash: Hex<32>,
    block_height: Num,
    absolute_slot: Num,
    tx_block_index: Num,
    #[serde(deserialize_with = "nullable")]
    outputs: Option<Vec<OutputRow>>,
}

#[derive(Deserialize)]
struct OutputRow {
    payment_addr: PaymentAddr,
    tx_index: Num,
    value: Num,
    #[serde(deserialize_with = "nullable")]
    inline_datum: Option<InlineDatum>,
    #[serde(deserialize_with = "nullable")]
    asset_list: Option<Vec<AssetRow>>,
}

#[derive(Deserialize)]
struct PaymentAddr {
    /// `null` for an address of the Byron era, which has no payment
    /// credential.
    #[serde(deserialize_with = "nullable")]
    cred: Option<Hex<28>>,
}

#[derive(Deserialize)]
struct InlineDatum {
    bytes: String,
}

#[derive(Deserialize)]
struct AssetRow {
    policy_id: Hex<28>,
    #[serde(deserialize_with = "nullable")]
    asset_name: Option<String>,
    quantity: Num,
}

#[derive(Deserialize)]
struct TxCborRow {
    tx_hash: Hex<32>,
    cbor: String,
}

#[derive(Deserialize)]
struct EpochParamsRow {
    epoch_no: Num,
    #[serde(deserialize_with = "nullable")]
    nonce: Option<Hex<32>>,
}

/// The bytes `text` writes in hexadecimal, if they are at most `max`.
fn bounded_hex(text: &str, max: usize) -> Option<Vec<u8>> {
    if text.len() > max.saturating_mul(2) {
        return None;
    }
    hex::decode(text).ok()
}

/// The transactions of `batch` from the answers to the two requests for
/// their content: `info`, the answer to `/tx_info`, and `raw`, the answer
/// to `/tx_cbor`.
///
/// Each answer has to hold every transaction of the batch once and no
/// other, at the height it was listed with. A transaction that is missing
/// from one of them, or stands at another height, is a chain that changed
/// between the requests. Transactions whose scripts failed are left out.
/// The order is the order of `info`.
fn assemble(
    batch: &[Hash32],
    listed: &BTreeMap<Hash32, u64>,
    watched: &BTreeSet<Hash28>,
    info: &[u8],
    raw: &[u8],
) -> Result<Vec<ChainTx>, ChainError> {
    const INFO: &str = "/tx_info";
    const RAW: &str = "/tx_cbor";
    let asked: BTreeSet<&Hash32> = batch.iter().collect();

    let mut bodies: BTreeMap<Hash32, TxParts> = BTreeMap::new();
    for row in parse_rows::<TxCborRow>(RAW, raw)? {
        let tx_hash = row.tx_hash.0;
        if !asked.contains(&tx_hash) {
            return Err(malformed(RAW, "a transaction that was not asked for"));
        }
        let cbor = bounded_hex(&row.cbor, MAX_TX_CBOR_LEN)
            .ok_or_else(|| malformed(RAW, "a transaction that is not hexadecimal or too long"))?;
        let parts = decode_tx(&cbor, &tx_hash).map_err(|fault| malformed(RAW, fault))?;
        if bodies.insert(tx_hash, parts).is_some() {
            return Err(malformed(RAW, "a transaction given twice"));
        }
    }

    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for row in parse_rows::<TxInfoRow>(INFO, info)? {
        let tx_hash = row.tx_hash.0;
        if !asked.contains(&tx_hash) {
            return Err(malformed(INFO, "a transaction that was not asked for"));
        }
        if !seen.insert(tx_hash) {
            return Err(malformed(INFO, "a transaction given twice"));
        }
        let parts = bodies.remove(&tx_hash).ok_or_else(changed)?;
        if listed.get(&tx_hash) != Some(&row.block_height.0) {
            return Err(changed());
        }
        if !parts.valid {
            continue;
        }
        found.push(ChainTx {
            position: TxPosition {
                height: row.block_height.0,
                tx_index: u32::try_from(row.tx_block_index.0)
                    .map_err(|_| malformed(INFO, "an index in the block out of range"))?,
            },
            slot: Slot(row.absolute_slot.0),
            tx_hash,
            inputs: parts.inputs,
            outputs: watched_outputs(row.outputs.unwrap_or_default(), watched)?,
            required_signers: parts.required_signers,
        });
    }
    if seen.len() == batch.len() && bodies.is_empty() {
        Ok(found)
    } else {
        Err(changed())
    }
}

/// The outputs among `rows` that pay to one of `watched`, in the order of
/// their indices.
fn watched_outputs(
    rows: Vec<OutputRow>,
    watched: &BTreeSet<Hash28>,
) -> Result<Vec<TxOutput>, ChainError> {
    const ENDPOINT: &str = "/tx_info";
    let bad = |what| malformed(ENDPOINT, what);
    let mut outputs = Vec::new();
    // The fewest bytes of the transaction that the outputs kept take: each
    // output's address and value, its datum, and each token's name with
    // its length and quantity. They are in the transaction's own bytes,
    // so they are at most as long as a transaction can be, and what is
    // held of one transaction is bounded with them.
    let mut kept = 0_usize;
    for row in rows {
        let Some(payment) = row.payment_addr.cred.map(|cred| cred.0) else {
            continue;
        };
        if !watched.contains(&payment) {
            continue;
        }
        let mut tokens = Vec::new();
        for asset in row.asset_list.unwrap_or_default() {
            let name = bounded_hex(
                asset.asset_name.as_deref().unwrap_or(""),
                MAX_ASSET_NAME_LEN,
            )
            .ok_or_else(|| bad("an asset name that is not hexadecimal or too long"))?;
            tokens.push(Token {
                policy: asset.policy_id.0,
                name,
                quantity: asset.quantity.0,
            });
        }
        // In one order whatever the indexer's, so that two indexers read
        // side by side agree on an output whose tokens they list in turn.
        tokens.sort_by(|a, b| (a.policy, &a.name).cmp(&(b.policy, &b.name)));
        let inline_datum = match row.inline_datum {
            None => None,
            Some(datum) if datum.bytes.len() > MAX_DATUM_LEN.saturating_mul(2) => None,
            Some(datum) => Some(
                hex::decode(&datum.bytes)
                    .map_err(|_| bad("an inline datum that is not hexadecimal"))?,
            ),
        };
        kept = tokens
            .iter()
            .map(|token| token.name.len().saturating_add(MIN_TOKEN_LEN))
            .chain(inline_datum.as_ref().map(Vec::len))
            .fold(kept.saturating_add(MIN_OUTPUT_LEN), usize::saturating_add);
        if kept > MAX_TX_CBOR_LEN {
            return Err(bad("outputs longer than a transaction can be"));
        }
        outputs.push(TxOutput {
            index: u32::try_from(row.tx_index.0)
                .map_err(|_| bad("an output index out of range"))?,
            payment,
            lovelace: row.value.0,
            tokens,
            inline_datum,
        });
    }
    outputs.sort_by_key(|output| output.index);
    let distinct = outputs
        .windows(2)
        .all(|pair| matches!(pair, [first, second] if first.index < second.index));
    if distinct {
        Ok(outputs)
    } else {
        Err(bad("two outputs with one index"))
    }
}

/// What is read from a transaction's own bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
struct TxParts {
    /// Whether the transaction's scripts passed. A transaction of an era
    /// without the flag has none that can fail.
    valid: bool,
    /// Field 0 of the body: the ordinary spending inputs, in the body's
    /// order.
    inputs: Vec<OutputRef>,
    /// Field 14 of the body: the required signers, in the body's order.
    /// Empty if the body has no such field.
    required_signers: Vec<Hash28>,
}

/// Reads a transaction from its CBOR, which has to be the transaction with
/// the identifier `tx_hash`: the Blake2b-256 hash of its body's bytes.
///
/// A transaction is an array of its body, its witnesses, from the Alonzo
/// era on a flag that says whether its scripts passed, and its auxiliary
/// data. Only the body's fields 0 and 14 and the flag are read; the rest
/// is passed over. Nothing may follow the transaction.
///
/// The rule for what is refused: every way of writing a transaction that
/// the ledger reads is read here, and only what the ledger cannot read is
/// refused. A transaction the ledger applied and this refused would stop
/// the reader at its block for good, and anyone can pay a watched address.
/// So the transaction, its body, each set and each input may state a
/// length or end with a break, a set may stand under tag 258, a number
/// may be written longer than it needs, and what is refused is what no
/// ledger decoder takes: an input that is not two items, an identifier or
/// a key hash that is not of its length, a field twice, another tag.
fn decode_tx(cbor: &[u8], tx_hash: &Hash32) -> Result<TxParts, &'static str> {
    const NOT_A_TX: &str = "bytes that are not a transaction";
    let mut decoder = Decoder::new(cbor);
    let stated = decoder.array().map_err(|_| NOT_A_TX)?;

    let start = decoder.position();
    let (inputs, required_signers) = decode_body(&mut decoder)?;
    let body = cbor.get(start..decoder.position()).ok_or(NOT_A_TX)?;
    if Blake2b256::digest(body).as_slice() != tx_hash {
        return Err("a transaction other than the one asked for");
    }

    decoder.skip().map_err(|_| NOT_A_TX)?;
    let flagged = decoder.datatype().map_err(|_| NOT_A_TX)? == Type::Bool;
    let valid = if flagged {
        decoder.bool().map_err(|_| NOT_A_TX)?
    } else {
        true
    };
    decoder.skip().map_err(|_| NOT_A_TX)?;
    match stated {
        Some(items) if items == if flagged { 4 } else { 3 } => {}
        Some(_) => return Err(NOT_A_TX),
        None => end_of_indefinite(&mut decoder).ok_or(NOT_A_TX)?,
    }
    if decoder.position() != cbor.len() {
        return Err("bytes after the transaction");
    }
    Ok(TxParts {
        valid,
        inputs,
        required_signers,
    })
}

/// Reads fields 0 and 14 of a transaction body and passes over the rest.
/// The body has to have field 0, and neither field twice.
fn decode_body(decoder: &mut Decoder<'_>) -> Result<(Vec<OutputRef>, Vec<Hash28>), &'static str> {
    const NOT_A_BODY: &str = "a transaction body that cannot be read";
    let mut inputs = None;
    let mut signers = None;
    let mut remaining = decoder.map().map_err(|_| NOT_A_BODY)?;
    loop {
        match &mut remaining {
            Some(0) => break,
            Some(entries) => *entries -= 1,
            None => {
                if end_of_indefinite(decoder).is_some() {
                    break;
                }
            }
        }
        match decoder.u64().map_err(|_| NOT_A_BODY)? {
            0 if inputs.is_none() => inputs = Some(decode_set(decoder, decode_input)?),
            14 if signers.is_none() => signers = Some(decode_set(decoder, decode_key_hash)?),
            0 | 14 => return Err("a transaction body with a field twice"),
            _ => decoder.skip().map_err(|_| NOT_A_BODY)?,
        }
    }
    let inputs = inputs.ok_or("a transaction body without inputs")?;
    Ok((inputs, signers.unwrap_or_default()))
}

/// The elements of a set: an array, which the Conway era may put under
/// tag 258. Elements are read as they come and never reserved for from the
/// count the array states.
fn decode_set<T>(
    decoder: &mut Decoder<'_>,
    element: fn(&mut Decoder<'_>) -> Option<T>,
) -> Result<Vec<T>, &'static str> {
    const NOT_A_SET: &str = "a set in the transaction body that cannot be read";
    const SET_TAG: u64 = 258;
    if decoder.datatype().map_err(|_| NOT_A_SET)? == Type::Tag
        && decoder.tag().map_err(|_| NOT_A_SET)?.as_u64() != SET_TAG
    {
        return Err(NOT_A_SET);
    }
    let mut elements = Vec::new();
    let mut remaining = decoder.array().map_err(|_| NOT_A_SET)?;
    loop {
        match &mut remaining {
            Some(0) => break,
            Some(count) => *count -= 1,
            None => {
                if end_of_indefinite(decoder).is_some() {
                    break;
                }
            }
        }
        elements.push(element(decoder).ok_or(NOT_A_SET)?);
    }
    Ok(elements)
}

/// A transaction input: the identifier of a transaction and the index of
/// one of its outputs. The ledger reads it as a record of two items, which
/// states its length or ends with a break.
fn decode_input(decoder: &mut Decoder<'_>) -> Option<OutputRef> {
    let stated = decoder.array().ok()?;
    if stated.is_some_and(|items| items != 2) {
        return None;
    }
    let tx_id = decoder.bytes().ok()?.try_into().ok()?;
    let index = u32::try_from(decoder.u64().ok()?).ok()?;
    if stated.is_none() {
        end_of_indefinite(decoder)?;
    }
    Some(OutputRef { tx_id, index })
}

fn decode_key_hash(decoder: &mut Decoder<'_>) -> Option<Hash28> {
    decoder.bytes().ok()?.try_into().ok()
}

/// Passes over the break that ends an item of indefinite length, if the
/// decoder stands at one.
fn end_of_indefinite(decoder: &mut Decoder<'_>) -> Option<()> {
    if decoder.datatype().ok()? == Type::Break {
        decoder.set_position(decoder.position().checked_add(1)?);
        Some(())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use minicbor::data::Tag;
    use minicbor::Encoder;
    use proptest::prelude::*;

    use super::{
        assemble, check_base_url, decode_tx, digits_u64, next_wait, parse_genesis, parse_rows,
        parse_tip, slot_length_ms, Blake2b256, BlockRow, EpochParamsRow, Fraction, Hex,
        KoiosClient, KoiosConfig, KoiosConfigError, Num, TipRow, TxCborRow, TxInfoRow, TxParts,
        TxRefRow, MAX_ATTEMPTS, MAX_DATUM_LEN, MAX_PAGE_SIZE, MAX_TIMEOUT, MAX_TX_BATCH,
        MAX_TX_CBOR_LEN, MAX_WAIT,
    };
    use crate::chain::{devnet, ChainError, Hash28, Hash32, OutputRef};
    use blake2::Digest;

    // ---- the address policy ----------------------------------------------

    #[test]
    fn an_https_address_and_a_loopback_http_address_are_accepted() {
        let accepted = [
            ("https://indexer.example", "https://indexer.example"),
            ("https://indexer.example/", "https://indexer.example"),
            (
                "https://indexer.example/api/v1",
                "https://indexer.example/api/v1",
            ),
            (
                "https://indexer.example/api/v1//",
                "https://indexer.example/api/v1",
            ),
            (
                "https://indexer.example:8443/api",
                "https://indexer.example:8443/api",
            ),
            ("https://10.0.0.7:8443", "https://10.0.0.7:8443"),
            ("https://[2001:db8::7]/api", "https://[2001:db8::7]/api"),
            ("https://localhost", "https://localhost"),
            ("http://127.0.0.1", "http://127.0.0.1"),
            (
                "http://127.0.0.1:53000/api/v1",
                "http://127.0.0.1:53000/api/v1",
            ),
            ("http://127.8.9.10:1", "http://127.8.9.10:1"),
            ("http://[::1]:65535/", "http://[::1]:65535"),
        ];
        for (address, kept) in accepted {
            assert_eq!(check_base_url(address), Ok(kept.to_owned()), "{address}");
        }
    }

    #[test]
    fn an_address_without_one_of_the_two_schemes_is_refused() {
        for address in [
            "",
            "indexer.example",
            "ftp://indexer.example",
            "HTTPS://indexer.example",
            "https:/indexer.example",
            "https:indexer.example",
            " https://indexer.example",
            "//indexer.example",
        ] {
            assert_eq!(
                check_base_url(address),
                Err(KoiosConfigError::Scheme),
                "{address}"
            );
        }
    }

    /// Over `http://` only a loopback address written out passes. A name
    /// is not one, whatever it resolves to, and neither is a way of
    /// writing an address that some resolvers read as one.
    #[test]
    fn an_http_address_that_is_not_a_loopback_address_written_out_is_refused() {
        for address in [
            "http://indexer.example",
            "http://localhost",
            "http://localhost:8080/api",
            "http://10.0.0.7",
            "http://192.168.1.10:8080",
            "http://0.0.0.0",
            "http://128.0.0.1",
            "http://126.255.255.255",
            "http://127.0.0.1.example",
            "http://127.1",
            "http://2130706433",
            "http://0x7f.0.0.1",
            "http://[::2]",
            "http://[::ffff:127.0.0.1]",
            "http://[2001:db8::1]:80",
        ] {
            assert_eq!(
                check_base_url(address),
                Err(KoiosConfigError::NotLoopback),
                "{address}"
            );
        }
    }

    #[test]
    fn an_address_that_is_more_than_a_host_a_port_and_a_path_is_refused() {
        for address in [
            "https://",
            "https:///api",
            "https://user@indexer.example",
            "https://user:secret@indexer.example",
            "http://127.0.0.1@indexer.example",
            "http://127.0.0.1:80@indexer.example",
            "https://indexer.example?select=hash",
            "https://indexer.example/api?select=hash",
            "https://indexer.example/api#tip",
            "https://indexer.example#tip",
            "https://indexer.example:0",
            "https://indexer.example:65536",
            "https://indexer.example:",
            "https://indexer.example:80a",
            "https://indexer.example:+80",
            "https://indexer..example",
            "https://.indexer.example",
            "https://indexer example",
            "https://indexer.example/a//b",
            "https://indexer.example/../admin",
            "https://indexer.example/./api",
            "https://indexer.example/api/%2e%2e",
            "https://indexer.example/a b",
            "https://indexer.example\\api",
            "https://indexer.example/api\\v1",
            "https://ind\u{e9}xer.example",
            "https://indexer.example\t",
            "https://indexer.example/api\n",
            "http://127.0.0.1\r\n",
            "https://[::1",
            "https://[::1]x",
            "https://[indexer.example]",
            "https://[::1]:",
            "https://::1",
        ] {
            assert!(
                matches!(check_base_url(address), Err(KoiosConfigError::Form(_))),
                "{address}: {:?}",
                check_base_url(address)
            );
        }
    }

    proptest! {
        /// Over `http://` an IPv4 address passes exactly when it is in
        /// 127.0.0.0/8; over `https://` every address passes.
        #[test]
        fn of_the_ipv4_addresses_only_loopback_passes_over_http(
            octets in any::<[u8; 4]>(),
            port in prop::option::of(1_u16..),
        ) {
            let [a, b, c, d] = octets;
            let port = port.map(|port| format!(":{port}")).unwrap_or_default();
            let over_http = check_base_url(&format!("http://{a}.{b}.{c}.{d}{port}/api"));
            if a == 127 {
                prop_assert_eq!(over_http, Ok(format!("http://{a}.{b}.{c}.{d}{port}/api")));
            } else {
                prop_assert_eq!(over_http, Err(KoiosConfigError::NotLoopback));
            }
            let over_https = check_base_url(&format!("https://{a}.{b}.{c}.{d}{port}/api"));
            prop_assert!(over_https.is_ok());
        }

        /// Whatever the text, the check answers, and what it accepts it
        /// accepts again unchanged.
        #[test]
        fn an_accepted_address_is_accepted_again_as_it_is(address in "\\PC{0,60}") {
            for scheme in ["", "http://", "https://"] {
                if let Ok(kept) = check_base_url(&format!("{scheme}{address}")) {
                    prop_assert_eq!(check_base_url(&kept), Ok(kept.clone()));
                    prop_assert!(kept.is_ascii());
                    prop_assert!(!kept.contains(['@', '?', '#', '\\', ' ']));
                }
            }
        }

        /// An address put together from parts the policy allows is
        /// accepted exactly when it is `https://` or its host is a
        /// loopback address, and is kept as it was written, without its
        /// trailing slashes.
        #[test]
        fn an_address_of_allowed_parts_is_kept_as_written(parts in any_address()) {
            let written = parts.written();
            let expected = if parts.https || parts.host.1 {
                Ok(parts.kept())
            } else {
                Err(KoiosConfigError::NotLoopback)
            };
            prop_assert_eq!(check_base_url(&written), expected, "{}", written);
        }

        /// The same address with one character put in at any place: the
        /// check answers, and what it accepts it accepts again unchanged.
        #[test]
        fn an_address_with_a_character_put_in_is_answered(
            parts in any_address(),
            at in any::<prop::sample::Index>(),
            noise in prop_oneof![
                any::<char>(),
                prop::sample::select("/:@?#[]. \\%-_~a7\t\n".chars().collect::<Vec<_>>()),
            ],
        ) {
            let mut written = parts.written();
            written.insert(at.index(written.len() + 1), noise);
            if let Ok(kept) = check_base_url(&written) {
                prop_assert_eq!(check_base_url(&kept), Ok(kept.clone()), "{}", written);
                prop_assert!(kept.is_ascii());
                prop_assert!(!kept.contains(['@', '?', '#', '\\', ' ']));
                prop_assert!(!kept.ends_with('/'));
            }
        }
    }

    /// An address in its parts, each of which the policy allows.
    #[derive(Clone, Debug)]
    struct Address {
        https: bool,
        /// The host as it is written, and whether it is a loopback
        /// address.
        host: (String, bool),
        port: Option<u16>,
        segments: Vec<String>,
        trailing_slashes: usize,
    }

    impl Address {
        fn kept(&self) -> String {
            let scheme = if self.https { "https" } else { "http" };
            let port = self.port.map(|port| format!(":{port}")).unwrap_or_default();
            let mut kept = format!("{scheme}://{}{port}", self.host.0);
            for segment in &self.segments {
                kept.push('/');
                kept.push_str(segment);
            }
            kept
        }

        fn written(&self) -> String {
            format!("{}{}", self.kept(), "/".repeat(self.trailing_slashes))
        }
    }

    fn any_address() -> impl Strategy<Value = Address> {
        // A name begins with a letter here, so that it is never read as
        // an IPv4 address.
        let name = prop::collection::vec("[a-zA-Z][a-zA-Z0-9-]{0,8}", 1..4)
            .prop_map(|labels| (labels.join("."), false));
        let v4 = prop_oneof![
            any::<[u8; 4]>(),
            any::<[u8; 3]>().prop_map(|[b, c, d]| [127, b, c, d])
        ]
        .prop_map(|octets| {
            let address = std::net::Ipv4Addr::from(octets);
            (address.to_string(), address.is_loopback())
        });
        let v6 =
            prop_oneof![any::<[u16; 8]>(), Just([0, 0, 0, 0, 0, 0, 0, 1])].prop_map(|groups| {
                let address = std::net::Ipv6Addr::from(groups);
                (format!("[{address}]"), address.is_loopback())
            });
        let segment = "[A-Za-z0-9._~-]{1,6}".prop_filter("a relative segment", |segment| {
            segment != "." && segment != ".."
        });
        (
            any::<bool>(),
            prop_oneof![name, v4, v6],
            prop::option::of(1_u16..),
            prop::collection::vec(segment, 0..4),
            0_usize..3,
        )
            .prop_map(|(https, host, port, segments, trailing_slashes)| Address {
                https,
                host,
                port,
                segments,
                trailing_slashes,
            })
    }

    #[test]
    fn the_token_is_not_shown() {
        let mut config = KoiosConfig::new("https://indexer.example", 2);
        config.bearer_token = Some("a-secret-token".to_owned());
        assert!(!format!("{config:?}").contains("a-secret-token"));
        let client = KoiosClient::new(config).expect("a client");
        assert!(!format!("{client:?}").contains("a-secret-token"));
    }

    /// The wait before each further attempt doubles, up to its greatest
    /// value, so that all the waits of one request add up to at most that
    /// value once for each attempt.
    #[test]
    fn the_wait_doubles_up_to_its_greatest_value() {
        let second = Duration::from_secs(1);
        assert_eq!(next_wait(second), Duration::from_secs(2));
        assert_eq!(next_wait(Duration::ZERO), Duration::ZERO);
        assert_eq!(next_wait(Duration::from_secs(20)), MAX_WAIT);
        assert_eq!(next_wait(MAX_WAIT), MAX_WAIT);
        let mut wait = Duration::from_millis(500);
        let mut total = Duration::ZERO;
        for _ in 1..MAX_ATTEMPTS {
            total += wait;
            wait = next_wait(wait);
        }
        assert!(total <= MAX_WAIT * MAX_ATTEMPTS, "{total:?}");
    }

    #[test]
    fn the_defaults_are_those_stated() {
        let config = KoiosConfig::new("https://indexer.example", 2);
        assert_eq!(config.timeout, Duration::from_secs(20));
        assert_eq!(config.page_size, 1000);
        assert_eq!(config.tx_batch, 50);
        assert_eq!(config.max_body_bytes, 32 * 1024 * 1024);
        assert_eq!(config.max_range_txs, 100_000);
        assert_eq!(config.max_range_bytes, 256 * 1024 * 1024);
        assert_eq!(config.attempts, 5);
        assert_eq!(config.backoff, Duration::from_millis(500));
        assert_eq!(config.bearer_token, None);
        // A batch of transactions of the greatest length fits an answer.
        let batch = config.tx_batch * MAX_TX_CBOR_LEN * 2;
        assert!((batch as u64) < config.max_body_bytes);
    }

    /// Each setting with a greatest value is taken at it and refused one
    /// above it.
    #[test]
    fn a_limit_is_held_to_its_maximum() {
        type Set = fn(&mut KoiosConfig, bool);
        let cases: [(&str, Set); 5] = [
            ("timeout", |config, over| {
                config.timeout = MAX_TIMEOUT + Duration::from_nanos(u64::from(over));
            }),
            ("backoff", |config, over| {
                config.backoff = MAX_WAIT + Duration::from_nanos(u64::from(over));
            }),
            ("page_size", |config, over| {
                config.page_size = MAX_PAGE_SIZE + usize::from(over);
            }),
            ("tx_batch", |config, over| {
                config.tx_batch = MAX_TX_BATCH + usize::from(over);
            }),
            ("attempts", |config, over| {
                config.attempts = MAX_ATTEMPTS + u32::from(over);
            }),
        ];
        for (name, set) in cases {
            let mut config = KoiosConfig::new("https://indexer.example", 2);
            set(&mut config, false);
            assert_eq!(KoiosClient::new(config).err(), None, "{name}");
            let mut config = KoiosConfig::new("https://indexer.example", 2);
            set(&mut config, true);
            assert_eq!(
                KoiosClient::new(config).err(),
                Some(KoiosConfigError::Limit(name))
            );
        }
    }

    #[test]
    fn the_datum_limit_is_the_devnet_chain_s() {
        assert_eq!(MAX_DATUM_LEN, devnet::MAX_DATUM_LEN);
        assert_eq!(MAX_DATUM_LEN, 16 * 1024);
    }

    // ---- numbers and bytes -------------------------------------------------

    fn num(json: &str) -> Option<u64> {
        serde_json::from_str::<Num>(json).ok().map(|num| num.0)
    }

    #[test]
    fn a_number_is_a_json_number_or_its_digits() {
        assert_eq!(num("0"), Some(0));
        assert_eq!(num("70070599"), Some(70_070_599));
        assert_eq!(num("\"5000000\""), Some(5_000_000));
        assert_eq!(num("18446744073709551615"), Some(u64::MAX));
        assert_eq!(num("\"18446744073709551615\""), Some(u64::MAX));
        assert_eq!(num("\"007\""), Some(7));
        for refused in [
            "-1",
            "1.5",
            "1e3",
            "18446744073709551616",
            "\"18446744073709551616\"",
            "\"\"",
            "\" 5\"",
            "\"+5\"",
            "\"-5\"",
            "\"5.0\"",
            "\"0x10\"",
            "\"\u{0665}\"",
            "\"000000000000000000001\"",
            "null",
            "true",
            "[5]",
            "{}",
        ] {
            assert_eq!(num(refused), None, "{refused}");
        }
    }

    proptest! {
        #[test]
        fn every_number_of_64_bits_is_read_in_both_forms(value in any::<u64>()) {
            prop_assert_eq!(num(&value.to_string()), Some(value));
            prop_assert_eq!(num(&format!("\"{value}\"")), Some(value));
            prop_assert_eq!(digits_u64(&value.to_string()), Some(value));
        }
    }

    #[test]
    fn a_hash_is_exactly_its_length_in_hexadecimal() {
        let read = |json: &str| serde_json::from_str::<Hex<4>>(json).ok().map(|hex| hex.0);
        assert_eq!(read("\"00a1B2ff\""), Some([0x00, 0xa1, 0xb2, 0xff]));
        for refused in [
            "\"00a1b2\"",
            "\"00a1b2ff00\"",
            "\"00a1b2f\"",
            "\"00a1b2fg\"",
            "\"0x00a1b2\"",
            "\"\"",
            "null",
            "41394",
        ] {
            assert_eq!(read(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_fraction_is_a_decimal_above_zero_and_at_most_one() {
        let parts = |text: &str| {
            Fraction::from_decimal(text).map(|f| (f.numerator(), f.denominator().get()))
        };
        assert_eq!(parts("0.05"), Some((5, 100)));
        assert_eq!(parts("0.5"), Some((5, 10)));
        assert_eq!(parts("1"), Some((1, 1)));
        assert_eq!(parts("1.0"), Some((10, 10)));
        assert_eq!(
            parts("0.000000000000000001"),
            Some((1, 1_000_000_000_000_000_000))
        );
        for refused in [
            "0",
            "0.0",
            "1.01",
            "2",
            "",
            ".5",
            "0.",
            "1.",
            "0.5x",
            "-0.5",
            "5e-2",
            "0.0000000000000000001",
            "0,05",
        ] {
            assert_eq!(parts(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_slot_length_in_seconds_is_read_as_milliseconds() {
        let ms = |text: &str| slot_length_ms(text).map(std::num::NonZeroU64::get);
        assert_eq!(ms("1"), Some(1000));
        assert_eq!(ms("20"), Some(20_000));
        assert_eq!(ms("0.2"), Some(200));
        assert_eq!(ms("1.5"), Some(1500));
        assert_eq!(ms("0.001"), Some(1));
        for refused in [
            "0",
            "0.000",
            "0.0001",
            "",
            "-1",
            "1s",
            "1.",
            ".5",
            "18446744073709551615",
        ] {
            assert_eq!(ms(refused), None, "{refused}");
        }
    }

    // ---- the tip and the genesis ----------------------------------------------

    fn recorded(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/koios")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    }

    #[test]
    fn a_tip_has_a_height_under_one_of_its_two_names() {
        let now = parse_tip(&recorded("tip.json")).expect("a tip");
        let before = parse_tip(&recorded("tip_before_1_3_2.json")).expect("a tip");
        assert_eq!(now, before);
        assert_eq!(now.block.height, 3_000_012);
        assert_eq!(now.unix_ms, 1_736_726_599_000);

        let neither = br#"[{"hash":"20f2e3aeac633283b050fd42a85ff6e7febc97762664270f5dabd3d09a4ac49a","abs_slot":7,"block_time":9}]"#;
        assert!(matches!(parse_tip(neither), Err(ChainError::Malformed(_))));
        let null = br#"[{"hash":"20f2e3aeac633283b050fd42a85ff6e7febc97762664270f5dabd3d09a4ac49a","abs_slot":7,"block_time":9,"block_no":null}]"#;
        assert!(matches!(parse_tip(null), Err(ChainError::Malformed(_))));
        // A time that does not fit milliseconds in 64 bits.
        let late = br#"[{"hash":"20f2e3aeac633283b050fd42a85ff6e7febc97762664270f5dabd3d09a4ac49a","abs_slot":7,"block_time":18446744073709552,"block_height":1}]"#;
        assert!(matches!(parse_tip(late), Err(ChainError::Malformed(_))));
    }

    #[test]
    fn a_genesis_states_values_a_network_can_have() {
        let genesis = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut rows: serde_json::Value =
                serde_json::from_slice(&recorded("genesis.json")).expect("JSON");
            edit(&mut rows[0]);
            parse_genesis(&serde_json::to_vec(&rows).expect("JSON"))
        };
        assert!(genesis(&|_| {}).is_ok());
        let refused: [&dyn Fn(&mut serde_json::Value); 7] = [
            &|row| row["networkmagic"] = "4294967296".into(),
            &|row| row["epochlength"] = "0".into(),
            &|row| row["slotlength"] = "0".into(),
            &|row| row["slotlength"] = 1.into(),
            &|row| row["activeslotcoeff"] = "0".into(),
            &|row| row["activeslotcoeff"] = "1.5".into(),
            &|row| row["securityparam"] = "many".into(),
        ];
        for (number, edit) in refused.into_iter().enumerate() {
            assert!(
                matches!(genesis(edit), Err(ChainError::Malformed(_))),
                "case {number}"
            );
        }
    }

    // ---- a transaction's own bytes ----------------------------------------------

    /// How a test transaction is written.
    #[derive(Clone, Debug)]
    struct Shape {
        inputs: Vec<OutputRef>,
        collateral: Vec<OutputRef>,
        reference: Vec<OutputRef>,
        /// `None` writes no field 14.
        signers: Option<Vec<Hash28>>,
        /// Sets under tag 258, as the Conway era may write them.
        tagged: bool,
        /// The body and its arrays of indefinite length.
        indefinite: bool,
        /// Each input, a pair, of indefinite length.
        indefinite_pairs: bool,
        /// The flag beside the body; `None` writes a transaction of an
        /// era without one.
        valid: Option<bool>,
    }

    impl Shape {
        fn plain(inputs: Vec<OutputRef>) -> Self {
            Self {
                inputs,
                collateral: Vec::new(),
                reference: Vec::new(),
                signers: None,
                tagged: false,
                indefinite: false,
                indefinite_pairs: false,
                valid: Some(true),
            }
        }

        fn set(
            &self,
            body: &mut Vec<u8>,
            write: &dyn Fn(&mut Encoder<&mut Vec<u8>>),
            count: usize,
        ) {
            let mut encoder = Encoder::new(body);
            if self.tagged {
                encoder.tag(Tag::new(258)).expect("a vector");
            }
            if self.indefinite {
                encoder.begin_array().expect("a vector");
                write(&mut encoder);
                encoder.end().expect("a vector");
            } else {
                encoder.array(count as u64).expect("a vector");
                write(&mut encoder);
            }
        }

        fn inputs_into(&self, body: &mut Vec<u8>, inputs: &[OutputRef]) {
            self.set(
                body,
                &|encoder| {
                    for input in inputs {
                        if self.indefinite_pairs {
                            encoder
                                .begin_array()
                                .and_then(|e| e.bytes(&input.tx_id))
                                .and_then(|e| e.u32(input.index))
                                .and_then(|e| e.end())
                                .expect("a vector");
                        } else {
                            encoder
                                .array(2)
                                .and_then(|e| e.bytes(&input.tx_id))
                                .and_then(|e| e.u32(input.index))
                                .expect("a vector");
                        }
                    }
                },
                inputs.len(),
            );
        }

        fn body(&self) -> Vec<u8> {
            let mut fields: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut field = Vec::new();
            self.inputs_into(&mut field, &self.inputs);
            fields.push((0, field));
            // Outputs and a fee: a list with one legacy output, and 170000.
            fields.push((1, vec![0x81, 0x82, 0x41, 0x61, 0x01]));
            fields.push((2, vec![0x1a, 0x00, 0x02, 0x98, 0x10]));
            if !self.collateral.is_empty() {
                let mut field = Vec::new();
                self.inputs_into(&mut field, &self.collateral);
                fields.push((13, field));
            }
            if let Some(signers) = &self.signers {
                let mut field = Vec::new();
                self.set(
                    &mut field,
                    &|encoder| {
                        for signer in signers {
                            encoder.bytes(signer).expect("a vector");
                        }
                    },
                    signers.len(),
                );
                fields.push((14, field));
            }
            if !self.reference.is_empty() {
                let mut field = Vec::new();
                self.inputs_into(&mut field, &self.reference);
                fields.push((18, field));
            }
            let mut body = Vec::new();
            if self.indefinite {
                body.push(0xbf);
            } else {
                Encoder::new(&mut body)
                    .map(fields.len() as u64)
                    .expect("a vector");
            }
            for (key, value) in fields {
                Encoder::new(&mut body).u8(key).expect("a vector");
                body.extend_from_slice(&value);
            }
            if self.indefinite {
                body.push(0xff);
            }
            body
        }

        /// The transaction and its identifier.
        fn written(&self) -> (Vec<u8>, Hash32) {
            let body = self.body();
            let hash: Hash32 = Blake2b256::digest(&body).into();
            (around(&body, self.valid), hash)
        }
    }

    /// A transaction around `body`: no witnesses, the flag if there is
    /// one, no auxiliary data.
    fn around(body: &[u8], valid: Option<bool>) -> Vec<u8> {
        let mut cbor = vec![if valid.is_some() { 0x84 } else { 0x83 }];
        cbor.extend_from_slice(body);
        cbor.push(0xa0);
        match valid {
            Some(true) => cbor.push(0xf5),
            Some(false) => cbor.push(0xf4),
            None => {}
        }
        cbor.push(0xf6);
        cbor
    }

    fn input(n: u8, index: u32) -> OutputRef {
        OutputRef {
            tx_id: [n; 32],
            index,
        }
    }

    #[test]
    fn the_inputs_the_signers_and_the_flag_are_read_from_a_transaction() {
        let mut shape = Shape::plain(vec![input(7, 1), input(3, 0), input(7, 0)]);
        shape.signers = Some(vec![[0xaa; 28], [0x11; 28]]);
        let (cbor, hash) = shape.written();
        assert_eq!(
            decode_tx(&cbor, &hash),
            Ok(TxParts {
                valid: true,
                // In the body's order, which the reader does not change.
                inputs: vec![input(7, 1), input(3, 0), input(7, 0)],
                required_signers: vec![[0xaa; 28], [0x11; 28]],
            })
        );
    }

    #[test]
    fn a_transaction_without_required_signers_has_none() {
        let (cbor, hash) = Shape::plain(vec![input(1, 0)]).written();
        let parts = decode_tx(&cbor, &hash).expect("a transaction");
        assert_eq!(parts.required_signers, Vec::<Hash28>::new());
    }

    #[test]
    fn the_flag_says_whether_the_scripts_passed() {
        let mut shape = Shape::plain(vec![input(1, 0)]);
        shape.valid = Some(false);
        let (cbor, hash) = shape.written();
        assert!(!decode_tx(&cbor, &hash).expect("a transaction").valid);
        // A transaction of an era before the flag has no script to fail.
        shape.valid = None;
        let (cbor, hash) = shape.written();
        assert!(decode_tx(&cbor, &hash).expect("a transaction").valid);
    }

    #[test]
    fn a_transaction_is_held_to_the_identifier_asked_for() {
        let (cbor, hash) = Shape::plain(vec![input(1, 0)]).written();
        let (_, other) = Shape::plain(vec![input(1, 1)]).written();
        assert!(decode_tx(&cbor, &hash).is_ok());
        assert_eq!(
            decode_tx(&cbor, &other),
            Err("a transaction other than the one asked for")
        );
    }

    /// The identifier is the hash of the body alone: the flag and the
    /// witnesses are not under it.
    #[test]
    fn the_identifier_is_the_hash_of_the_body() {
        let body = Shape::plain(vec![input(1, 0)]).body();
        let hash: Hash32 = Blake2b256::digest(&body).into();
        assert!(decode_tx(&around(&body, Some(true)), &hash).is_ok());
        assert!(decode_tx(&around(&body, Some(false)), &hash).is_ok());
        let mut cbor = around(&body, Some(true));
        let whole: Hash32 = Blake2b256::digest(&cbor).into();
        assert!(decode_tx(&cbor, &whole).is_err());
        // A byte of the body changed is another body.
        cbor[5] ^= 1;
        assert!(decode_tx(&cbor, &hash).is_err());
    }

    #[test]
    fn what_is_not_one_transaction_is_refused() {
        let shape = Shape::plain(vec![input(1, 0)]);
        let body = shape.body();
        let hash: Hash32 = Blake2b256::digest(&body).into();
        let (cbor, _) = shape.written();

        let mut trailing = cbor.clone();
        trailing.push(0x00);
        assert_eq!(
            decode_tx(&trailing, &hash),
            Err("bytes after the transaction")
        );

        // Five items, two items, and a flag where three items leave none.
        let mut five = cbor.clone();
        five[0] = 0x85;
        five.push(0xf6);
        let mut two = vec![0x82];
        two.extend_from_slice(&body);
        two.push(0xa0);
        let mut flagged_three = vec![0x83];
        flagged_three.extend_from_slice(&body);
        flagged_three.extend_from_slice(&[0xa0, 0xf5]);
        // The right items under a count that is not theirs: five stated
        // and three stated around four, four stated around three.
        let mut states_five = cbor.clone();
        states_five[0] = 0x85;
        let mut states_three = cbor.clone();
        states_three[0] = 0x83;
        let mut states_four = around(&body, None);
        states_four[0] = 0x84;
        // The transaction without its last item, and one whose first
        // item is a number where the body belongs.
        let cut_short = cbor[..cbor.len() - 1].to_vec();
        let no_body = vec![0x84, 0x00, 0xa0, 0xf5, 0xf6];
        for wrong in [
            five,
            two,
            flagged_three,
            states_five,
            states_three,
            states_four,
            cut_short,
            no_body,
            Vec::new(),
            vec![0xf6],
            body.clone(),
        ] {
            assert!(decode_tx(&wrong, &hash).is_err(), "{}", hex::encode(&wrong));
        }
    }

    #[test]
    fn a_transaction_of_indefinite_length_is_read() {
        let body = Shape::plain(vec![input(1, 0)]).body();
        let hash: Hash32 = Blake2b256::digest(&body).into();
        let mut cbor = vec![0x9f];
        cbor.extend_from_slice(&body);
        cbor.extend_from_slice(&[0xa0, 0xf4, 0xf6, 0xff]);
        let parts = decode_tx(&cbor, &hash).expect("a transaction");
        assert!(!parts.valid);
        // Without its break it does not end.
        cbor.pop();
        assert!(decode_tx(&cbor, &hash).is_err());
    }

    /// The ledger reads an input as a record, which may be written with
    /// indefinite length: the two items and a break. A transaction with
    /// such an input is on the chain like any other.
    #[test]
    fn an_input_of_indefinite_length_is_read() {
        // One input in a set of definite length: `9f`, the identifier, the
        // index, `ff`.
        let mut field = vec![0x81, 0x9f, 0x58, 0x20];
        field.extend_from_slice(&[9; 32]);
        field.extend_from_slice(&[0x00, 0xff]);
        let (cbor, hash) = body_of(&[(0, &field), (2, &[0x00])]);
        assert_eq!(
            decode_tx(&cbor, &hash).map(|parts| parts.inputs),
            Ok(vec![input(9, 0)])
        );

        // Every way of writing at once: the body, the sets and the pairs
        // of indefinite length, the sets under their tag.
        let mut shape = Shape::plain(vec![input(7, 1), input(3, 0)]);
        shape.collateral = vec![input(5, 5)];
        shape.reference = vec![input(6, 6)];
        shape.signers = Some(vec![[0xaa; 28]]);
        shape.tagged = true;
        shape.indefinite = true;
        shape.indefinite_pairs = true;
        let (cbor, hash) = shape.written();
        assert_eq!(
            decode_tx(&cbor, &hash),
            Ok(TxParts {
                valid: true,
                inputs: vec![input(7, 1), input(3, 0)],
                required_signers: vec![[0xaa; 28]],
            })
        );
    }

    /// The ledger's decoder takes a number written in more bytes than it
    /// needs, so a field's key and an input's index may be.
    #[test]
    fn a_number_written_longer_than_it_needs_is_read() {
        // Field 0 under the key `18 00`, and index 1 as `19 00 01`.
        let mut body = vec![0xa1, 0x18, 0x00, 0x81, 0x82, 0x58, 0x20];
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[0x19, 0x00, 0x01]);
        let hash: Hash32 = Blake2b256::digest(&body).into();
        assert_eq!(
            decode_tx(&around(&body, Some(true)), &hash).map(|parts| parts.inputs),
            Ok(vec![input(9, 1)])
        );
    }

    /// A body written by hand, from its fields.
    fn body_of(fields: &[(u8, &[u8])]) -> (Vec<u8>, Hash32) {
        let mut body = Vec::new();
        Encoder::new(&mut body)
            .map(fields.len() as u64)
            .expect("a vector");
        for (key, value) in fields {
            Encoder::new(&mut body).u8(*key).expect("a vector");
            body.extend_from_slice(value);
        }
        let hash: Hash32 = Blake2b256::digest(&body).into();
        (around(&body, Some(true)), hash)
    }

    #[test]
    fn a_body_that_is_not_as_the_ledger_writes_it_is_refused() {
        let one_input: Vec<u8> = {
            let mut field = vec![0x81, 0x82, 0x58, 0x20];
            field.extend_from_slice(&[9; 32]);
            field.push(0x00);
            field
        };
        let (cbor, hash) = body_of(&[(0, &one_input)]);
        assert!(decode_tx(&cbor, &hash).is_ok(), "the control");

        let short_id: Vec<u8> = {
            let mut field = vec![0x81, 0x82, 0x58, 0x1f];
            field.extend_from_slice(&[9; 31]);
            field.push(0x00);
            field
        };
        let wide_index: Vec<u8> = {
            let mut field = vec![0x81, 0x82, 0x58, 0x20];
            field.extend_from_slice(&[9; 32]);
            field.extend_from_slice(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]);
            field
        };
        let three_items: Vec<u8> = {
            let mut field = vec![0x81, 0x83, 0x58, 0x20];
            field.extend_from_slice(&[9; 32]);
            field.extend_from_slice(&[0x00, 0x00]);
            field
        };
        // An input of indefinite length with a third item, with one item,
        // and without its break (the set's break then ends the input and
        // nothing ends the set).
        let three_items_no_count: Vec<u8> = {
            let mut field = vec![0x81, 0x9f, 0x58, 0x20];
            field.extend_from_slice(&[9; 32]);
            field.extend_from_slice(&[0x00, 0x00, 0xff]);
            field
        };
        let one_item_no_count: Vec<u8> = {
            let mut field = vec![0x81, 0x9f, 0x58, 0x20];
            field.extend_from_slice(&[9; 32]);
            field.push(0xff);
            field
        };
        let no_break: Vec<u8> = {
            let mut field = vec![0x9f, 0x9f, 0x58, 0x20];
            field.extend_from_slice(&[9; 32]);
            field.extend_from_slice(&[0x00, 0xff]);
            field
        };
        let other_tag: Vec<u8> = {
            let mut field = vec![0xd9, 0x01, 0x03];
            field.extend_from_slice(&one_input);
            field
        };
        let short_signer: Vec<u8> = {
            let mut field = vec![0x81, 0x58, 0x1b];
            field.extend_from_slice(&[7; 27]);
            field
        };
        let cases: [&[(u8, &[u8])]; 12] = [
            // No inputs at all.
            &[(2, &[0x00])],
            &[(0, &one_input), (0, &one_input)],
            &[(0, &one_input), (14, &[0x80]), (14, &[0x80])],
            &[(0, &short_id)],
            &[(0, &wide_index)],
            &[(0, &three_items)],
            &[(0, &three_items_no_count)],
            &[(0, &one_item_no_count)],
            &[(0, &no_break)],
            &[(0, &other_tag)],
            &[(0, &one_input), (14, &short_signer)],
            // Inputs that are a map.
            &[(0, &[0xa0])],
        ];
        for (number, fields) in cases.into_iter().enumerate() {
            let (cbor, hash) = body_of(fields);
            assert!(decode_tx(&cbor, &hash).is_err(), "case {number}");
        }
    }

    fn any_inputs(max: usize) -> impl Strategy<Value = Vec<OutputRef>> {
        prop::collection::vec(
            (any::<[u8; 32]>(), any::<u32>()).prop_map(|(tx_id, index)| OutputRef { tx_id, index }),
            0..max,
        )
    }

    fn any_shape() -> impl Strategy<Value = Shape> {
        (
            any_inputs(5),
            any_inputs(3),
            any_inputs(3),
            prop::option::of(prop::collection::vec(any::<[u8; 28]>(), 0..4)),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            prop::option::of(any::<bool>()),
        )
            .prop_map(
                |(
                    inputs,
                    collateral,
                    reference,
                    signers,
                    tagged,
                    indefinite,
                    indefinite_pairs,
                    valid,
                )| Shape {
                    inputs,
                    collateral,
                    reference,
                    signers,
                    tagged,
                    indefinite,
                    indefinite_pairs,
                    valid,
                },
            )
    }

    proptest! {
        /// However a transaction is written, what is read are its
        /// spending inputs and its required signers, in its order, and
        /// never a collateral or a reference input.
        #[test]
        fn a_written_transaction_is_read_back(shape in any_shape()) {
            let (cbor, hash) = shape.written();
            let parts = decode_tx(&cbor, &hash);
            prop_assert_eq!(parts, Ok(TxParts {
                valid: shape.valid.unwrap_or(true),
                inputs: shape.inputs.clone(),
                required_signers: shape.signers.clone().unwrap_or_default(),
            }));
        }

        /// No part of a transaction is a transaction, and no bytes make
        /// the reader do anything but answer.
        #[test]
        fn a_transaction_cut_short_is_refused(shape in any_shape(), cut in any::<prop::sample::Index>()) {
            let (cbor, hash) = shape.written();
            let cut = cut.index(cbor.len());
            prop_assert!(decode_tx(&cbor[..cut], &hash).is_err());
        }

        #[test]
        fn any_bytes_are_answered(
            bytes in prop::collection::vec(any::<u8>(), 0..300),
            hash in any::<[u8; 32]>(),
        ) {
            prop_assert!(decode_tx(&bytes, &hash).is_err());
            // The same bytes as a body, under their own hash.
            let own: Hash32 = Blake2b256::digest(&bytes).into();
            let _ = decode_tx(&around(&bytes, Some(true)), &own);
        }

        /// A transaction with one byte changed is either refused or, where
        /// the byte is outside the body, the same transaction.
        #[test]
        fn a_changed_byte_never_gives_other_content(
            shape in any_shape(),
            at in any::<prop::sample::Index>(),
            flip in 1_u8..,
        ) {
            let (mut cbor, hash) = shape.written();
            let expected = decode_tx(&cbor, &hash).expect("a transaction");
            let at = at.index(cbor.len());
            cbor[at] ^= flip;
            if let Ok(parts) = decode_tx(&cbor, &hash) {
                prop_assert_eq!(parts.inputs, expected.inputs);
                prop_assert_eq!(parts.required_signers, expected.required_signers);
            }
        }
    }

    // ---- the answers as bytes ---------------------------------------------------

    proptest! {
        /// No bytes make a parser do anything but answer.
        #[test]
        fn any_answer_is_answered(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
            let _ = parse_tip(&bytes);
            let _ = parse_genesis(&bytes);
            let _ = parse_rows::<TipRow>("/tip", &bytes);
            let _ = parse_rows::<BlockRow>("/blocks", &bytes);
            let _ = parse_rows::<TxRefRow>("/credential_txs", &bytes);
            let _ = parse_rows::<TxInfoRow>("/tx_info", &bytes);
            let _ = parse_rows::<TxCborRow>("/tx_cbor", &bytes);
            let _ = parse_rows::<EpochParamsRow>("/epoch_params", &bytes);
        }

        /// A recorded answer with a part of it replaced is answered: read,
        /// or refused, and never more.
        #[test]
        fn a_damaged_answer_is_answered(
            at in any::<prop::sample::Index>(),
            with in prop::collection::vec(any::<u8>(), 0..12),
        ) {
            let listed = BTreeMap::from([
                (hash_of("c6b1252b450905692e015005d965422f698047f504040eb0397c487bc633b2ce"), 3_000_004),
                (hash_of("9f04e1409827489338af3b5c670a19d8d0f14ea39e2403320a90c311847b56b3"), 3_000_007),
                (hash_of("f2aaaaa92b5e9669f17220b965ca89a208c0f07eefdbfebbd7ea4bac3f6df70f"), 3_000_009),
            ]);
            let batch: Vec<Hash32> = listed.keys().copied().collect();
            let watched = BTreeSet::from([[0x99; 28]]);
            let damage = |mut answer: Vec<u8>| {
                let at = at.index(answer.len());
                let end = (at + with.len()).min(answer.len());
                answer.splice(at..end, with.iter().copied());
                answer
            };
            let info = recorded("tx_info.json");
            let raw = recorded("tx_cbor.json");
            let _ = assemble(&batch, &listed, &watched, &damage(info.clone()), &raw);
            let _ = assemble(&batch, &listed, &watched, &info, &damage(raw));
            let _ = parse_tip(&damage(recorded("tip.json")));
            let _ = parse_genesis(&damage(recorded("genesis.json")));
        }
    }

    fn hash_of(text: &str) -> Hash32 {
        hex::decode(text)
            .expect("hex")
            .try_into()
            .expect("32 bytes")
    }

    /// An error names the endpoint and gives a reason of bounded length,
    /// however long the value was that the parser refused.
    #[test]
    fn an_error_does_not_grow_with_the_answer() {
        let long = "z".repeat(100_000);
        // A hash that is none, and a string where a row belongs, which the
        // JSON parser repeats in what it says.
        for answer in [
            format!("[{{\"hash\":\"{long}\"}}]"),
            format!("[\"{long}\"]"),
        ] {
            let Err(ChainError::Malformed(reason)) = parse_tip(answer.as_bytes()) else {
                panic!("a tip was read");
            };
            assert!(reason.len() < 400, "{} characters", reason.len());
            assert!(reason.contains("/tip"));
        }
    }

    #[test]
    fn a_transaction_longer_than_the_limit_is_malformed() {
        let (cbor, hash) = Shape::plain(vec![input(1, 0)]).written();
        let listed = BTreeMap::from([(hash, 5)]);
        let watched = BTreeSet::new();
        let info = format!(
            "[{{\"tx_hash\":\"{}\",\"block_height\":5,\"absolute_slot\":50,\"tx_block_index\":0,\"outputs\":null}}]",
            hex::encode(hash)
        );
        let raw = |cbor: &str| {
            format!(
                "[{{\"tx_hash\":\"{}\",\"cbor\":\"{cbor}\"}}]",
                hex::encode(hash)
            )
        };
        let read = assemble(
            &[hash],
            &listed,
            &watched,
            info.as_bytes(),
            raw(&hex::encode(&cbor)).as_bytes(),
        )
        .expect("the control");
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].inputs, vec![input(1, 0)]);
        assert!(read[0].outputs.is_empty(), "no outputs at all");

        let long = "00".repeat(MAX_TX_CBOR_LEN + 1);
        let error = assemble(
            &[hash],
            &listed,
            &watched,
            info.as_bytes(),
            raw(&long).as_bytes(),
        )
        .expect_err("too long");
        assert!(matches!(error, ChainError::Malformed(_)), "{error}");

        // The same transaction with witnesses that bring it to the limit,
        // and one byte beyond: the body, and so the identifier, is the
        // same, and only the length tells the two apart.
        let body = Shape::plain(vec![input(1, 0)]).body();
        let padded = |length: usize| {
            let witnesses = length - body.len() - 8;
            let mut cbor = vec![0x84];
            cbor.extend_from_slice(&body);
            cbor.push(0x5a);
            cbor.extend_from_slice(&u32::try_from(witnesses).expect("a length").to_be_bytes());
            cbor.resize(cbor.len() + witnesses, 0);
            cbor.extend_from_slice(&[0xf5, 0xf6]);
            assert_eq!(cbor.len(), length);
            hex::encode(cbor)
        };
        let read = assemble(
            &[hash],
            &listed,
            &watched,
            info.as_bytes(),
            raw(&padded(MAX_TX_CBOR_LEN)).as_bytes(),
        )
        .expect("at the limit");
        assert_eq!(read.len(), 1);
        let error = assemble(
            &[hash],
            &listed,
            &watched,
            info.as_bytes(),
            raw(&padded(MAX_TX_CBOR_LEN + 1)).as_bytes(),
        )
        .expect_err("one byte too long");
        assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    }

    #[test]
    fn two_outputs_with_one_index_are_malformed() {
        let (cbor, hash) = Shape::plain(vec![input(1, 0)]).written();
        let listed = BTreeMap::from([(hash, 5)]);
        let watched = BTreeSet::from([[0x99; 28]]);
        let output = |index: u32| {
            format!(
                "{{\"payment_addr\":{{\"cred\":\"{}\"}},\"tx_index\":{index},\"value\":\"7\",\"inline_datum\":null,\"asset_list\":[]}}",
                "99".repeat(28)
            )
        };
        let info = |outputs: &str| {
            format!(
                "[{{\"tx_hash\":\"{}\",\"block_height\":5,\"absolute_slot\":50,\"tx_block_index\":0,\"outputs\":[{outputs}]}}]",
                hex::encode(hash)
            )
        };
        let raw = format!(
            "[{{\"tx_hash\":\"{}\",\"cbor\":\"{}\"}}]",
            hex::encode(hash),
            hex::encode(&cbor)
        );
        let read = |outputs: &str| {
            assemble(
                &[hash],
                &listed,
                &watched,
                info(outputs).as_bytes(),
                raw.as_bytes(),
            )
        };

        // Listed out of order, they are given in order.
        let ordered = read(&format!("{},{}", output(3), output(1))).expect("two outputs");
        let indices: Vec<u32> = ordered[0]
            .outputs
            .iter()
            .map(|output| output.index)
            .collect();
        assert_eq!(indices, vec![1, 3]);

        let error = read(&format!("{},{}", output(1), output(1))).expect_err("one index twice");
        assert!(matches!(error, ChainError::Malformed(_)), "{error}");
    }

    // ---- the descriptor of a ledger beacon against the network ----------------------------

    use super::{descriptor_mismatch, KoiosGenesis, KoiosTip};
    use crate::chain::{BeaconSource, BlockRef, Slot};
    use std::num::NonZeroU64;

    /// The preview network's genesis: ledger epochs of 86,400 slots, k =
    /// 432 and f = 1/20, so a window of 34,560 slots.
    fn preview() -> KoiosGenesis {
        KoiosGenesis {
            network_magic: 2,
            system_start: 1_666_656_000,
            slot_length_ms: NonZeroU64::new(1_000).expect("not zero"),
            epoch_length: NonZeroU64::new(86_400).expect("not zero"),
            security_parameter: 432,
            active_slot_coefficient: Fraction::from_decimal("0.05").expect("a fraction"),
        }
    }

    fn descriptor() -> BeaconSource {
        BeaconSource::LedgerEpochNonce {
            zero_epoch: 0,
            zero_slot: 0,
            epoch_length: 86_400,
            stabilisation_window: 34_560,
        }
    }

    /// A tip in slot `slot`, which the instance places in `ledger_epoch`
    /// at its slot `at`.
    fn tip_at(slot: u64, ledger_epoch: u64, at: u64) -> KoiosTip {
        KoiosTip {
            block: BlockRef {
                height: 1,
                slot: Slot(slot),
                hash: [0; 32],
            },
            unix_ms: 0,
            ledger_epoch,
            slot_in_ledger_epoch: at,
        }
    }

    // A descriptor of the network's ledger epochs and window, which places
    // the tip where the instance does, is the network's.
    #[test]
    fn the_networks_descriptor_is_no_mismatch() {
        let tip = tip_at(86_400 * 700 + 123, 700, 123);
        assert_eq!(descriptor_mismatch(&descriptor(), &preview(), &tip), None);
        let deterministic = BeaconSource::Deterministic {
            seed: Vec::new(),
            lead: 1,
        };
        assert_eq!(descriptor_mismatch(&deterministic, &preview(), &tip), None);
        // Another origin that places the epochs alike.
        let later = BeaconSource::LedgerEpochNonce {
            zero_epoch: 600,
            zero_slot: 86_400 * 600,
            epoch_length: 86_400,
            stabilisation_window: 34_560,
        };
        assert_eq!(descriptor_mismatch(&later, &preview(), &tip), None);
    }

    // Another epoch length, another window, or an origin that places the
    // tip in another ledger epoch or at another slot of it is a mismatch.
    #[test]
    fn a_descriptor_that_differs_from_the_network_is_a_mismatch() {
        let tip = tip_at(86_400 * 700 + 123, 700, 123);
        let with = |zero_epoch, zero_slot, epoch_length, stabilisation_window| {
            BeaconSource::LedgerEpochNonce {
                zero_epoch,
                zero_slot,
                epoch_length,
                stabilisation_window,
            }
        };
        for beacon in [
            with(0, 0, 432_000, 34_560),
            with(0, 0, 86_400, 129_600),
            with(0, 0, 86_400, 34_559),
            with(1, 0, 86_400, 34_560),
            with(0, 1, 86_400, 34_560),
            with(0, 86_400 * 800, 86_400, 34_560),
        ] {
            let mismatch = descriptor_mismatch(&beacon, &preview(), &tip);
            assert!(mismatch.is_some(), "{beacon:?}");
        }
        // The window is rounded up: k = 432 and f = 0.07 is 24,685.71…
        let mut genesis = preview();
        genesis.active_slot_coefficient = Fraction::from_decimal("0.07").expect("a fraction");
        assert_eq!(
            descriptor_mismatch(&with(0, 0, 86_400, 24_686), &genesis, &tip),
            None
        );
        assert!(descriptor_mismatch(&with(0, 0, 86_400, 24_685), &genesis, &tip).is_some());
    }
}
