//! The three datums the node reads from the chain: the parameters, a node
//! registration and a topic registration.
//!
//! A datum's bytes come from the chain and are untrusted. Each `decode_*`
//! function reads them as Plutus Data ([`plutus_data::decode`], which bounds
//! nesting, the number of values and what is allocated) and then holds the
//! value to the layout below, field by field: the constructor, the number of
//! fields, the length of every hash and key, the range of every integer, and
//! the values a field may not take. A datum that fails any of these is
//! refused whole, with two exceptions: a malformed endpoint is left out,
//! and a publisher entry the node cannot use (a scheme it does not know, a
//! key of another length than its scheme's, a key an earlier entry lists)
//! is kept as written and skipped by [`DatumPolicy::publishers`]. What a
//! decoded datum says is still only a claim: whether the entry counts is
//! for the reader's rules, which look at the transaction around it.
//!
//! The layouts. `C i [..]` is constructor `i` with those fields, `B n` a
//! byte string of exactly `n` bytes, `I` an integer in `0 ..= u64::MAX`:
//!
//! ```text
//! Credential        = C0 [B28]  (verification key)  |  C1 [B28]  (script)
//!
//! Parameters        = C0 [ C0 [ node_registry: B28, topic_registry: B28 ]
//!                        , t_epoch: I            ; at least 1
//!                        , anchor_epoch: I
//!                        , anchor_slot: I
//!                        , C0 []  |  C1 [ t_epoch: I, effective_from: I ]   ; pending change:
//!                                                ; t_epoch at least 1, effective_from after anchor_epoch
//!                        , C0 []  |  C1 [ Credential ]                      ; authority
//!                        , cutoff_margin: I      ; at least 1
//!                        , min_notice: I
//!                        , deposit: I            ; lovelace
//!                        , withdrawal_delay: I   ; epochs, at least 1
//!                        , C0 [ seed: Bytes, lead: I ]
//!                          | C1 [ zero_epoch: I, zero_slot: I, epoch_length: I, stabilisation_window: I ]
//!                                                ; beacon; epoch_length at least 1
//!                        ]
//!
//! Endpoint          = C0 [ C0 [name: Bytes] | C1 [B4] | C2 [B16] , port: I ]
//!                     ; name: 1 to 255 bytes of ASCII letters, digits, '-' and '.'; port 1 to 65535
//!
//! PqKey             = C0 [ 4, key: B32 ]                 ; SLH-DSA-SHA2-128s: PK.seed ‖ PK.root
//!
//! NodeRegistration  = C0 [ node_id: B32, operator: Credential, topics: List<B32>   ; at least one
//!                        , endpoints: List<Endpoint>, deposit: I, registered_epoch: I
//!                        , C0 []  |  C1 [ claimable_from: I ]                      ; active | withdrawing
//!                        , proof: B64
//!                        , C0 []  |  C1 [ PqKey, C0 [] | C1 [ PqKey ], verifier: B28 ] ; post-quantum root, its recovery key
//!                        , seq: I ]
//!
//! PublisherEntry    = C0 [ alg_id: I, key: Bytes ]
//!                     ; alg_id 0 Ed25519, 4 SLH-DSA-SHA2-128s; a key of 32 bytes for both
//!
//! Authority         = C0 [B28]                           ; a verification key, as a Credential
//!                   | C1 [B28]                           ; a script, as a Credential
//!                   | C2 [ signing: PqKey
//!                        , C0 []  |  C1 [ PqKey ]        ; recovery key
//!                        , C0 []  |  C1 [ B28 ]          ; classical co-signer
//!                        , verifier: B28 ]               ; post-quantum authority
//!
//! TopicRegistration = C0 [ topic_id: B32, authority: Authority
//!                        , C0 []  |  C1 [ List<PublisherEntry>, quorum: I ]        ; open | restricted
//!                                                ; quorum at least 1
//!                        , retention: I          ; at least 1
//!                        , C0 []  |  C1 [ ends_at: I ]                             ; live | ending
//!                        , C0 []  |  C1 [ Authority, expires: I ]                  ; pending hand-over
//!                        , seq: I ]
//! ```
//!
//! The post-quantum fields (`pq_root`, `seq`, the `C2` authority, the
//! pending hand-over and the quorum) are those of feature 019's design,
//! version 2. They are read and kept; the events that change them are
//! verified on chain by the registries' verifier script, and in the node by
//! work package PQ04, which is not yet built.
//!
//! The CIP gives the registry schemas as plain CBOR and leaves the datum
//! shapes to the contracts; these layouts are the reference implementation's
//! proposal for them. Every epoch in a datum is a dissemination epoch,
//! except in the ledger beacon's descriptor, whose fields describe ledger
//! epochs.
//!
//! The `encode_*` functions write a datum in the one form of
//! [`plutus_data::encode`]. They are for writing a devnet chain and for
//! tests, and they encode the value they are given: a value that could not
//! have been decoded (no topic, more than [`MAX_ENDPOINTS`] endpoints, a
//! host name outside the rule, a zero where the layout wants at least one)
//! is written as it stands and will not decode.

use std::collections::{BTreeMap, BTreeSet};

pub use super::plutus_data::DatumError;
use super::plutus_data::{self, PlutusData};
use super::types::{Hash28, Slot};
use crate::crypto::scheme::SignatureScheme;
use crate::epoch::EpochIndex;

/// The most endpoints kept from one node registration.
pub const MAX_ENDPOINTS: usize = 8;

/// The longest host name of an endpoint, in bytes.
const MAX_HOST_NAME_LEN: usize = 255;

/// Who may act for an entry: a verification key or a script, each by its
/// hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Credential {
    /// The hash of a verification key.
    Key(Hash28),
    /// The hash of a script.
    Script(Hash28),
}

/// Who may announce a change of the epoch length.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Authority {
    /// Nobody: the parameter output is never spent.
    Immutable,
    /// This credential.
    Authorised(Credential),
}

/// An announced change of the epoch length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingChange {
    /// The new epoch length in slots, at least 1.
    pub t_epoch: u64,
    /// The first epoch of the new length. It is after the anchor epoch.
    pub effective_from: EpochIndex,
}

/// Where a deployment's epoch randomness comes from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BeaconSource {
    /// A value anyone can compute from the seed. For a devnet.
    Deterministic {
        /// The seed every epoch's randomness is derived from.
        seed: Vec<u8>,
        /// How many slots before an epoch starts its randomness counts as
        /// fixed.
        lead: u64,
    },
    /// The nonce of the ledger epoch an epoch starts in.
    LedgerEpochNonce {
        /// A ledger epoch number.
        zero_epoch: u64,
        /// The slot at which that ledger epoch starts.
        zero_slot: u64,
        /// The length of a ledger epoch in slots, at least 1.
        epoch_length: u64,
        /// How many slots before a ledger epoch starts its nonce is
        /// determined.
        stabilisation_window: u64,
    },
}

/// The parameter output's datum: what identifies a deployment and fixes its
/// epoch schedule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParametersDatum {
    /// The script hash of the node registry.
    pub node_registry: Hash28,
    /// The script hash of the topic registry.
    pub topic_registry: Hash28,
    /// The epoch length in slots, at least 1.
    pub t_epoch: u64,
    /// The epoch the schedule is anchored at.
    pub anchor_epoch: EpochIndex,
    /// The slot at which the anchor epoch starts.
    pub anchor_slot: Slot,
    /// An announced change of the epoch length, if there is one.
    pub pending: Option<PendingChange>,
    /// Who may announce such a change.
    pub authority: Authority,
    /// How many slots the registration cutoff lies before the point at
    /// which an epoch's randomness is fixed, at least 1.
    pub cutoff_margin: u64,
    /// The least notice, in slots, a scheduled change must be given.
    pub min_notice: u64,
    /// The lovelace an entry must lock.
    pub deposit: u64,
    /// How many epochs a retiring entry waits before its deposit can be
    /// claimed, at least 1.
    pub withdrawal_delay: u64,
    /// Where the epoch randomness comes from.
    pub beacon: BeaconSource,
}

/// The host of an endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostAddr {
    /// A host name: 1 to 255 ASCII letters, digits, `-` and `.`.
    Name(String),
    /// An IPv4 address.
    V4([u8; 4]),
    /// An IPv6 address.
    V6([u8; 16]),
}

/// Where a node can be reached.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    /// The host.
    pub host: HostAddr,
    /// The port, never 0.
    pub port: u16,
}

/// Whether a node entry stands or is being withdrawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeEntryState {
    /// The entry stands.
    Active,
    /// The entry is being withdrawn.
    Withdrawing {
        /// The first epoch in which the deposit can be claimed.
        claimable_from: EpochIndex,
    },
}

/// A post-quantum root key over a node entry: the key, SLH-DSA-SHA2-128s
/// (`PK.seed ‖ PK.root`), an optional recovery key, and the script that
/// checks its node events on chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqRoot {
    /// The root key.
    pub key: [u8; 32],
    /// The key that alone may replace the root, if the root is lost.
    pub recovery: Option<[u8; 32]>,
    /// The hash of the verifier script.
    pub verifier: Hash28,
}

/// A node registry entry's datum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeDatum {
    /// The node's identity key, as its 32 bytes. Not checked to be a key.
    pub node_id: [u8; 32],
    /// Who may update, retire and claim the entry.
    pub operator: Credential,
    /// The topics the node takes part in. At least one; a topic listed
    /// twice is here once.
    pub topics: BTreeSet<[u8; 32]>,
    /// The first [`MAX_ENDPOINTS`] well-formed endpoints, in the datum's
    /// order, most preferred first.
    pub endpoints: Vec<Endpoint>,
    /// The lovelace the entry says it locks.
    pub deposit: u64,
    /// The epoch the entry says it was registered in. Read, and not used.
    pub registered_epoch: EpochIndex,
    /// Whether the entry stands or is being withdrawn.
    pub state: NodeEntryState,
    /// The registration proof: a signature by the node's identity key. Not
    /// verified here.
    pub proof: [u8; 64],
    /// The post-quantum root key guarding the entry, if it has one.
    pub pq_root: Option<PqRoot>,
    /// The entry's sequence number: 0 at registration, one more with each
    /// change.
    pub seq: u64,
}

/// Who may publish on a topic, as the datum states it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DatumPolicy {
    /// Every registered node identity.
    Open,
    /// The publisher list, entry by entry in the datum's order, each as the
    /// datum states it. An empty list authorises nobody. Which entries name
    /// a publisher is [`DatumPolicy::publishers`]'s to say.
    Restricted(Vec<PublisherEntry>),
}

/// One entry of a restricted topic's publisher list,
/// `Constr 0 [alg_id : Int, key : Bytes]` (Appendix F, F.2).
///
/// The datum's reader keeps an entry whatever its identifier and the length
/// of its key, so that the datum is read back as it was written; an entry
/// the node cannot use is skipped by [`DatumPolicy::publishers`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherEntry {
    /// The scheme's identifier ([`SignatureScheme::alg_id`]).
    pub alg_id: u64,
    /// The public key's bytes.
    pub key: Vec<u8>,
}

impl PublisherEntry {
    /// The entry of `key` under `scheme`.
    #[must_use]
    pub fn new(scheme: SignatureScheme, key: [u8; 32]) -> Self {
        Self {
            alg_id: u64::from(scheme.alg_id()),
            key: key.to_vec(),
        }
    }

    /// The entry of an Ed25519 key.
    #[must_use]
    pub fn ed25519(key: [u8; 32]) -> Self {
        Self::new(SignatureScheme::Ed25519, key)
    }

    /// The entry's scheme and key, if the node can use it: its identifier
    /// is a scheme the node knows, and its key has that scheme's length.
    #[must_use]
    pub fn usable(&self) -> Option<(SignatureScheme, [u8; 32])> {
        let scheme = SignatureScheme::from_alg_id(self.alg_id)?;
        if self.key.len() != scheme.public_key_len() {
            return None;
        }
        Some((scheme, self.key.as_slice().try_into().ok()?))
    }
}

impl DatumPolicy {
    /// A restricted policy listing `keys`, each as an Ed25519 key, in
    /// ascending order of their bytes.
    #[must_use]
    pub fn restricted_ed25519(keys: impl IntoIterator<Item = [u8; 32]>) -> Self {
        let keys: BTreeSet<[u8; 32]> = keys.into_iter().collect();
        Self::Restricted(keys.into_iter().map(PublisherEntry::ed25519).collect())
    }

    /// A restricted policy listing each key under its scheme, in ascending
    /// order of the keys' bytes; of one key given twice, the first.
    #[must_use]
    pub fn restricted(keys: impl IntoIterator<Item = (SignatureScheme, [u8; 32])>) -> Self {
        let mut listed: BTreeMap<[u8; 32], SignatureScheme> = BTreeMap::new();
        for (scheme, key) in keys {
            listed.entry(key).or_insert(scheme);
        }
        Self::Restricted(
            listed
                .into_iter()
                .map(|(key, scheme)| PublisherEntry::new(scheme, key))
                .collect(),
        )
    }

    /// The publishers a restricted policy names, each with its scheme;
    /// `None` for an open policy.
    ///
    /// The reader's rules (Appendix F, F.2): an entry whose identifier is
    /// not a scheme the node knows, or whose key is not of its scheme's
    /// length, is skipped and the rest of the list stands, so that the
    /// publisher it names is not authorised; and rule T7, the same key bytes
    /// in two entries, under any schemes: the first in list order is the
    /// publisher, the later ones are skipped.
    #[must_use]
    pub fn publishers(&self) -> Option<BTreeMap<[u8; 32], SignatureScheme>> {
        let Self::Restricted(entries) = self else {
            return None;
        };
        let mut publishers = BTreeMap::new();
        for (scheme, key) in entries.iter().filter_map(PublisherEntry::usable) {
            publishers.entry(key).or_insert(scheme);
        }
        Some(publishers)
    }
}

/// Whether a topic is live or ending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicEntryState {
    /// The topic is live.
    Live,
    /// The topic ends.
    Ending {
        /// The epoch at which it ends.
        ends_at: EpochIndex,
    },
}

/// Who may change a topic entry (feature 019, DESIGN, "Topic authority").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopicAuthority {
    /// A Cardano verification key, by its hash. Encoded as a
    /// [`Credential::Key`].
    Key(Hash28),
    /// A script, by its hash. Encoded as a [`Credential::Script`].
    Script(Hash28),
    /// A post-quantum authority: every change is an event signed with
    /// SLH-DSA-SHA2-128s.
    PostQuantum {
        /// The signing key.
        signing: [u8; 32],
        /// The recovery key, which alone may replace the authority.
        recovery: Option<[u8; 32]>,
        /// A Cardano key hash that must also sign every change.
        cosigner: Option<Hash28>,
        /// The hash of the verifier script that checks events on chain.
        verifier: Hash28,
    },
}

impl TopicAuthority {
    /// The classical credential this authority is, if it is one.
    #[must_use]
    pub fn credential(&self) -> Option<Credential> {
        match self {
            Self::Key(hash) => Some(Credential::Key(*hash)),
            Self::Script(hash) => Some(Credential::Script(*hash)),
            Self::PostQuantum { .. } => None,
        }
    }

    /// The authority of a classical credential.
    #[must_use]
    pub fn of(credential: Credential) -> Self {
        match credential {
            Credential::Key(hash) => Self::Key(hash),
            Credential::Script(hash) => Self::Script(hash),
        }
    }

    /// `BLAKE2b-256` of the authority's `serialiseData` encoding: what a
    /// version 2 topic identifier binds.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        use blake2::digest::consts::U32;
        use blake2::{Blake2b, Digest};
        Blake2b::<U32>::digest(plutus_data::serialise_data(&authority_to_data(self))).into()
    }
}

/// A hand-over the authority proposed and the new authority has not yet
/// accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandOver {
    /// The proposed authority.
    pub to: TopicAuthority,
    /// Until when it may accept, in POSIX milliseconds.
    pub expires: u64,
}

/// A topic registry entry's datum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopicDatum {
    /// The topic identifier.
    pub topic_id: [u8; 32],
    /// Who may change the publication policy or end the topic.
    pub authority: TopicAuthority,
    /// Who may publish.
    pub policy: DatumPolicy,
    /// How many distinct publishers make a quorum: 1 for an open policy and
    /// for an ordinary restricted one, more for a quorum topic.
    pub quorum: u64,
    /// For how many complete epochs a message is retained, at least 1.
    pub retention: u64,
    /// Whether the topic is live or ending.
    pub state: TopicEntryState,
    /// A hand-over awaiting acceptance, if there is one.
    pub pending: Option<HandOver>,
    /// The entry's sequence number: 0 at creation, one more with each
    /// change.
    pub seq: u64,
}

/// Decodes the parameter output's datum from untrusted bytes.
pub fn decode_parameters(datum: &[u8]) -> Result<ParametersDatum, DatumError> {
    parameters_from(&plutus_data::decode(datum)?)
}

/// Decodes a node registry entry's datum from untrusted bytes.
///
/// An element of the endpoint list that is not a well-formed endpoint is
/// left out, and of the well-formed ones the first [`MAX_ENDPOINTS`] are
/// kept. Everything else that departs from the layout refuses the datum.
pub fn decode_node(datum: &[u8]) -> Result<NodeDatum, DatumError> {
    node_from(&plutus_data::decode(datum)?)
}

/// Decodes a topic registry entry's datum from untrusted bytes.
pub fn decode_topic(datum: &[u8]) -> Result<TopicDatum, DatumError> {
    topic_from(&plutus_data::decode(datum)?)
}

/// Encodes a parameters datum.
#[must_use]
pub fn encode_parameters(datum: &ParametersDatum) -> Vec<u8> {
    plutus_data::encode(&parameters_to_data(datum))
}

/// Encodes a node registration datum.
#[must_use]
pub fn encode_node(datum: &NodeDatum) -> Vec<u8> {
    plutus_data::encode(&node_to_data(datum))
}

/// Encodes a topic registration datum.
#[must_use]
pub fn encode_topic(datum: &TopicDatum) -> Vec<u8> {
    plutus_data::encode(&topic_to_data(datum))
}

// ---- reading Plutus Data ----------------------------------------------------
//
// `what` names the part of the datum in an error.

/// The index and the fields of a value that has to be a constructor.
fn constr<'a>(
    data: &'a PlutusData,
    what: &'static str,
) -> Result<(u64, &'a [PlutusData]), DatumError> {
    match data {
        PlutusData::Constr(index, fields) => Ok((*index, fields)),
        _ => Err(DatumError::Kind { what }),
    }
}

/// Exactly `N` fields.
fn arity<'a, const N: usize>(
    fields: &'a [PlutusData],
    what: &'static str,
) -> Result<&'a [PlutusData; N], DatumError> {
    fields.try_into().map_err(|_| DatumError::Arity {
        what,
        expected: N,
        found: fields.len(),
    })
}

/// The `N` fields of a value that has to be constructor 0.
fn record<'a, const N: usize>(
    data: &'a PlutusData,
    what: &'static str,
) -> Result<&'a [PlutusData; N], DatumError> {
    match constr(data, what)? {
        (0, fields) => arity(fields, what),
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

/// An integer in `0 ..= u64::MAX`.
fn unsigned(data: &PlutusData, what: &'static str) -> Result<u64, DatumError> {
    match data {
        PlutusData::Int(value) => u64::try_from(*value).map_err(|_| DatumError::Range { what }),
        _ => Err(DatumError::Kind { what }),
    }
}

/// An integer in `1 ..= u64::MAX`.
fn at_least_one(data: &PlutusData, what: &'static str) -> Result<u64, DatumError> {
    match unsigned(data, what)? {
        0 => Err(DatumError::Invalid { what }),
        value => Ok(value),
    }
}

fn byte_string<'a>(data: &'a PlutusData, what: &'static str) -> Result<&'a [u8], DatumError> {
    match data {
        PlutusData::Bytes(bytes) => Ok(bytes),
        _ => Err(DatumError::Kind { what }),
    }
}

/// A byte string of exactly `N` bytes.
fn fixed<const N: usize>(data: &PlutusData, what: &'static str) -> Result<[u8; N], DatumError> {
    let bytes = byte_string(data, what)?;
    bytes.try_into().map_err(|_| DatumError::Length {
        what,
        expected: N,
        found: bytes.len(),
    })
}

fn list<'a>(data: &'a PlutusData, what: &'static str) -> Result<&'a [PlutusData], DatumError> {
    match data {
        PlutusData::List(items) => Ok(items),
        _ => Err(DatumError::Kind { what }),
    }
}

/// A list of byte strings of exactly 32 bytes, as a set.
fn set_of_32(
    data: &PlutusData,
    what: &'static str,
    element: &'static str,
) -> Result<BTreeSet<[u8; 32]>, DatumError> {
    list(data, what)?
        .iter()
        .map(|item| fixed(item, element))
        .collect()
}

fn credential_from(data: &PlutusData, what: &'static str) -> Result<Credential, DatumError> {
    let (index, fields) = constr(data, what)?;
    let variant = match index {
        0 => Credential::Key,
        1 => Credential::Script,
        found => return Err(DatumError::Constructor { what, found }),
    };
    let [hash] = arity(fields, what)?;
    Ok(variant(fixed(hash, what)?))
}

fn parameters_from(data: &PlutusData) -> Result<ParametersDatum, DatumError> {
    let fields: &[PlutusData; 11] = record(data, "parameters")?;
    let [registries, t_epoch, anchor_epoch, anchor_slot, pending, authority, rest @ ..] = fields;
    let [cutoff_margin, min_notice, deposit, withdrawal_delay, beacon] = rest;
    let [node_registry, topic_registry] = record(registries, "registries")?;
    let node_registry = fixed(node_registry, "node registry")?;
    let topic_registry = fixed(topic_registry, "topic registry")?;
    let t_epoch = at_least_one(t_epoch, "epoch length")?;
    let anchor_epoch = unsigned(anchor_epoch, "anchor epoch")?;
    let anchor_slot = unsigned(anchor_slot, "anchor slot")?;
    let pending = pending_from(pending, anchor_epoch)?;
    let authority = authority_from(authority)?;
    Ok(ParametersDatum {
        node_registry,
        topic_registry,
        t_epoch,
        anchor_epoch: EpochIndex::new(anchor_epoch),
        anchor_slot: Slot(anchor_slot),
        pending,
        authority,
        cutoff_margin: at_least_one(cutoff_margin, "cutoff margin")?,
        min_notice: unsigned(min_notice, "minimum notice")?,
        deposit: unsigned(deposit, "deposit")?,
        withdrawal_delay: at_least_one(withdrawal_delay, "withdrawal delay")?,
        beacon: beacon_from(beacon)?,
    })
}

fn pending_from(data: &PlutusData, anchor_epoch: u64) -> Result<Option<PendingChange>, DatumError> {
    let what = "pending change";
    match constr(data, what)? {
        (0, fields) => {
            let [] = arity(fields, what)?;
            Ok(None)
        }
        (1, fields) => {
            let [t_epoch, effective_from] = arity(fields, what)?;
            let t_epoch = at_least_one(t_epoch, "pending epoch length")?;
            let what = "pending effective epoch";
            let effective_from = unsigned(effective_from, what)?;
            if effective_from <= anchor_epoch {
                return Err(DatumError::Invalid { what });
            }
            Ok(Some(PendingChange {
                t_epoch,
                effective_from: EpochIndex::new(effective_from),
            }))
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

fn authority_from(data: &PlutusData) -> Result<Authority, DatumError> {
    let what = "authority";
    match constr(data, what)? {
        (0, fields) => {
            let [] = arity(fields, what)?;
            Ok(Authority::Immutable)
        }
        (1, fields) => {
            let [credential] = arity(fields, what)?;
            Ok(Authority::Authorised(credential_from(
                credential,
                "authority credential",
            )?))
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

fn beacon_from(data: &PlutusData) -> Result<BeaconSource, DatumError> {
    let what = "beacon";
    match constr(data, what)? {
        (0, fields) => {
            let [seed, lead] = arity(fields, what)?;
            Ok(BeaconSource::Deterministic {
                seed: byte_string(seed, "beacon seed")?.to_vec(),
                lead: unsigned(lead, "beacon lead")?,
            })
        }
        (1, fields) => {
            let [zero_epoch, zero_slot, epoch_length, stabilisation_window] = arity(fields, what)?;
            Ok(BeaconSource::LedgerEpochNonce {
                zero_epoch: unsigned(zero_epoch, "ledger epoch origin")?,
                zero_slot: unsigned(zero_slot, "ledger epoch origin slot")?,
                epoch_length: at_least_one(epoch_length, "ledger epoch length")?,
                stabilisation_window: unsigned(stabilisation_window, "stabilisation window")?,
            })
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

fn node_from(data: &PlutusData) -> Result<NodeDatum, DatumError> {
    let [node_id, operator, topics, endpoints, deposit, registered_epoch, state, proof, pq_root, seq] =
        record(data, "node registration")?;
    let node_id = fixed(node_id, "node identity")?;
    let operator = credential_from(operator, "operator")?;
    let topics = set_of_32(topics, "topics", "topic")?;
    if topics.is_empty() {
        return Err(DatumError::Invalid { what: "topics" });
    }
    let endpoints = list(endpoints, "endpoints")?
        .iter()
        .filter_map(endpoint_from)
        .take(MAX_ENDPOINTS)
        .collect();
    Ok(NodeDatum {
        node_id,
        operator,
        topics,
        endpoints,
        deposit: unsigned(deposit, "deposit")?,
        registered_epoch: EpochIndex::new(unsigned(registered_epoch, "registered epoch")?),
        state: node_state_from(state)?,
        proof: fixed(proof, "registration proof")?,
        pq_root: maybe(pq_root, "post-quantum root", |fields| {
            let [key, recovery, verifier] = arity(fields, "post-quantum root")?;
            Ok(PqRoot {
                key: pq_key_from(key)?,
                recovery: maybe(recovery, "root recovery key", |fields| {
                    let [key] = arity(fields, "root recovery key")?;
                    pq_key_from(key)
                })?,
                verifier: fixed(verifier, "root verifier")?,
            })
        })?,
        seq: unsigned(seq, "sequence number")?,
    })
}

/// `C0 []` for none, `C1 [..]` for the value `some` reads from the fields.
fn maybe<T>(
    data: &PlutusData,
    what: &'static str,
    some: impl FnOnce(&[PlutusData]) -> Result<T, DatumError>,
) -> Result<Option<T>, DatumError> {
    match constr(data, what)? {
        (0, fields) => {
            let [] = arity(fields, what)?;
            Ok(None)
        }
        (1, fields) => some(fields).map(Some),
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

/// A post-quantum key, `C0 [4, B32]`: SLH-DSA-SHA2-128s is the one scheme
/// an authority, recovery or root key may use (FR-010).
fn pq_key_from(data: &PlutusData) -> Result<[u8; 32], DatumError> {
    let what = "post-quantum key";
    let [alg_id, key] = record(data, what)?;
    if unsigned(alg_id, "post-quantum scheme")?
        != u64::from(SignatureScheme::SlhDsaSha2_128s.alg_id())
    {
        return Err(DatumError::Invalid {
            what: "post-quantum scheme",
        });
    }
    fixed(key, what)
}

fn topic_authority_from(
    data: &PlutusData,
    what: &'static str,
) -> Result<TopicAuthority, DatumError> {
    match constr(data, what)? {
        (0, fields) => {
            let [hash] = arity(fields, what)?;
            Ok(TopicAuthority::Key(fixed(hash, what)?))
        }
        (1, fields) => {
            let [hash] = arity(fields, what)?;
            Ok(TopicAuthority::Script(fixed(hash, what)?))
        }
        (2, fields) => {
            let [signing, recovery, cosigner, verifier] = arity(fields, what)?;
            Ok(TopicAuthority::PostQuantum {
                signing: pq_key_from(signing)?,
                recovery: maybe(recovery, "recovery key", |fields| {
                    let [key] = arity(fields, "recovery key")?;
                    pq_key_from(key)
                })?,
                cosigner: maybe(cosigner, "co-signer", |fields| {
                    let [hash] = arity(fields, "co-signer")?;
                    fixed(hash, "co-signer")
                })?,
                verifier: fixed(verifier, "verifier")?,
            })
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

/// The endpoint an element of the endpoint list is, or `None` if it is not
/// a well-formed one.
fn endpoint_from(data: &PlutusData) -> Option<Endpoint> {
    let PlutusData::Constr(0, fields) = data else {
        return None;
    };
    let [PlutusData::Constr(kind, host), PlutusData::Int(port)] = fields.as_slice() else {
        return None;
    };
    let [PlutusData::Bytes(host)] = host.as_slice() else {
        return None;
    };
    let host = match kind {
        0 => HostAddr::Name(host_name(host)?),
        1 => HostAddr::V4(host.as_slice().try_into().ok()?),
        2 => HostAddr::V6(host.as_slice().try_into().ok()?),
        _ => return None,
    };
    let port = u16::try_from(*port).ok().filter(|port| *port != 0)?;
    Some(Endpoint { host, port })
}

/// A host name: 1 to 255 bytes, each an ASCII letter, a digit, `-` or `.`.
fn host_name(bytes: &[u8]) -> Option<String> {
    let permitted = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.');
    if bytes.is_empty() || bytes.len() > MAX_HOST_NAME_LEN || !bytes.iter().all(permitted) {
        return None;
    }
    String::from_utf8(bytes.to_vec()).ok()
}

fn node_state_from(data: &PlutusData) -> Result<NodeEntryState, DatumError> {
    let what = "entry state";
    match constr(data, what)? {
        (0, fields) => {
            let [] = arity(fields, what)?;
            Ok(NodeEntryState::Active)
        }
        (1, fields) => {
            let [claimable_from] = arity(fields, what)?;
            Ok(NodeEntryState::Withdrawing {
                claimable_from: EpochIndex::new(unsigned(claimable_from, "claimable epoch")?),
            })
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

fn topic_from(data: &PlutusData) -> Result<TopicDatum, DatumError> {
    let [topic_id, authority, policy, retention, state, pending, seq] =
        record(data, "topic registration")?;
    let (policy, quorum) = policy_from(policy)?;
    Ok(TopicDatum {
        topic_id: fixed(topic_id, "topic identifier")?,
        authority: topic_authority_from(authority, "authority")?,
        policy,
        quorum,
        retention: at_least_one(retention, "retention")?,
        state: topic_state_from(state)?,
        pending: maybe(pending, "pending hand-over", |fields| {
            let [to, expires] = arity(fields, "pending hand-over")?;
            Ok(HandOver {
                to: topic_authority_from(to, "proposed authority")?,
                expires: unsigned(expires, "hand-over expiry")?,
            })
        })?,
        seq: unsigned(seq, "sequence number")?,
    })
}

/// The policy and its quorum: 1 for an open policy.
fn policy_from(data: &PlutusData) -> Result<(DatumPolicy, u64), DatumError> {
    let what = "publication policy";
    match constr(data, what)? {
        (0, fields) => {
            let [] = arity(fields, what)?;
            Ok((DatumPolicy::Open, 1))
        }
        (1, fields) => {
            let [publishers, quorum] = arity(fields, what)?;
            Ok((
                DatumPolicy::Restricted(
                    list(publishers, "publishers")?
                        .iter()
                        .map(publisher_entry_from)
                        .collect::<Result<_, _>>()?,
                ),
                at_least_one(quorum, "quorum")?,
            ))
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

/// A publisher entry, `Constr 0 [alg_id, key]`. The bare 32-byte form of
/// before is not an entry.
fn publisher_entry_from(data: &PlutusData) -> Result<PublisherEntry, DatumError> {
    let what = "publisher entry";
    let [alg_id, key] = record(data, what)?;
    Ok(PublisherEntry {
        alg_id: unsigned(alg_id, "publisher scheme")?,
        key: byte_string(key, "publisher key")?.to_vec(),
    })
}

fn topic_state_from(data: &PlutusData) -> Result<TopicEntryState, DatumError> {
    let what = "topic state";
    match constr(data, what)? {
        (0, fields) => {
            let [] = arity(fields, what)?;
            Ok(TopicEntryState::Live)
        }
        (1, fields) => {
            let [ends_at] = arity(fields, what)?;
            Ok(TopicEntryState::Ending {
                ends_at: EpochIndex::new(unsigned(ends_at, "end epoch")?),
            })
        }
        (found, _) => Err(DatumError::Constructor { what, found }),
    }
}

// ---- writing Plutus Data ----------------------------------------------------

fn int(value: u64) -> PlutusData {
    PlutusData::Int(i128::from(value))
}

fn bytes(value: &[u8]) -> PlutusData {
    PlutusData::Bytes(value.to_vec())
}

fn list_of_32(items: &BTreeSet<[u8; 32]>) -> PlutusData {
    PlutusData::List(items.iter().map(|item| bytes(item)).collect())
}

fn credential_to_data(credential: &Credential) -> PlutusData {
    match credential {
        Credential::Key(hash) => PlutusData::Constr(0, vec![bytes(hash)]),
        Credential::Script(hash) => PlutusData::Constr(1, vec![bytes(hash)]),
    }
}

fn parameters_to_data(datum: &ParametersDatum) -> PlutusData {
    let registries = PlutusData::Constr(
        0,
        vec![bytes(&datum.node_registry), bytes(&datum.topic_registry)],
    );
    let pending = match &datum.pending {
        None => PlutusData::Constr(0, vec![]),
        Some(change) => PlutusData::Constr(
            1,
            vec![int(change.t_epoch), int(change.effective_from.get())],
        ),
    };
    let authority = match &datum.authority {
        Authority::Immutable => PlutusData::Constr(0, vec![]),
        Authority::Authorised(credential) => {
            PlutusData::Constr(1, vec![credential_to_data(credential)])
        }
    };
    let beacon = match &datum.beacon {
        BeaconSource::Deterministic { seed, lead } => {
            PlutusData::Constr(0, vec![bytes(seed), int(*lead)])
        }
        BeaconSource::LedgerEpochNonce {
            zero_epoch,
            zero_slot,
            epoch_length,
            stabilisation_window,
        } => PlutusData::Constr(
            1,
            vec![
                int(*zero_epoch),
                int(*zero_slot),
                int(*epoch_length),
                int(*stabilisation_window),
            ],
        ),
    };
    PlutusData::Constr(
        0,
        vec![
            registries,
            int(datum.t_epoch),
            int(datum.anchor_epoch.get()),
            int(datum.anchor_slot.0),
            pending,
            authority,
            int(datum.cutoff_margin),
            int(datum.min_notice),
            int(datum.deposit),
            int(datum.withdrawal_delay),
            beacon,
        ],
    )
}

fn endpoint_to_data(endpoint: &Endpoint) -> PlutusData {
    let host = match &endpoint.host {
        HostAddr::Name(name) => PlutusData::Constr(0, vec![bytes(name.as_bytes())]),
        HostAddr::V4(address) => PlutusData::Constr(1, vec![bytes(address)]),
        HostAddr::V6(address) => PlutusData::Constr(2, vec![bytes(address)]),
    };
    PlutusData::Constr(0, vec![host, int(u64::from(endpoint.port))])
}

fn node_to_data(datum: &NodeDatum) -> PlutusData {
    let state = match datum.state {
        NodeEntryState::Active => PlutusData::Constr(0, vec![]),
        NodeEntryState::Withdrawing { claimable_from } => {
            PlutusData::Constr(1, vec![int(claimable_from.get())])
        }
    };
    PlutusData::Constr(
        0,
        vec![
            bytes(&datum.node_id),
            credential_to_data(&datum.operator),
            list_of_32(&datum.topics),
            PlutusData::List(datum.endpoints.iter().map(endpoint_to_data).collect()),
            int(datum.deposit),
            int(datum.registered_epoch.get()),
            state,
            bytes(&datum.proof),
            match &datum.pq_root {
                None => PlutusData::Constr(0, vec![]),
                Some(root) => PlutusData::Constr(
                    1,
                    vec![
                        pq_key_to_data(&root.key),
                        match &root.recovery {
                            None => PlutusData::Constr(0, vec![]),
                            Some(key) => PlutusData::Constr(1, vec![pq_key_to_data(key)]),
                        },
                        bytes(&root.verifier),
                    ],
                ),
            },
            int(datum.seq),
        ],
    )
}

fn pq_key_to_data(key: &[u8; 32]) -> PlutusData {
    PlutusData::Constr(
        0,
        vec![
            int(u64::from(SignatureScheme::SlhDsaSha2_128s.alg_id())),
            bytes(key),
        ],
    )
}

fn authority_to_data(authority: &TopicAuthority) -> PlutusData {
    let optional = |value: Option<PlutusData>| match value {
        None => PlutusData::Constr(0, vec![]),
        Some(value) => PlutusData::Constr(1, vec![value]),
    };
    match authority {
        TopicAuthority::Key(hash) => PlutusData::Constr(0, vec![bytes(hash)]),
        TopicAuthority::Script(hash) => PlutusData::Constr(1, vec![bytes(hash)]),
        TopicAuthority::PostQuantum {
            signing,
            recovery,
            cosigner,
            verifier,
        } => PlutusData::Constr(
            2,
            vec![
                pq_key_to_data(signing),
                optional(recovery.as_ref().map(pq_key_to_data)),
                optional(cosigner.as_ref().map(|hash| bytes(hash))),
                bytes(verifier),
            ],
        ),
    }
}

fn topic_to_data(datum: &TopicDatum) -> PlutusData {
    let policy = match &datum.policy {
        DatumPolicy::Open => PlutusData::Constr(0, vec![]),
        DatumPolicy::Restricted(publishers) => PlutusData::Constr(
            1,
            vec![
                PlutusData::List(
                    publishers
                        .iter()
                        .map(|entry| {
                            PlutusData::Constr(0, vec![int(entry.alg_id), bytes(&entry.key)])
                        })
                        .collect(),
                ),
                int(datum.quorum),
            ],
        ),
    };
    let state = match datum.state {
        TopicEntryState::Live => PlutusData::Constr(0, vec![]),
        TopicEntryState::Ending { ends_at } => PlutusData::Constr(1, vec![int(ends_at.get())]),
    };
    PlutusData::Constr(
        0,
        vec![
            bytes(&datum.topic_id),
            authority_to_data(&datum.authority),
            policy,
            int(datum.retention),
            state,
            match &datum.pending {
                None => PlutusData::Constr(0, vec![]),
                Some(hand_over) => PlutusData::Constr(
                    1,
                    vec![authority_to_data(&hand_over.to), int(hand_over.expires)],
                ),
            },
            int(datum.seq),
        ],
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::collection::{btree_set, vec};
    use proptest::prelude::*;

    use super::super::plutus_data::test_support::{any_choices, encode_in_some_form};
    use super::super::plutus_data::PlutusData::{self, Bytes, Constr, Int, List, Map};
    use super::super::plutus_data::{self, CborFault};
    use super::{
        decode_node, decode_parameters, decode_topic, encode_node, encode_parameters, encode_topic,
        Authority, BeaconSource, Credential, DatumError, DatumPolicy, Endpoint, HandOver, HostAddr,
        NodeDatum, NodeEntryState, ParametersDatum, PendingChange, PqRoot, PublisherEntry,
        TopicAuthority, TopicDatum, TopicEntryState, MAX_ENDPOINTS,
    };
    use crate::chain::types::Slot;
    use crate::crypto::scheme::SignatureScheme;
    use crate::epoch::EpochIndex;

    // ---- the fixtures ------------------------------------------------------

    const PARAMETERS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/datums/parameters.hex"
    ));
    const NODE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/datums/node.hex"
    ));
    const TOPIC: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/datums/topic.hex"
    ));
    const TOPIC_INDEFINITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/datums/topic-indefinite.hex"
    ));

    /// The bytes a fixture file holds: one line of hexadecimal.
    fn bytes_of(fixture: &str) -> Vec<u8> {
        hex::decode(fixture.trim_end()).expect("a fixture is one line of hex")
    }

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    /// The parameters fixture, item by item.
    // The array of eleven and the delay of two epochs after the deposit are
    // what the withdrawal delay added to the vector of the design's
    // appendix B.
    const PARAMETERS_ITEMS: [&str; 17] = [
        "d8798b",
        "d87982",
        "581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "581cbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "190e10",
        "00",
        "1903e8",
        "d87a82191c2005",
        "d87a81d87981581ccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "190258",
        "1a0001fbd0",
        "1a05f5e100",
        "02",
        "d87a84",
        "0000",
        "1a00015180",
        "198700",
    ];

    const NODE_ITEMS: [&str; 15] = [
        "d8798a",
        "5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "d87981581cdddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "82",
        "58200101010101010101010101010101010101010101010101010101010101010101",
        "58200202020202020202020202020202020202020202020202020202020202020202",
        "82",
        "d87982d87a81447f000001190fa1",
        "d87982d879814c6e6f64652e6578616d706c65190fa1",
        "1a05f5e100",
        "03",
        "d87980",
        "5840eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\
         eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "d87980",
        "00",
    ];

    const TOPIC_ITEMS: [&str; 8] = [
        "d87987",
        "58200101010101010101010101010101010101010101010101010101010101010101",
        "d87981581cdddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "d87a8282d879820058200909090909090909090909090909090909090909090909090909090909090909\
         d879820458200a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a01",
        "02",
        "d87a8109",
        "d87980",
        "00",
    ];

    /// The same topic as the ledger writes it: every array indefinite.
    const TOPIC_INDEFINITE_ITEMS: [&str; 9] = [
        "d8799f",
        "58200101010101010101010101010101010101010101010101010101010101010101",
        "d8799f581cddddddddddddddddddddddddddddddddddddddddddddddddddddddddff",
        "d87a9f9fd8799f0058200909090909090909090909090909090909090909090909090909090909090909ff\
         d8799f0458200a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0affff01ff",
        "02",
        "d87a9f09ff",
        "d87980",
        "00",
        "ff",
    ];

    fn parameters_value() -> ParametersDatum {
        ParametersDatum {
            node_registry: [0xaa; 28],
            topic_registry: [0xbb; 28],
            t_epoch: 3600,
            anchor_epoch: EpochIndex::new(0),
            anchor_slot: Slot(1000),
            pending: Some(PendingChange {
                t_epoch: 7200,
                effective_from: EpochIndex::new(5),
            }),
            authority: Authority::Authorised(Credential::Key([0xcc; 28])),
            cutoff_margin: 600,
            min_notice: 130_000,
            deposit: 100_000_000,
            withdrawal_delay: 2,
            beacon: BeaconSource::LedgerEpochNonce {
                zero_epoch: 0,
                zero_slot: 0,
                epoch_length: 86_400,
                stabilisation_window: 34_560,
            },
        }
    }

    fn node_value() -> NodeDatum {
        let mut node_id = [0; 32];
        for (byte, value) in node_id.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        NodeDatum {
            node_id,
            pq_root: None,
            seq: 0,
            operator: Credential::Key([0xdd; 28]),
            topics: BTreeSet::from([[0x01; 32], [0x02; 32]]),
            endpoints: vec![
                Endpoint {
                    host: HostAddr::V4([127, 0, 0, 1]),
                    port: 4001,
                },
                Endpoint {
                    host: HostAddr::Name("node.example".to_owned()),
                    port: 4001,
                },
            ],
            deposit: 100_000_000,
            registered_epoch: EpochIndex::new(3),
            state: NodeEntryState::Active,
            proof: [0xee; 64],
        }
    }

    fn topic_value() -> TopicDatum {
        TopicDatum {
            topic_id: [0x01; 32],
            authority: crate::chain::TopicAuthority::of(Credential::Key([0xdd; 28])),
            quorum: 1,
            pending: None,
            seq: 0,
            policy: DatumPolicy::Restricted(vec![
                PublisherEntry::ed25519([0x09; 32]),
                PublisherEntry::new(SignatureScheme::SlhDsaSha2_128s, [0x0a; 32]),
            ]),
            retention: 2,
            state: TopicEntryState::Ending {
                ends_at: EpochIndex::new(9),
            },
        }
    }

    #[test]
    fn the_fixture_files_hold_the_pinned_bytes() {
        assert_eq!(PARAMETERS.trim_end(), PARAMETERS_ITEMS.concat());
        assert_eq!(NODE.trim_end(), NODE_ITEMS.concat());
        assert_eq!(TOPIC.trim_end(), TOPIC_ITEMS.concat());
        assert_eq!(TOPIC_INDEFINITE.trim_end(), TOPIC_INDEFINITE_ITEMS.concat());
        for fixture in [PARAMETERS, NODE, TOPIC, TOPIC_INDEFINITE] {
            assert!(fixture.ends_with('\n') && fixture.lines().count() == 1);
        }
    }

    #[test]
    fn the_parameters_fixture_decodes_to_its_value() {
        assert_eq!(
            decode_parameters(&bytes_of(PARAMETERS)),
            Ok(parameters_value())
        );
    }

    #[test]
    fn the_node_fixture_decodes_to_its_value() {
        assert_eq!(decode_node(&bytes_of(NODE)), Ok(node_value()));
    }

    #[test]
    fn the_topic_fixture_decodes_to_its_value() {
        assert_eq!(decode_topic(&bytes_of(TOPIC)), Ok(topic_value()));
    }

    #[test]
    fn the_indefinite_topic_fixture_is_the_same_topic() {
        assert_ne!(bytes_of(TOPIC_INDEFINITE), bytes_of(TOPIC));
        assert_eq!(decode_topic(&bytes_of(TOPIC_INDEFINITE)), Ok(topic_value()));
        assert_eq!(
            decode_topic(&bytes_of(TOPIC_INDEFINITE)),
            decode_topic(&bytes_of(TOPIC)),
        );
    }

    #[test]
    fn the_definite_fixtures_encode_back_to_their_bytes() {
        assert_eq!(encode_parameters(&parameters_value()), bytes_of(PARAMETERS));
        assert_eq!(encode_node(&node_value()), bytes_of(NODE));
        assert_eq!(encode_topic(&topic_value()), bytes_of(TOPIC));
        // And through the decoder, which is what the reader holds.
        let parameters = decode_parameters(&bytes_of(PARAMETERS)).expect("decodes");
        assert_eq!(encode_parameters(&parameters), bytes_of(PARAMETERS));
        let node = decode_node(&bytes_of(NODE)).expect("decodes");
        assert_eq!(encode_node(&node), bytes_of(NODE));
        let topic = decode_topic(&bytes_of(TOPIC)).expect("decodes");
        assert_eq!(encode_topic(&topic), bytes_of(TOPIC));
        let indefinite = decode_topic(&bytes_of(TOPIC_INDEFINITE)).expect("decodes");
        assert_eq!(encode_topic(&indefinite), bytes_of(TOPIC));
    }

    /// Parameters from before the withdrawal delay: ten fields, the deposit
    /// followed by the beacon.
    // This is the vector of the design's appendix B.
    #[test]
    fn parameters_without_a_withdrawal_delay_are_refused() {
        let mut items = PARAMETERS_ITEMS.to_vec();
        assert_eq!(items.remove(12), "02");
        items[0] = "d8798a";
        assert_eq!(
            decode_parameters(&unhex(&items.concat())),
            Err(DatumError::Arity {
                what: "parameters",
                expected: 11,
                found: 10,
            }),
        );
    }

    // ---- one change to a fixture -------------------------------------------

    /// The value at `path`, each step the index of a field or an element.
    fn at<'a>(data: &'a mut PlutusData, path: &[usize]) -> &'a mut PlutusData {
        path.iter().fold(data, |node, index| match node {
            Constr(_, items) | List(items) => &mut items[*index],
            other => panic!("no item {index} in {other:?}"),
        })
    }

    fn items_of(node: &mut PlutusData) -> &mut Vec<PlutusData> {
        match node {
            Constr(_, items) | List(items) => items,
            other => panic!("no items in {other:?}"),
        }
    }

    fn set_index(node: &mut PlutusData, index: u64) {
        let Constr(found, _) = node else {
            panic!("no constructor: {node:?}");
        };
        *found = index;
    }

    /// One of the three datums, for the checks that are the same for all.
    #[derive(Clone, Copy, Debug)]
    enum Datum {
        Parameters,
        Node,
        /// A node entry that is being withdrawn.
        WithdrawingNode,
        Topic,
    }

    impl Datum {
        /// The fixture as Plutus Data.
        fn tree(self) -> PlutusData {
            let fixture = match self {
                Datum::Parameters => PARAMETERS,
                Datum::Node | Datum::WithdrawingNode => NODE,
                Datum::Topic => TOPIC,
            };
            let mut tree = plutus_data::decode(&bytes_of(fixture)).expect("Plutus Data");
            if matches!(self, Datum::WithdrawingNode) {
                *at(&mut tree, &[6]) = Constr(1, vec![Int(7)]);
            }
            tree
        }

        /// Decodes, keeping whether the datum was accepted and if not, why.
        fn check(self, bytes: &[u8]) -> Result<(), DatumError> {
            match self {
                Datum::Parameters => decode_parameters(bytes).map(drop),
                Datum::Node | Datum::WithdrawingNode => decode_node(bytes).map(drop),
                Datum::Topic => decode_topic(bytes).map(drop),
            }
        }

        /// The fixture with the value at `path` changed.
        fn with(
            self,
            path: &[usize],
            change: impl FnOnce(&mut PlutusData),
        ) -> Result<(), DatumError> {
            let mut tree = self.tree();
            change(at(&mut tree, path));
            self.check(&plutus_data::encode(&tree))
        }

        /// The fixture with the value at `path` replaced.
        fn put(self, path: &[usize], value: PlutusData) -> Result<(), DatumError> {
            self.with(path, |node| *node = value)
        }

        /// The fixture with the bytes of one item, in hexadecimal, in place
        /// of the value at `path`: for an integer no `PlutusData` holds.
        fn put_bytes(self, path: &[usize], item: &str) -> Result<(), DatumError> {
            // An integer no fixture holds marks the place in the encoding.
            let marker = Int(0x0bad_c0de_0bad_c0de);
            let marker_bytes = plutus_data::encode(&marker);
            let mut tree = self.tree();
            *at(&mut tree, path) = marker;
            let encoded = plutus_data::encode(&tree);
            let places: Vec<usize> = (0..encoded.len())
                .filter(|place| encoded[*place..].starts_with(&marker_bytes))
                .collect();
            let [place] = places[..] else {
                panic!("the marker is in the encoding once, not at {places:?}");
            };
            let after = place + marker_bytes.len();
            self.check(&[&encoded[..place], &unhex(item)[..], &encoded[after..]].concat())
        }
    }

    /// Big integers that are not within 128 bits, as the bytes of one item.
    fn integers_beyond_128_bits() -> Vec<(&'static str, String)> {
        let zeros = |count: usize| "00".repeat(count);
        vec![
            ("2^127", format!("c25080{}", zeros(15))),
            ("2^128 - 1", format!("c250{}", "ff".repeat(16))),
            ("2^128", format!("c25101{}", zeros(16))),
            ("2^200", format!("c2581a01{}", zeros(25))),
            ("2^512 - 1", format!("c25840{}", "ff".repeat(64))),
            ("-2^127 - 1", format!("c35080{}", zeros(15))),
            ("-2^128 - 1", format!("c35101{}", zeros(16))),
            ("-2^200 - 1", format!("c3581a01{}", zeros(25))),
            ("-2^512", format!("c35840{}", "ff".repeat(64))),
        ]
    }

    #[test]
    fn the_unchanged_trees_are_accepted() {
        for datum in [
            Datum::Parameters,
            Datum::Node,
            Datum::WithdrawingNode,
            Datum::Topic,
        ] {
            assert_eq!(datum.with(&[], |_| ()), Ok(()), "{datum:?}");
        }
    }

    /// Every integer field: where it is and what an error calls it.
    const INTEGERS: [(Datum, &[usize], &str); 23] = [
        (Datum::Parameters, &[1], "epoch length"),
        (Datum::Parameters, &[2], "anchor epoch"),
        (Datum::Parameters, &[3], "anchor slot"),
        (Datum::Parameters, &[4, 0], "pending epoch length"),
        (Datum::Parameters, &[4, 1], "pending effective epoch"),
        (Datum::Parameters, &[6], "cutoff margin"),
        (Datum::Parameters, &[7], "minimum notice"),
        (Datum::Parameters, &[8], "deposit"),
        (Datum::Parameters, &[9], "withdrawal delay"),
        (Datum::Parameters, &[10, 0], "ledger epoch origin"),
        (Datum::Parameters, &[10, 1], "ledger epoch origin slot"),
        (Datum::Parameters, &[10, 2], "ledger epoch length"),
        (Datum::Parameters, &[10, 3], "stabilisation window"),
        (Datum::Node, &[4], "deposit"),
        (Datum::Node, &[5], "registered epoch"),
        (Datum::Node, &[9], "sequence number"),
        (Datum::WithdrawingNode, &[6, 0], "claimable epoch"),
        (Datum::Topic, &[3], "retention"),
        (Datum::Topic, &[2, 1], "quorum"),
        (Datum::Topic, &[6], "sequence number"),
        (Datum::Topic, &[4, 0], "end epoch"),
        (Datum::Topic, &[2, 0, 0, 0], "publisher scheme"),
        (Datum::Topic, &[2, 0, 1, 0], "publisher scheme"),
    ];

    /// Every byte string of a fixed length.
    ///
    /// A publisher's key is not among them: its length is its scheme's, and
    /// an entry whose key has another length is skipped, not refused.
    const FIXED_BYTES: [(Datum, &[usize], &str, usize); 9] = [
        (Datum::Parameters, &[0, 0], "node registry", 28),
        (Datum::Parameters, &[0, 1], "topic registry", 28),
        (Datum::Parameters, &[5, 0, 0], "authority credential", 28),
        (Datum::Node, &[0], "node identity", 32),
        (Datum::Node, &[1, 0], "operator", 28),
        (Datum::Node, &[2, 1], "topic", 32),
        (Datum::Node, &[7], "registration proof", 64),
        (Datum::Topic, &[0], "topic identifier", 32),
        (Datum::Topic, &[1, 0], "authority", 28),
    ];

    /// Every place that holds a constructor: what an error calls it, how
    /// many constructors the layout has there, and how many fields the one
    /// the fixture uses has.
    const CONSTRUCTORS: [(Datum, &[usize], &str, u64, usize); 18] = [
        (Datum::Parameters, &[], "parameters", 1, 11),
        (Datum::Parameters, &[0], "registries", 1, 2),
        (Datum::Parameters, &[4], "pending change", 2, 2),
        (Datum::Parameters, &[5], "authority", 2, 1),
        (Datum::Parameters, &[5, 0], "authority credential", 2, 1),
        (Datum::Parameters, &[10], "beacon", 2, 4),
        (Datum::Node, &[], "node registration", 1, 10),
        (Datum::Node, &[1], "operator", 2, 1),
        (Datum::Node, &[6], "entry state", 2, 0),
        (Datum::Node, &[8], "post-quantum root", 2, 0),
        (Datum::WithdrawingNode, &[6], "entry state", 2, 1),
        (Datum::Topic, &[], "topic registration", 1, 7),
        (Datum::Topic, &[1], "authority", 3, 1),
        (Datum::Topic, &[2], "publication policy", 2, 2),
        (Datum::Topic, &[5], "pending hand-over", 2, 0),
        (Datum::Topic, &[4], "topic state", 2, 1),
        (Datum::Topic, &[2, 0, 0], "publisher entry", 1, 2),
        (Datum::Topic, &[2, 0, 1], "publisher entry", 1, 2),
    ];

    #[test]
    fn a_negative_integer_is_refused_in_every_field() {
        for (datum, path, what) in INTEGERS {
            for value in [-1, -2, i128::from(i64::MIN), i128::MIN] {
                assert_eq!(
                    datum.put(path, Int(value)),
                    Err(DatumError::Range { what }),
                    "{datum:?} {path:?} {value}",
                );
            }
        }
    }

    #[test]
    fn an_integer_over_64_bits_is_refused_in_every_field() {
        for (datum, path, what) in INTEGERS {
            for value in [1_i128 << 64, (1 << 64) + 1, i128::MAX] {
                assert_eq!(
                    datum.put(path, Int(value)),
                    Err(DatumError::Range { what }),
                    "{datum:?} {path:?} {value}",
                );
            }
        }
    }

    /// An integer that `PlutusData` holds only as the end of its range is
    /// refused like any other outside the field's range, under the field's
    /// name.
    #[test]
    fn an_integer_beyond_128_bits_is_refused_in_every_field() {
        for (datum, path, what) in INTEGERS {
            // The bytes land on the field: one is a value every field takes.
            assert_eq!(datum.put_bytes(path, "01"), Ok(()), "{datum:?} {path:?}");
            for (name, integer) in integers_beyond_128_bits() {
                assert_eq!(
                    datum.put_bytes(path, &integer),
                    Err(DatumError::Range { what }),
                    "{datum:?} {path:?} {name}",
                );
            }
        }
    }

    /// The largest value a field holds is accepted. The anchor epoch is
    /// left out: the fixture's pending change has to come after it.
    #[test]
    fn the_largest_64_bit_integer_is_accepted_in_every_field() {
        for (datum, path, _) in INTEGERS {
            if matches!(datum, Datum::Parameters) && path == [2] {
                continue;
            }
            let largest = Int(i128::from(u64::MAX));
            assert_eq!(datum.put(path, largest), Ok(()), "{datum:?} {path:?}");
        }
        let without_pending = Datum::Parameters.with(&[], |root| {
            *at(root, &[4]) = Constr(0, vec![]);
            *at(root, &[2]) = Int(i128::from(u64::MAX));
        });
        assert_eq!(without_pending, Ok(()));
    }

    #[test]
    fn an_integer_field_takes_nothing_but_an_integer() {
        for (datum, path, what) in INTEGERS {
            for value in [
                Bytes(vec![1]),
                List(vec![Int(1)]),
                Constr(0, vec![Int(1)]),
                Map(vec![]),
            ] {
                assert_eq!(
                    datum.put(path, value),
                    Err(DatumError::Kind { what }),
                    "{datum:?} {path:?}",
                );
            }
        }
    }

    #[test]
    fn a_hash_or_key_of_another_length_is_refused() {
        for (datum, path, what, expected) in FIXED_BYTES {
            for found in [0, expected - 1, expected + 1, 2 * expected] {
                assert_eq!(
                    datum.put(path, Bytes(vec![0x55; found])),
                    Err(DatumError::Length {
                        what,
                        expected,
                        found,
                    }),
                    "{datum:?} {path:?} {found}",
                );
            }
            assert_eq!(datum.put(path, Bytes(vec![0x55; expected])), Ok(()));
        }
    }

    #[test]
    fn a_byte_field_takes_nothing_but_bytes() {
        for (datum, path, what, _) in FIXED_BYTES {
            for value in [Int(1), List(vec![]), Constr(0, vec![]), Map(vec![])] {
                assert_eq!(
                    datum.put(path, value),
                    Err(DatumError::Kind { what }),
                    "{datum:?} {path:?}",
                );
            }
        }
    }

    #[test]
    fn a_constructor_the_layout_does_not_have_is_refused() {
        for (datum, path, what, constructors, _) in CONSTRUCTORS {
            for found in [constructors, constructors + 1, 7, 127, 128, u64::MAX] {
                assert_eq!(
                    datum.with(path, |node| set_index(node, found)),
                    Err(DatumError::Constructor { what, found }),
                    "{datum:?} {path:?} {found}",
                );
            }
        }
    }

    #[test]
    fn a_constructor_with_another_number_of_fields_is_refused() {
        for (datum, path, what, _, expected) in CONSTRUCTORS {
            let one_more = datum.with(path, |node| items_of(node).push(Int(0)));
            assert_eq!(
                one_more,
                Err(DatumError::Arity {
                    what,
                    expected,
                    found: expected + 1,
                }),
                "{datum:?} {path:?}",
            );
            if expected == 0 {
                continue;
            }
            let one_less = datum.with(path, |node| drop(items_of(node).pop()));
            assert_eq!(
                one_less,
                Err(DatumError::Arity {
                    what,
                    expected,
                    found: expected - 1,
                }),
                "{datum:?} {path:?}",
            );
            let none = datum.with(path, |node| items_of(node).clear());
            assert_eq!(
                none,
                Err(DatumError::Arity {
                    what,
                    expected,
                    found: 0,
                }),
                "{datum:?} {path:?}",
            );
        }
    }

    /// The fields of one alternative under the index of the other.
    #[test]
    fn the_other_alternative_has_its_own_number_of_fields() {
        let under = |datum: Datum, path: &[usize], index: u64| {
            datum.with(path, |node| set_index(node, index))
        };
        let arity = |what, expected, found| {
            Err(DatumError::Arity {
                what,
                expected,
                found,
            })
        };
        assert_eq!(
            under(Datum::Parameters, &[4], 0),
            arity("pending change", 0, 2)
        );
        assert_eq!(under(Datum::Parameters, &[5], 0), arity("authority", 0, 1));
        assert_eq!(under(Datum::Parameters, &[10], 0), arity("beacon", 2, 4));
        assert_eq!(under(Datum::Node, &[6], 1), arity("entry state", 1, 0));
        assert_eq!(
            under(Datum::WithdrawingNode, &[6], 0),
            arity("entry state", 0, 1)
        );
        assert_eq!(
            under(Datum::Topic, &[2], 0),
            arity("publication policy", 0, 2)
        );
        assert_eq!(under(Datum::Topic, &[4], 0), arity("topic state", 0, 1));
    }

    #[test]
    fn a_place_for_a_constructor_takes_nothing_else() {
        for (datum, path, what, _, _) in CONSTRUCTORS {
            for value in [Int(0), Bytes(vec![]), List(vec![]), Map(vec![])] {
                assert_eq!(
                    datum.put(path, value),
                    Err(DatumError::Kind { what }),
                    "{datum:?} {path:?}",
                );
            }
        }
    }

    #[test]
    fn a_place_for_a_list_takes_nothing_else() {
        let lists: [(Datum, &[usize], &str); 3] = [
            (Datum::Node, &[2], "topics"),
            (Datum::Node, &[3], "endpoints"),
            (Datum::Topic, &[2, 0], "publishers"),
        ];
        for (datum, path, what) in lists {
            for value in [Int(0), Bytes(vec![]), Constr(0, vec![]), Map(vec![])] {
                assert_eq!(
                    datum.put(path, value),
                    Err(DatumError::Kind { what }),
                    "{datum:?} {path:?}",
                );
            }
        }
    }

    #[test]
    fn a_datum_of_another_kind_is_refused() {
        let arity = |what, expected, found| {
            Err(DatumError::Arity {
                what,
                expected,
                found,
            })
        };
        assert_eq!(
            Datum::Parameters.check(&bytes_of(NODE)),
            arity("parameters", 11, 10)
        );
        assert_eq!(
            Datum::Parameters.check(&bytes_of(TOPIC)),
            arity("parameters", 11, 7)
        );
        assert_eq!(
            Datum::Node.check(&bytes_of(PARAMETERS)),
            arity("node registration", 10, 11)
        );
        assert_eq!(
            Datum::Node.check(&bytes_of(TOPIC)),
            arity("node registration", 10, 7)
        );
        assert_eq!(
            Datum::Topic.check(&bytes_of(PARAMETERS)),
            arity("topic registration", 7, 11)
        );
        assert_eq!(
            Datum::Topic.check(&bytes_of(NODE)),
            arity("topic registration", 7, 10)
        );
    }

    #[test]
    fn trailing_bytes_are_refused() {
        for (datum, fixture) in [
            (Datum::Parameters, PARAMETERS),
            (Datum::Node, NODE),
            (Datum::Topic, TOPIC),
            (Datum::Topic, TOPIC_INDEFINITE),
        ] {
            for extra in [&[0x00][..], &[0xff], &[0x80, 0x80]] {
                let mut bytes = bytes_of(fixture);
                bytes.extend_from_slice(extra);
                assert_eq!(
                    datum.check(&bytes),
                    Err(DatumError::Cbor(CborFault::TrailingBytes)),
                    "{datum:?}",
                );
            }
        }
    }

    #[test]
    fn every_truncation_of_a_fixture_is_refused() {
        for (datum, fixture) in [
            (Datum::Parameters, PARAMETERS),
            (Datum::Node, NODE),
            (Datum::Topic, TOPIC),
            (Datum::Topic, TOPIC_INDEFINITE),
        ] {
            let bytes = bytes_of(fixture);
            for keep in 0..bytes.len() {
                assert_eq!(
                    datum.check(&bytes[..keep]),
                    Err(DatumError::Cbor(CborFault::Truncated)),
                    "{datum:?} cut to {keep}",
                );
            }
        }
    }

    /// The CIP writes its registry schemas as plain CBOR, with arrays,
    /// `null` and text. None of that is Plutus Data, so none of it is a
    /// datum: an item Plutus Data does not have refuses the whole datum,
    /// wherever it stands, and a plain array is not a constructor.
    #[test]
    fn plain_cbor_as_the_cip_schemas_write_it_is_not_a_datum() {
        let unsupported = Err(DatumError::Cbor(CborFault::Unsupported));
        let check = |datum: Datum, items: &[&str]| datum.check(&unhex(&items.concat()));

        // The retention as a float and as text.
        for retention in ["f94000", "fa40000000", "6132"] {
            let mut items = TOPIC_ITEMS.to_vec();
            assert_eq!(items[4], "02");
            items[4] = retention;
            assert_eq!(check(Datum::Topic, &items), unsupported);
        }

        // `null` for "no pending change".
        let mut items = PARAMETERS_ITEMS.to_vec();
        assert_eq!(items[7], "d87a82191c2005");
        items[7] = "f6";
        assert_eq!(check(Datum::Parameters, &items), unsupported);

        // A host name as text: not an endpoint to skip, but no datum at all.
        let mut items = NODE_ITEMS.to_vec();
        assert_eq!(items[8], "d87982d879814c6e6f64652e6578616d706c65190fa1");
        items[8] = "d87982d879816c6e6f64652e6578616d706c65190fa1";
        assert_eq!(check(Datum::Node, &items), unsupported);

        // The topic registration as the plain array of the schema.
        let mut items = TOPIC_ITEMS.to_vec();
        assert_eq!(items[0], "d87987");
        items[0] = "87";
        assert_eq!(
            check(Datum::Topic, &items),
            Err(DatumError::Kind {
                what: "topic registration",
            }),
        );
    }

    /// The limits of the Plutus Data decoder hold for a datum: a value
    /// nested too deep, or too many values, in a place the layout skips.
    #[test]
    fn the_limits_on_plutus_data_apply_to_a_datum() {
        let mut deep = unhex("9f");
        deep.extend(vec![0x81; 16]);
        deep.extend(unhex("80ff"));
        // The endpoint list is at depth 2; its one element nests 16 more.
        let mut bytes = unhex(&NODE_ITEMS[..6].concat());
        bytes.extend(deep);
        bytes.extend(unhex(&NODE_ITEMS[9..].concat()));
        assert_eq!(
            decode_node(&bytes),
            Err(DatumError::Cbor(CborFault::TooDeep))
        );

        // An endpoint list of 100,000 integers, none of them an endpoint.
        let mut bytes = unhex(&NODE_ITEMS[..6].concat());
        bytes.extend(unhex("9a000186a0"));
        bytes.extend(vec![0x00; 100_000]);
        bytes.extend(unhex(&NODE_ITEMS[9..].concat()));
        assert_eq!(
            decode_node(&bytes),
            Err(DatumError::Cbor(CborFault::TooManyNodes))
        );
    }

    // ---- values a field may not take ---------------------------------------

    fn invalid(what: &'static str) -> Result<(), DatumError> {
        Err(DatumError::Invalid { what })
    }

    #[test]
    fn an_epoch_length_of_zero_is_refused() {
        assert_eq!(Datum::Parameters.put(&[1], Int(0)), invalid("epoch length"));
        assert_eq!(Datum::Parameters.put(&[1], Int(1)), Ok(()));
    }

    #[test]
    fn a_withdrawal_delay_of_zero_is_refused() {
        assert_eq!(
            Datum::Parameters.put(&[9], Int(0)),
            invalid("withdrawal delay")
        );
        assert_eq!(Datum::Parameters.put(&[9], Int(1)), Ok(()));
    }

    #[test]
    fn a_cutoff_margin_of_zero_is_refused() {
        assert_eq!(
            Datum::Parameters.put(&[6], Int(0)),
            invalid("cutoff margin")
        );
        assert_eq!(Datum::Parameters.put(&[6], Int(1)), Ok(()));
    }

    #[test]
    fn a_pending_epoch_length_of_zero_is_refused() {
        assert_eq!(
            Datum::Parameters.put(&[4, 0], Int(0)),
            invalid("pending epoch length")
        );
        assert_eq!(Datum::Parameters.put(&[4, 0], Int(1)), Ok(()));
    }

    /// The fixture's pending change takes effect at epoch 5.
    #[test]
    fn a_pending_change_must_take_effect_after_the_anchor_epoch() {
        assert_eq!(Datum::Parameters.put(&[2], Int(4)), Ok(()));
        assert_eq!(
            Datum::Parameters.put(&[2], Int(5)),
            invalid("pending effective epoch")
        );
        assert_eq!(
            Datum::Parameters.put(&[2], Int(6)),
            invalid("pending effective epoch")
        );
        assert_eq!(
            Datum::Parameters.put(&[4, 1], Int(0)),
            invalid("pending effective epoch")
        );
        assert_eq!(Datum::Parameters.put(&[4, 1], Int(1)), Ok(()));
    }

    #[test]
    fn a_ledger_epoch_length_of_zero_is_refused() {
        assert_eq!(
            Datum::Parameters.put(&[10, 2], Int(0)),
            invalid("ledger epoch length")
        );
        assert_eq!(Datum::Parameters.put(&[10, 2], Int(1)), Ok(()));
    }

    #[test]
    fn a_retention_of_zero_is_refused() {
        assert_eq!(Datum::Topic.put(&[3], Int(0)), invalid("retention"));
        assert_eq!(Datum::Topic.put(&[3], Int(1)), Ok(()));
    }

    #[test]
    fn an_empty_topic_list_is_refused() {
        assert_eq!(Datum::Node.put(&[2], List(vec![])), invalid("topics"));
        assert_eq!(
            Datum::Node.put(&[2], List(vec![Bytes(vec![3; 32])])),
            Ok(())
        );
    }

    /// Zero is a value like any other where the layout sets no minimum.
    #[test]
    fn zero_is_accepted_where_no_minimum_is_set() {
        let free: [(Datum, &[usize]); 12] = [
            (Datum::Parameters, &[3]),
            (Datum::Parameters, &[7]),
            (Datum::Parameters, &[8]),
            (Datum::Parameters, &[10, 0]),
            (Datum::Parameters, &[10, 1]),
            (Datum::Parameters, &[10, 3]),
            (Datum::Node, &[4]),
            (Datum::Node, &[5]),
            (Datum::WithdrawingNode, &[6, 0]),
            (Datum::Topic, &[4, 0]),
            (Datum::Node, &[9]),
            (Datum::Topic, &[6]),
        ];
        for (datum, path) in free {
            assert_eq!(datum.put(path, Int(0)), Ok(()), "{datum:?} {path:?}");
        }
    }

    // ---- the post-quantum fields (feature 019) -----------------------------

    fn pq_key(byte: u8) -> PlutusData {
        Constr(0, vec![Int(4), Bytes(vec![byte; 32])])
    }

    /// The authority the contracts' and the node's version 2 vectors use.
    fn vector_authority() -> PlutusData {
        let mut signing = vec![0; 16];
        signing.extend_from_slice(&[0x11; 16]);
        Constr(
            2,
            vec![
                Constr(0, vec![Int(4), Bytes(signing)]),
                Constr(1, vec![pq_key(0x22)]),
                Constr(0, vec![]),
                Bytes(vec![0xab; 28]),
            ],
        )
    }

    #[test]
    fn a_post_quantum_topic_reads_with_every_field() {
        let topic = Datum::Topic.with(&[], |root| {
            *at(root, &[1]) = Constr(
                2,
                vec![
                    pq_key(0x31),
                    Constr(1, vec![pq_key(0x32)]),
                    Constr(1, vec![Bytes(vec![0x33; 28])]),
                    Bytes(vec![0x34; 28]),
                ],
            );
            *at(root, &[2, 1]) = Int(2);
            *at(root, &[5]) = Constr(
                1,
                vec![
                    Constr(0, vec![Bytes(vec![0x35; 28])]),
                    Int(1_700_000_000_000),
                ],
            );
            *at(root, &[6]) = Int(7);
        });
        assert_eq!(topic, Ok(()));
        let mut tree = Datum::Topic.tree();
        *at(&mut tree, &[1]) = Constr(
            2,
            vec![
                pq_key(0x31),
                Constr(1, vec![pq_key(0x32)]),
                Constr(1, vec![Bytes(vec![0x33; 28])]),
                Bytes(vec![0x34; 28]),
            ],
        );
        *at(&mut tree, &[2, 1]) = Int(2);
        *at(&mut tree, &[5]) = Constr(
            1,
            vec![
                Constr(0, vec![Bytes(vec![0x35; 28])]),
                Int(1_700_000_000_000),
            ],
        );
        *at(&mut tree, &[6]) = Int(7);
        let decoded = decode_topic(&plutus_data::encode(&tree)).expect("decodes");
        assert_eq!(
            decoded.authority,
            TopicAuthority::PostQuantum {
                signing: [0x31; 32],
                recovery: Some([0x32; 32]),
                cosigner: Some([0x33; 28]),
                verifier: [0x34; 28],
            }
        );
        assert_eq!(decoded.quorum, 2);
        assert_eq!(
            decoded.pending,
            Some(HandOver {
                to: TopicAuthority::Key([0x35; 28]),
                expires: 1_700_000_000_000,
            })
        );
        assert_eq!(decoded.seq, 7);
        assert_eq!(encode_topic(&decoded), plutus_data::encode(&tree));
        assert_eq!(decoded.authority.credential(), None);
    }

    #[test]
    fn a_post_quantum_key_is_slh_dsa_of_32_bytes() {
        for (key, what) in [
            (
                Constr(0, vec![Int(0), Bytes(vec![1; 32])]),
                "post-quantum scheme",
            ),
            (
                Constr(0, vec![Int(5), Bytes(vec![1; 32])]),
                "post-quantum scheme",
            ),
        ] {
            let mut tree = Datum::Topic.tree();
            *at(&mut tree, &[1]) = Constr(
                2,
                vec![
                    key,
                    Constr(0, vec![]),
                    Constr(0, vec![]),
                    Bytes(vec![0; 28]),
                ],
            );
            assert_eq!(
                decode_topic(&plutus_data::encode(&tree)),
                Err(DatumError::Invalid { what })
            );
        }
        let mut tree = Datum::Topic.tree();
        *at(&mut tree, &[1]) = Constr(
            2,
            vec![
                Constr(0, vec![Int(4), Bytes(vec![1; 31])]),
                Constr(0, vec![]),
                Constr(0, vec![]),
                Bytes(vec![0; 28]),
            ],
        );
        assert_eq!(
            decode_topic(&plutus_data::encode(&tree)),
            Err(DatumError::Length {
                what: "post-quantum key",
                expected: 32,
                found: 31
            })
        );
    }

    #[test]
    fn a_node_with_a_post_quantum_root() {
        let mut tree = Datum::Node.tree();
        *at(&mut tree, &[8]) = Constr(
            1,
            vec![
                pq_key(0x41),
                Constr(1, vec![pq_key(0x43)]),
                Bytes(vec![0x42; 28]),
            ],
        );
        *at(&mut tree, &[9]) = Int(3);
        let node = decode_node(&plutus_data::encode(&tree)).expect("decodes");
        assert_eq!(
            node.pq_root,
            Some(PqRoot {
                key: [0x41; 32],
                recovery: Some([0x43; 32]),
                verifier: [0x42; 28],
            })
        );
        assert_eq!(node.seq, 3);
        assert_eq!(encode_node(&node), plutus_data::encode(&tree));
    }

    /// The authority hash of the version 2 vector, which the contracts
    /// compute on chain with `serialiseData`
    /// (`contracts/lib/pubsub/preimage.ak`, `topic_id_v2_vector`).
    #[test]
    fn the_authority_hash_is_over_the_serialise_data_encoding() {
        let bytes = plutus_data::serialise_data(&vector_authority());
        assert_eq!(
            hex::encode(&bytes),
            "d87b9fd8799f0458200000000000000000000000000000000011111111111111111111111111111111ff\
             d87a9fd8799f0458202222222222222222222222222222222222222222222222222222222222222222ffff\
             d87980581cababababababababababababababababababababababababababababff",
        );
        let mut tree = Datum::Topic.tree();
        *at(&mut tree, &[1]) = vector_authority();
        let authority = decode_topic(&plutus_data::encode(&tree))
            .expect("decodes")
            .authority;
        assert_eq!(
            hex::encode(authority.hash()),
            "eb07f1dffea51128080d163d154a64b38ef52aa20545d5328674c9bb97ce5a77",
        );
    }

    // ---- the alternatives the fixtures do not use --------------------------

    fn parameters_with(path: &[usize], value: PlutusData) -> Result<ParametersDatum, DatumError> {
        let mut tree = Datum::Parameters.tree();
        *at(&mut tree, path) = value;
        decode_parameters(&plutus_data::encode(&tree))
    }

    fn node_with(path: &[usize], value: PlutusData) -> Result<NodeDatum, DatumError> {
        let mut tree = Datum::Node.tree();
        *at(&mut tree, path) = value;
        decode_node(&plutus_data::encode(&tree))
    }

    fn topic_with(path: &[usize], value: PlutusData) -> Result<TopicDatum, DatumError> {
        let mut tree = Datum::Topic.tree();
        *at(&mut tree, path) = value;
        decode_topic(&plutus_data::encode(&tree))
    }

    #[test]
    fn parameters_without_a_pending_change_or_an_authority() {
        let no_pending = parameters_with(&[4], Constr(0, vec![])).expect("decodes");
        assert_eq!(
            no_pending,
            ParametersDatum {
                pending: None,
                ..parameters_value()
            },
        );
        let immutable = parameters_with(&[5], Constr(0, vec![])).expect("decodes");
        assert_eq!(
            immutable,
            ParametersDatum {
                authority: Authority::Immutable,
                ..parameters_value()
            },
        );
        let script = parameters_with(&[5, 0], Constr(1, vec![Bytes(vec![0x77; 28])]));
        assert_eq!(
            script,
            Ok(ParametersDatum {
                authority: Authority::Authorised(Credential::Script([0x77; 28])),
                ..parameters_value()
            }),
        );
    }

    /// The fixture's ledger beacon starts ledger epoch 0 at slot 0. With two
    /// different numbers the order of the two fields shows.
    #[test]
    fn the_ledger_beacon_names_an_epoch_and_then_its_slot() {
        let beacon = Constr(1, vec![Int(4), Int(345_600), Int(86_400), Int(34_560)]);
        let expected = ParametersDatum {
            beacon: BeaconSource::LedgerEpochNonce {
                zero_epoch: 4,
                zero_slot: 345_600,
                epoch_length: 86_400,
                stabilisation_window: 34_560,
            },
            ..parameters_value()
        };
        assert_eq!(parameters_with(&[10], beacon), Ok(expected.clone()));
        let mut items = PARAMETERS_ITEMS.to_vec();
        assert_eq!(items[14], "0000");
        items[14] = "041a00054600";
        assert_eq!(hex::encode(encode_parameters(&expected)), items.concat());
    }

    #[test]
    fn parameters_with_the_deterministic_beacon() {
        // A seed longer than one chunk, to see it is put together again.
        let seed: Vec<u8> = (0..100).collect();
        let decoded = parameters_with(&[10], Constr(0, vec![Bytes(seed.clone()), Int(30)]));
        let expected = ParametersDatum {
            beacon: BeaconSource::Deterministic { seed, lead: 30 },
            ..parameters_value()
        };
        assert_eq!(decoded, Ok(expected.clone()));
        assert_eq!(
            decode_parameters(&encode_parameters(&expected)),
            Ok(expected)
        );

        let empty_seed = parameters_with(&[10], Constr(0, vec![Bytes(vec![]), Int(0)]));
        assert_eq!(
            empty_seed.map(|parameters| parameters.beacon),
            Ok(BeaconSource::Deterministic {
                seed: vec![],
                lead: 0,
            }),
        );

        let beacon = |seed: PlutusData, lead: PlutusData| {
            parameters_with(&[10], Constr(0, vec![seed, lead])).map(drop)
        };
        assert_eq!(
            beacon(Int(0), Int(0)),
            Err(DatumError::Kind {
                what: "beacon seed"
            })
        );
        assert_eq!(
            beacon(Bytes(vec![]), Bytes(vec![])),
            Err(DatumError::Kind {
                what: "beacon lead"
            })
        );
        assert_eq!(
            beacon(Bytes(vec![]), Int(-1)),
            Err(DatumError::Range {
                what: "beacon lead"
            })
        );
        assert_eq!(
            beacon(Bytes(vec![]), Int(1 << 64)),
            Err(DatumError::Range {
                what: "beacon lead"
            })
        );
        let one_field = parameters_with(&[10], Constr(0, vec![Bytes(vec![])])).map(drop);
        assert_eq!(
            one_field,
            Err(DatumError::Arity {
                what: "beacon",
                expected: 2,
                found: 1,
            }),
        );
    }

    #[test]
    fn a_node_entry_that_is_being_withdrawn() {
        let withdrawing = node_with(&[6], Constr(1, vec![Int(12)]));
        assert_eq!(
            withdrawing,
            Ok(NodeDatum {
                state: NodeEntryState::Withdrawing {
                    claimable_from: EpochIndex::new(12),
                },
                ..node_value()
            }),
        );
        let script_operator = node_with(&[1], Constr(1, vec![Bytes(vec![0x66; 28])]));
        assert_eq!(
            script_operator.map(|node| node.operator),
            Ok(Credential::Script([0x66; 28])),
        );
    }

    #[test]
    fn a_topic_listed_twice_is_held_once() {
        let topic = |byte: u8| Bytes(vec![byte; 32]);
        let listed = List(vec![topic(5), topic(3), topic(5), topic(3), topic(4)]);
        assert_eq!(
            node_with(&[2], listed).map(|node| node.topics),
            Ok(BTreeSet::from([[3; 32], [4; 32], [5; 32]])),
        );
    }

    #[test]
    fn the_publication_policies() {
        let open = topic_with(&[2], Constr(0, vec![]));
        assert_eq!(open.map(|topic| topic.policy), Ok(DatumPolicy::Open));
        assert_eq!(DatumPolicy::Open.publishers(), None);

        // A restricted policy with no key is a policy: it authorises nobody.
        let nobody = topic_with(&[2], Constr(1, vec![List(vec![]), Int(1)]));
        assert_eq!(
            nobody.map(|topic| topic.policy),
            Ok(DatumPolicy::Restricted(Vec::new())),
        );
        assert_eq!(
            DatumPolicy::Restricted(Vec::new()).publishers(),
            Some(BTreeMap::new())
        );

        let live = topic_with(&[4], Constr(0, vec![]));
        assert_eq!(live.map(|topic| topic.state), Ok(TopicEntryState::Live));
    }

    fn entry(alg_id: i128, key: &[u8]) -> PlutusData {
        Constr(0, vec![Int(alg_id), Bytes(key.to_vec())])
    }

    fn publishers_of(entries: Vec<PlutusData>) -> Option<BTreeMap<[u8; 32], SignatureScheme>> {
        topic_with(&[2, 0], List(entries))
            .expect("the datum decodes")
            .policy
            .publishers()
    }

    #[test]
    fn both_schemes_are_read_with_their_keys() {
        let topic = decode_topic(&bytes_of(TOPIC)).expect("decodes");
        assert_eq!(
            topic.policy.publishers(),
            Some(BTreeMap::from([
                ([0x09; 32], SignatureScheme::Ed25519),
                ([0x0a; 32], SignatureScheme::SlhDsaSha2_128s),
            ])),
        );
    }

    #[test]
    fn the_entries_are_kept_as_the_datum_states_them() {
        let entries = vec![
            entry(0x0004, &[3; 32]),
            entry(0x0001, &[1; 1312]),
            entry(0, &[2; 31]),
            entry(0, &[3; 32]),
        ];
        let topic = topic_with(&[2, 0], List(entries)).expect("decodes");
        assert_eq!(
            topic.policy,
            DatumPolicy::Restricted(vec![
                PublisherEntry::new(SignatureScheme::SlhDsaSha2_128s, [3; 32]),
                PublisherEntry {
                    alg_id: 1,
                    key: vec![1; 1312],
                },
                PublisherEntry {
                    alg_id: 0,
                    key: vec![2; 31],
                },
                PublisherEntry::ed25519([3; 32]),
            ]),
        );
        let bytes = encode_topic(&topic);
        assert_eq!(decode_topic(&bytes), Ok(topic));
    }

    #[test]
    fn an_entry_the_node_cannot_use_is_skipped_and_the_rest_stands() {
        let unusable = [
            // Identifiers CIP-0206 assigns to schemes this node does not have.
            entry(0x0001, &[5; 32]),
            entry(0x0002, &[5; 32]),
            entry(0x0003, &[5; 32]),
            // Identifiers no scheme has.
            entry(0x0005, &[5; 32]),
            entry(0xffff, &[5; 32]),
            entry(1 << 16, &[5; 32]),
            entry(i128::from(u64::MAX), &[5; 32]),
            // A known scheme with a key of another length.
            entry(0, &[5; 0]),
            entry(0, &[5; 31]),
            entry(0, &[5; 33]),
            entry(0x0004, &[5; 31]),
            entry(0x0004, &[5; 64]),
        ];
        for bad in unusable {
            let around = vec![entry(0, &[1; 32]), bad.clone(), entry(4, &[9; 32])];
            assert_eq!(
                publishers_of(around),
                Some(BTreeMap::from([
                    ([1; 32], SignatureScheme::Ed25519),
                    ([9; 32], SignatureScheme::SlhDsaSha2_128s),
                ])),
                "{bad:?}",
            );
            // Alone, it leaves a policy that authorises nobody: closed, not
            // open.
            assert_eq!(publishers_of(vec![bad]), Some(BTreeMap::new()));
        }
    }

    #[test]
    fn the_same_key_twice_keeps_the_first_entry() {
        // T7, in both orders of the schemes.
        for (first, second) in [(0, 4), (4, 0)] {
            let scheme = |id: i128| {
                SignatureScheme::from_alg_id(u64::try_from(id).expect("small")).expect("known")
            };
            let listed = vec![
                entry(first, &[7; 32]),
                entry(0, &[2; 32]),
                entry(second, &[7; 32]),
            ];
            assert_eq!(
                publishers_of(listed),
                Some(BTreeMap::from([
                    ([2; 32], SignatureScheme::Ed25519),
                    ([7; 32], scheme(first)),
                ])),
            );
        }
        // An entry that is skipped does not count as the first.
        let listed = vec![entry(1, &[7; 32]), entry(4, &[7; 32]), entry(0, &[7; 32])];
        assert_eq!(
            publishers_of(listed),
            Some(BTreeMap::from([(
                [7; 32],
                SignatureScheme::SlhDsaSha2_128s
            )])),
        );
        // The same entry twice is one publisher.
        let listed = vec![entry(0, &[8; 32]), entry(0, &[8; 32])];
        assert_eq!(
            publishers_of(listed),
            Some(BTreeMap::from([([8; 32], SignatureScheme::Ed25519)])),
        );
    }

    #[test]
    fn the_bare_key_form_is_refused() {
        let bare = |byte: u8| Bytes(vec![byte; 32]);
        for list in [vec![bare(8)], vec![entry(0, &[1; 32]), bare(8)]] {
            assert_eq!(
                topic_with(&[2, 0], List(list)),
                Err(DatumError::Kind {
                    what: "publisher entry"
                }),
            );
        }
    }

    #[test]
    fn a_publisher_key_takes_nothing_but_bytes() {
        for value in [Int(1), List(vec![]), Constr(0, vec![]), Map(vec![])] {
            assert_eq!(
                Datum::Topic.put(&[2, 0, 0, 1], value),
                Err(DatumError::Kind {
                    what: "publisher key"
                }),
            );
        }
    }

    #[test]
    fn a_publisher_scheme_takes_nothing_but_an_integer() {
        for value in [Bytes(vec![0]), List(vec![]), Constr(0, vec![]), Map(vec![])] {
            assert_eq!(
                Datum::Topic.put(&[2, 0, 0, 0], value),
                Err(DatumError::Kind {
                    what: "publisher scheme"
                }),
            );
        }
    }

    // ---- endpoints ---------------------------------------------------------

    fn endpoint_data(host_index: u64, host: &[u8], port: i128) -> PlutusData {
        Constr(
            0,
            vec![Constr(host_index, vec![Bytes(host.to_vec())]), Int(port)],
        )
    }

    /// The endpoint `192.0.2.n:4000 + n` and its Plutus Data.
    fn numbered(n: u8) -> (PlutusData, Endpoint) {
        let port = 4000 + u16::from(n);
        let endpoint = Endpoint {
            host: HostAddr::V4([192, 0, 2, n]),
            port,
        };
        (
            endpoint_data(1, &[192, 0, 2, n], i128::from(port)),
            endpoint,
        )
    }

    fn endpoints_of(list: Vec<PlutusData>) -> Result<Vec<Endpoint>, DatumError> {
        node_with(&[3], List(list)).map(|node| node.endpoints)
    }

    /// Elements of an endpoint list that are not endpoints.
    fn malformed_endpoints() -> Vec<(&'static str, PlutusData)> {
        let mut all = endpoints_with_a_value_out_of_its_rule();
        all.extend(endpoints_of_another_shape());
        all
    }

    /// The shape of an endpoint, with a port, a name or an address the
    /// rules do not allow.
    fn endpoints_with_a_value_out_of_its_rule() -> Vec<(&'static str, PlutusData)> {
        let v4 = [192, 0, 2, 9];
        vec![
            ("port 0", endpoint_data(1, &v4, 0)),
            ("port 65536", endpoint_data(1, &v4, 65_536)),
            ("a negative port", endpoint_data(1, &v4, -1)),
            ("a port over 64 bits", endpoint_data(1, &v4, 1 << 64)),
            (
                "a port that is bytes",
                Constr(
                    0,
                    vec![Constr(1, vec![Bytes(v4.to_vec())]), Bytes(vec![0x0f, 0xa1])],
                ),
            ),
            ("an empty name", endpoint_data(0, b"", 4001)),
            ("a name of 256 bytes", endpoint_data(0, &[b'a'; 256], 4001)),
            (
                "a name with an underscore",
                endpoint_data(0, b"node_1.example", 4001),
            ),
            (
                "a name with a space",
                endpoint_data(0, b"node example", 4001),
            ),
            (
                "a name with a slash",
                endpoint_data(0, b"example/path", 4001),
            ),
            (
                "a name with a colon",
                endpoint_data(0, b"example:4001", 4001),
            ),
            ("a name with a zero byte", endpoint_data(0, b"node\0", 4001)),
            (
                "a name that is not ASCII",
                endpoint_data(0, "nœud.example".as_bytes(), 4001),
            ),
            // Each byte of this one is a letter in Latin-1.
            (
                "a name with a letter beyond ASCII",
                endpoint_data(0, "ê.example".as_bytes(), 4001),
            ),
            (
                "a name that is not UTF-8",
                endpoint_data(0, &[b'a', 0xff], 4001),
            ),
            (
                "an IPv4 address of 3 bytes",
                endpoint_data(1, &[192, 0, 2], 4001),
            ),
            (
                "an IPv4 address of 5 bytes",
                endpoint_data(1, &[192, 0, 2, 9, 9], 4001),
            ),
            (
                "an IPv6 address of 15 bytes",
                endpoint_data(2, &[0x20; 15], 4001),
            ),
            (
                "an IPv6 address of 17 bytes",
                endpoint_data(2, &[0x20; 17], 4001),
            ),
            ("an IPv6 address of 4 bytes", endpoint_data(2, &v4, 4001)),
        ]
    }

    /// Values that do not have the shape of an endpoint.
    fn endpoints_of_another_shape() -> Vec<(&'static str, PlutusData)> {
        let v4 = [192, 0, 2, 9];
        vec![
            ("a fourth kind of host", endpoint_data(3, &v4, 4001)),
            (
                "a fourth kind of host of 16 bytes",
                endpoint_data(3, &[0x20; 16], 4001),
            ),
            (
                "a fourth kind of host that reads as a name",
                endpoint_data(3, b"node.example", 4001),
            ),
            (
                "a host with no field",
                Constr(0, vec![Constr(1, vec![]), Int(4001)]),
            ),
            (
                "a host with two fields",
                Constr(
                    0,
                    vec![
                        Constr(1, vec![Bytes(v4.to_vec()), Bytes(v4.to_vec())]),
                        Int(4001),
                    ],
                ),
            ),
            (
                "a host that is an integer",
                Constr(0, vec![Constr(1, vec![Int(1)]), Int(4001)]),
            ),
            (
                "a host that is bare bytes",
                Constr(0, vec![Bytes(v4.to_vec()), Int(4001)]),
            ),
            (
                "another constructor",
                Constr(1, vec![Constr(1, vec![Bytes(v4.to_vec())]), Int(4001)]),
            ),
            (
                "no port",
                Constr(0, vec![Constr(1, vec![Bytes(v4.to_vec())])]),
            ),
            (
                "a third field",
                Constr(
                    0,
                    vec![Constr(1, vec![Bytes(v4.to_vec())]), Int(4001), Int(0)],
                ),
            ),
            ("no field", Constr(0, vec![])),
            ("an integer", Int(4001)),
            ("bytes", Bytes(v4.to_vec())),
            (
                "a list",
                List(vec![Constr(1, vec![Bytes(v4.to_vec())]), Int(4001)]),
            ),
            ("a map", Map(vec![(Bytes(v4.to_vec()), Int(4001))])),
        ]
    }

    #[test]
    fn a_malformed_endpoint_is_skipped() {
        let (first_data, first) = numbered(1);
        let (second_data, second) = numbered(2);
        for (name, malformed) in malformed_endpoints() {
            let around = endpoints_of(vec![
                first_data.clone(),
                malformed.clone(),
                second_data.clone(),
            ]);
            assert_eq!(around, Ok(vec![first.clone(), second.clone()]), "{name}");
            assert_eq!(endpoints_of(vec![malformed]), Ok(vec![]), "{name} alone");
        }
    }

    /// The endpoints of the node fixture with its endpoint list replaced by
    /// these items, each the bytes of one element in hexadecimal.
    fn endpoints_of_items(items: &[&str]) -> Result<Vec<Endpoint>, DatumError> {
        let count = u8::try_from(items.len()).expect("a short list");
        assert!(count < 24, "the count is in the head's first byte");
        let mut list = hex::encode([0x80 | count]);
        list.push_str(&items.concat());
        let mut node = NODE_ITEMS.to_vec();
        assert_eq!(node[6], "82");
        node.splice(6..9, [list.as_str()]);
        decode_node(&unhex(&node.concat())).map(|node| node.endpoints)
    }

    /// An integer beyond 128 bits is well-formed Plutus Data that
    /// `PlutusData` holds only as the end of its range, so these endpoints
    /// are written as bytes. Wherever it stands in an element of the
    /// endpoint list, the element is left out and the entry stays.
    #[test]
    fn an_endpoint_with_an_integer_beyond_128_bits_is_skipped() {
        let [first, second] = [NODE_ITEMS[7], NODE_ITEMS[8]];
        let kept = node_value().endpoints;
        // The address 192.0.2.9 and what follows it as the port.
        let with_port = |port: &str| format!("d87982d87a8144c0000209{port}");
        let between = endpoints_of_items(&[first, &with_port("190fa2"), second]);
        assert_eq!(
            between.map(|endpoints| endpoints.len()),
            Ok(3),
            "a port of 4002 in the same place is an endpoint",
        );
        for (name, integer) in integers_beyond_128_bits() {
            let malformed = [
                ("the port", with_port(&integer)),
                ("the host", format!("d87982d87a81{integer}190fa1")),
                ("the host kind", format!("d87982{integer}190fa1")),
                (
                    "a third field",
                    format!("d87983d87a8144c0000209190fa1{integer}"),
                ),
                ("the element", integer.clone()),
            ];
            for (place, element) in malformed {
                assert_eq!(
                    endpoints_of_items(&[first, &element, second]),
                    Ok(kept.clone()),
                    "{name} as {place}",
                );
                assert_eq!(
                    endpoints_of_items(&[&element]),
                    Ok(vec![]),
                    "{name} as {place}, alone",
                );
            }
        }
    }

    #[test]
    fn well_formed_endpoints_at_the_ends_of_their_ranges() {
        let all_allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.";
        let longest = "a".repeat(255);
        let cases = [
            (endpoint_data(1, &[0, 0, 0, 0], 1), HostAddr::V4([0; 4]), 1),
            (
                endpoint_data(1, &[255; 4], 65_535),
                HostAddr::V4([255; 4]),
                65_535,
            ),
            (
                endpoint_data(2, &[0xfe; 16], 4001),
                HostAddr::V6([0xfe; 16]),
                4001,
            ),
            (
                endpoint_data(0, b"a", 4001),
                HostAddr::Name("a".to_owned()),
                4001,
            ),
            (
                endpoint_data(0, longest.as_bytes(), 4001),
                HostAddr::Name(longest.clone()),
                4001,
            ),
            (
                endpoint_data(0, all_allowed.as_bytes(), 4001),
                HostAddr::Name(all_allowed.to_owned()),
                4001,
            ),
        ];
        for (data, host, port) in cases {
            assert_eq!(endpoints_of(vec![data]), Ok(vec![Endpoint { host, port }]));
        }
    }

    #[test]
    fn an_empty_endpoint_list_is_a_node_without_endpoints() {
        assert_eq!(endpoints_of(vec![]), Ok(vec![]));
    }

    #[test]
    fn a_ninth_endpoint_is_dropped() {
        assert_eq!(MAX_ENDPOINTS, 8);
        let (data, endpoints): (Vec<_>, Vec<_>) = (1..=9).map(numbered).unzip();
        assert_eq!(
            endpoints_of(data[..8].to_vec()),
            Ok(endpoints[..8].to_vec())
        );
        assert_eq!(endpoints_of(data), Ok(endpoints[..8].to_vec()));
    }

    /// Eight are kept of the well-formed ones: a malformed element does not
    /// take a place.
    #[test]
    fn malformed_endpoints_do_not_count_towards_the_eight() {
        let (data, endpoints): (Vec<_>, Vec<_>) = (1..=10).map(numbered).unzip();
        let malformed = endpoint_data(1, &[192, 0, 2, 99], 0);
        let mut list = Vec::new();
        for item in data {
            list.push(malformed.clone());
            list.push(item);
        }
        assert_eq!(endpoints_of(list), Ok(endpoints[..8].to_vec()));
    }

    // ---- properties --------------------------------------------------------

    fn any_u64() -> impl Strategy<Value = u64> {
        prop_oneof![0_u64..4, any::<u64>(), Just(u64::MAX)]
    }

    fn at_least_one() -> impl Strategy<Value = u64> {
        prop_oneof![1_u64..4, 1..=u64::MAX, Just(u64::MAX)]
    }

    fn any_credential() -> impl Strategy<Value = Credential> {
        prop_oneof![
            any::<[u8; 28]>().prop_map(Credential::Key),
            any::<[u8; 28]>().prop_map(Credential::Script),
        ]
    }

    fn any_beacon() -> impl Strategy<Value = BeaconSource> {
        let seed = prop_oneof![vec(any::<u8>(), 0..40), vec(any::<u8>(), 60..140)];
        prop_oneof![
            (seed, any_u64()).prop_map(|(seed, lead)| BeaconSource::Deterministic { seed, lead }),
            (any_u64(), any_u64(), at_least_one(), any_u64()).prop_map(
                |(zero_epoch, zero_slot, epoch_length, stabilisation_window)| {
                    BeaconSource::LedgerEpochNonce {
                        zero_epoch,
                        zero_slot,
                        epoch_length,
                        stabilisation_window,
                    }
                }
            ),
        ]
    }

    /// An anchor epoch and, perhaps, a pending change that takes effect
    /// after it.
    fn any_anchor_and_pending() -> impl Strategy<Value = (u64, Option<PendingChange>)> {
        let with_pending = (any_u64(), any_u64(), at_least_one())
            .prop_filter("two different epochs", |(a, b, _)| a != b)
            .prop_map(|(a, b, t_epoch)| {
                let change = PendingChange {
                    t_epoch,
                    effective_from: EpochIndex::new(a.max(b)),
                };
                (a.min(b), Some(change))
            });
        prop_oneof![any_u64().prop_map(|anchor| (anchor, None)), with_pending]
    }

    fn any_parameters() -> impl Strategy<Value = ParametersDatum> {
        let authority = prop_oneof![
            Just(Authority::Immutable),
            any_credential().prop_map(Authority::Authorised),
        ];
        (
            (any::<[u8; 28]>(), any::<[u8; 28]>()),
            at_least_one(),
            any_anchor_and_pending(),
            any_u64(),
            authority,
            (at_least_one(), any_u64(), any_u64(), at_least_one()),
            any_beacon(),
        )
            .prop_map(
                |(
                    registries,
                    t_epoch,
                    (anchor, pending),
                    anchor_slot,
                    authority,
                    numbers,
                    beacon,
                )| {
                    ParametersDatum {
                        node_registry: registries.0,
                        topic_registry: registries.1,
                        t_epoch,
                        anchor_epoch: EpochIndex::new(anchor),
                        anchor_slot: Slot(anchor_slot),
                        pending,
                        authority,
                        cutoff_margin: numbers.0,
                        min_notice: numbers.1,
                        deposit: numbers.2,
                        withdrawal_delay: numbers.3,
                        beacon,
                    }
                },
            )
    }

    fn any_endpoint() -> impl Strategy<Value = Endpoint> {
        let host = prop_oneof![
            "[A-Za-z0-9.-]{1,255}".prop_map(HostAddr::Name),
            "[a-z0-9]{1,12}(\\.[a-z0-9-]{1,12}){0,3}".prop_map(HostAddr::Name),
            any::<[u8; 4]>().prop_map(HostAddr::V4),
            any::<[u8; 16]>().prop_map(HostAddr::V6),
        ];
        (host, 1_u16..=u16::MAX).prop_map(|(host, port)| Endpoint { host, port })
    }

    fn any_node() -> impl Strategy<Value = NodeDatum> {
        let state = prop_oneof![
            Just(NodeEntryState::Active),
            any_u64().prop_map(|epoch| NodeEntryState::Withdrawing {
                claimable_from: EpochIndex::new(epoch),
            }),
        ];
        (
            any::<[u8; 32]>(),
            any_credential(),
            btree_set(any::<[u8; 32]>(), 1..5),
            vec(any_endpoint(), 0..=MAX_ENDPOINTS),
            any_u64(),
            any_u64(),
            state,
            vec(any::<u8>(), 64),
        )
            .prop_map(
                |(node_id, operator, topics, endpoints, deposit, registered, state, proof)| {
                    NodeDatum {
                        node_id,
                        pq_root: None,
                        seq: 0,
                        operator,
                        topics,
                        endpoints,
                        deposit,
                        registered_epoch: EpochIndex::new(registered),
                        state,
                        proof: proof.try_into().expect("64 bytes"),
                    }
                },
            )
    }

    /// A publisher entry: mostly of a scheme the node knows with a key of
    /// its length, drawn from few keys so that some repeat; else any
    /// identifier with a key of any length.
    fn any_publisher_entry() -> impl Strategy<Value = PublisherEntry> {
        let usable = (prop::sample::select(SignatureScheme::ALL.to_vec()), 0_u8..4)
            .prop_map(|(scheme, byte)| PublisherEntry::new(scheme, [byte; 32]));
        let any = (prop_oneof![0_u64..8, any::<u64>()], vec(any::<u8>(), 0..40))
            .prop_map(|(alg_id, key)| PublisherEntry { alg_id, key });
        prop_oneof![3 => usable, 1 => any]
    }

    fn any_topic() -> impl Strategy<Value = TopicDatum> {
        let policy = prop_oneof![
            Just(DatumPolicy::Open),
            vec(any_publisher_entry(), 0..5).prop_map(DatumPolicy::Restricted),
        ];
        let state = prop_oneof![
            Just(TopicEntryState::Live),
            any_u64().prop_map(|epoch| TopicEntryState::Ending {
                ends_at: EpochIndex::new(epoch),
            }),
        ];
        (
            any::<[u8; 32]>(),
            any_credential(),
            policy,
            at_least_one(),
            state,
        )
            .prop_map(|(topic_id, owner, policy, retention, state)| TopicDatum {
                topic_id,
                authority: crate::chain::TopicAuthority::of(owner),
                quorum: 1,
                pending: None,
                seq: 0,
                policy,
                retention,
                state,
            })
    }

    /// An element of an endpoint list: well-formed, with the endpoint it
    /// is, or one of the malformed ones.
    fn any_endpoint_element() -> impl Strategy<Value = (PlutusData, Option<Endpoint>)> {
        let well_formed = any_endpoint().prop_map(|endpoint| {
            let data = match &endpoint.host {
                HostAddr::Name(name) => {
                    endpoint_data(0, name.as_bytes(), i128::from(endpoint.port))
                }
                HostAddr::V4(address) => endpoint_data(1, address, i128::from(endpoint.port)),
                HostAddr::V6(address) => endpoint_data(2, address, i128::from(endpoint.port)),
            };
            (data, Some(endpoint))
        });
        let malformed =
            prop::sample::select(malformed_endpoints()).prop_map(|(_, data)| (data, None));
        prop_oneof![well_formed, malformed]
    }

    /// Bytes as a chain might hold them where a datum is expected: noise,
    /// and encodings of datums, in any accepted form, with some bytes
    /// changed or the end cut off.
    fn any_untrusted_datum() -> impl Strategy<Value = Vec<u8>> {
        let encoded = prop_oneof![
            any_parameters().prop_map(|datum| encode_parameters(&datum)),
            any_node().prop_map(|datum| encode_node(&datum)),
            any_topic().prop_map(|datum| encode_topic(&datum)),
        ];
        let damaged = (
            encoded,
            any_choices(),
            vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
            any::<prop::sample::Index>(),
            any::<bool>(),
        )
            .prop_map(|(bytes, mut choices, changes, cut, truncate)| {
                let tree = plutus_data::decode(&bytes).expect("an encoding is Plutus Data");
                let mut bytes = encode_in_some_form(&tree, &mut choices);
                for (at, value) in changes {
                    let at = at.index(bytes.len());
                    bytes[at] = value;
                }
                if truncate {
                    bytes.truncate(cut.index(bytes.len()));
                }
                bytes
            });
        prop_oneof![vec(any::<u8>(), 0..300), damaged]
    }

    proptest! {
        #[test]
        fn parameters_round_trip(datum in any_parameters()) {
            prop_assert_eq!(decode_parameters(&encode_parameters(&datum)), Ok(datum));
        }

        #[test]
        fn a_node_registration_round_trips(datum in any_node()) {
            prop_assert_eq!(decode_node(&encode_node(&datum)), Ok(datum));
        }

        #[test]
        fn a_topic_registration_round_trips(datum in any_topic()) {
            prop_assert_eq!(decode_topic(&encode_topic(&datum)), Ok(datum));
        }

        /// The definite encoding of an accepted topic datum, decoded and
        /// written again, is the same bytes: the reader keeps every entry,
        /// in its order.
        #[test]
        fn a_topic_datum_decoded_and_encoded_is_the_same_bytes(datum in any_topic()) {
            let bytes = encode_topic(&datum);
            let decoded = decode_topic(&bytes).expect("an encoded datum decodes");
            prop_assert_eq!(encode_topic(&decoded), bytes);
        }

        /// The publishers are the usable entries, each key with the scheme
        /// of its first usable entry.
        #[test]
        fn the_publishers_are_the_first_usable_entry_of_each_key(
            entries in vec(any_publisher_entry(), 0..8),
        ) {
            let mut expected = BTreeMap::new();
            for entry in &entries {
                let Some(scheme) = SignatureScheme::from_alg_id(entry.alg_id) else {
                    continue;
                };
                if entry.key.len() != scheme.public_key_len() {
                    continue;
                }
                let key: [u8; 32] = entry.key.as_slice().try_into().expect("32 bytes today");
                expected.entry(key).or_insert(scheme);
            }
            prop_assert_eq!(DatumPolicy::Restricted(entries).publishers(), Some(expected));
        }

        /// Indefinite arrays, chunked byte strings, wider heads, the general
        /// constructor form: the datum is the same.
        #[test]
        fn parameters_decode_alike_in_every_form(
            datum in any_parameters(),
            mut choices in any_choices(),
        ) {
            let tree = plutus_data::decode(&encode_parameters(&datum)).expect("Plutus Data");
            let bytes = encode_in_some_form(&tree, &mut choices);
            prop_assert_eq!(decode_parameters(&bytes), Ok(datum));
        }

        #[test]
        fn a_node_registration_decodes_alike_in_every_form(
            datum in any_node(),
            mut choices in any_choices(),
        ) {
            let tree = plutus_data::decode(&encode_node(&datum)).expect("Plutus Data");
            let bytes = encode_in_some_form(&tree, &mut choices);
            prop_assert_eq!(decode_node(&bytes), Ok(datum));
        }

        #[test]
        fn a_topic_registration_decodes_alike_in_every_form(
            datum in any_topic(),
            mut choices in any_choices(),
        ) {
            let tree = plutus_data::decode(&encode_topic(&datum)).expect("Plutus Data");
            let bytes = encode_in_some_form(&tree, &mut choices);
            prop_assert_eq!(decode_topic(&bytes), Ok(datum));
        }

        /// Of any endpoint list, the well-formed elements are kept in their
        /// order, up to eight of them.
        #[test]
        fn the_endpoints_kept_are_the_first_eight_well_formed_ones(
            elements in vec(any_endpoint_element(), 0..24),
        ) {
            let (list, endpoints): (Vec<_>, Vec<_>) = elements.into_iter().unzip();
            let expected: Vec<Endpoint> = endpoints.into_iter().flatten().take(8).collect();
            prop_assert_eq!(endpoints_of(list), Ok(expected));
        }

        #[test]
        fn a_strict_prefix_of_a_datum_is_refused(
            datum in any_node(),
            cut in any::<prop::sample::Index>(),
        ) {
            let bytes = encode_node(&datum);
            let prefix = &bytes[..cut.index(bytes.len())];
            prop_assert_eq!(decode_node(prefix), Err(DatumError::Cbor(CborFault::Truncated)));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// No input panics in any of the three decoders, and a datum that is
        /// accepted is one the encoder writes back to the same value.
        #[test]
        fn arbitrary_bytes_never_panic(bytes in any_untrusted_datum()) {
            if let Ok(datum) = decode_parameters(&bytes) {
                prop_assert_eq!(decode_parameters(&encode_parameters(&datum)), Ok(datum));
            }
            if let Ok(datum) = decode_node(&bytes) {
                prop_assert_eq!(decode_node(&encode_node(&datum)), Ok(datum));
            }
            if let Ok(datum) = decode_topic(&bytes) {
                prop_assert_eq!(decode_topic(&encode_topic(&datum)), Ok(datum));
            }
        }
    }
}
