//! The registry transactions of a devnet, built the way a validator would
//! let them through.
//!
//! A devnet has no validators: whatever is appended to its log is on its
//! chain. These builders are the executable form of what
//! `docs/contract-requirements.md` asks of the validators, so that the
//! devnet's own tools write only what a conforming deployment would
//! accept. Each returns the transaction to submit, or the rule it would
//! break. A test that wants an entry no validator would let through writes
//! it with [`DevnetChain::submit`](crate::chain::DevnetChain::submit).
//!
//! Every builder acts as the devnet's one operator, owner and authority
//! (the manifest's `operator`), and refuses an entry another credential
//! holds.

use std::collections::BTreeSet;

use blake2::digest::consts::U28;
use blake2::{Blake2b, Digest};

use crate::chain::devnet::MAX_DATUM_LEN;
use crate::chain::{
    encode_node, encode_parameters, encode_topic, Credential, DatumPolicy, DevnetOutput, DevnetTx,
    Endpoint, Hash28, NodeDatum, NodeEntryState, OutputRef, ParametersDatum, Slot, TopicAuthority,
    TopicDatum, TopicEntryState, MAX_ENDPOINTS,
};
use crate::cip::{registration, topic_id};
use crate::epoch::{EpochIndex, EpochSchedule};
use crate::Ed25519Signer;

use super::ledger::DevnetLedger;

/// The rule a transaction would break.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TxError {
    /// The chain has no readable parameter output.
    #[error("the chain has no readable parameter output")]
    NoParameters,
    /// No entry has that identifier.
    #[error("no such entry")]
    NoSuchEntry,
    /// The node is registered already.
    #[error("the node is registered already")]
    AlreadyRegistered,
    /// The entry's operator, or the topic's owner, is not a credential the
    /// devnet signs with.
    #[error("the entry's operator is not among the transaction's signers")]
    NotOperator,
    /// The entry is being withdrawn.
    #[error("the entry is withdrawing")]
    Withdrawing,
    /// The entry is not being withdrawn.
    #[error("the entry is not withdrawing")]
    NotWithdrawing,
    /// The deposit cannot be claimed yet.
    #[error("the deposit can be claimed from epoch {claimable_from}, and this is epoch {now}")]
    ClaimTooEarly {
        /// The first epoch it can be claimed in.
        claimable_from: u64,
        /// The epoch it is.
        now: u64,
    },
    /// A node entry lists no topic.
    #[error("a node entry lists at least one topic")]
    EmptyTopics,
    /// A topic listed has no live entry.
    #[error("topic {0} has no live entry")]
    UnknownTopic(String),
    /// A topic's retention is 0.
    #[error("retention must be at least 1")]
    RetentionTooSmall,
    /// The epoch of an end, or of the end it moves or cancels, is inside
    /// the notice period.
    #[error("the announced epoch is inside the notice period")]
    InsideNotice,
    /// An end is moved to an earlier epoch.
    #[error("an end can only be moved later")]
    EndBroughtForward,
    /// The topic has no end to cancel.
    #[error("the topic has no announced end")]
    NotEnding,
    /// The owner credential is the hash of a listed publisher key.
    #[error("the owner credential must not be a publisher key's hash")]
    OwnerIsPublisher,
    /// More of something than an entry holds.
    #[error("too many {what}: {got} (limit {limit})")]
    TooMany {
        /// What.
        what: &'static str,
        /// How many there are.
        got: usize,
        /// How many there may be.
        limit: usize,
    },
}

/// The hashes and the credential a devnet's transactions are built with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Registries {
    /// The parameter script.
    pub parameter: Hash28,
    /// The node registry.
    pub node_registry: Hash28,
    /// The topic registry.
    pub topic_registry: Hash28,
    /// The devnet's operator, owner and authority.
    pub operator: Hash28,
}

impl Registries {
    fn me(&self) -> Credential {
        Credential::Key(self.operator)
    }
}

fn output(payment: Hash28, lovelace: u64, datum: Vec<u8>) -> DevnetOutput {
    DevnetOutput {
        payment,
        lovelace,
        tokens: Vec::new(),
        inline_datum: Some(datum),
    }
}

fn fits(datum: Vec<u8>) -> Result<Vec<u8>, TxError> {
    if datum.len() > MAX_DATUM_LEN {
        return Err(TxError::TooMany {
            what: "bytes in a datum",
            got: datum.len(),
            limit: MAX_DATUM_LEN,
        });
    }
    Ok(datum)
}

fn parameters(ledger: &DevnetLedger) -> Result<&ParametersDatum, TxError> {
    ledger
        .parameters()
        .map(|(_, datum)| datum)
        .ok_or(TxError::NoParameters)
}

fn schedule(ledger: &DevnetLedger) -> Result<EpochSchedule, TxError> {
    EpochSchedule::from_parameters(parameters(ledger)?).map_err(|_| TxError::NoParameters)
}

/// The epoch `slot` is in under the parameters `ledger` holds; the anchor
/// epoch before the anchor.
pub fn epoch_now(ledger: &DevnetLedger, slot: Slot) -> Result<EpochIndex, TxError> {
    Ok(epoch_at(&schedule(ledger)?, slot))
}

/// The epoch `slot` is in; the anchor epoch before the anchor.
fn epoch_at(schedule: &EpochSchedule, slot: Slot) -> EpochIndex {
    schedule
        .epoch_at(slot)
        .unwrap_or_else(|| schedule.anchor_epoch())
}

/// Whether `topic` has an entry that has not ended by `now`.
fn live(ledger: &DevnetLedger, topic: &[u8; 32], now: EpochIndex) -> bool {
    ledger
        .topic(topic)
        .is_some_and(|(_, _, datum)| match datum.state {
            TopicEntryState::Live => true,
            TopicEntryState::Ending { ends_at } => ends_at > now,
        })
}

fn check_topics(
    ledger: &DevnetLedger,
    topics: &BTreeSet<[u8; 32]>,
    now: EpochIndex,
) -> Result<(), TxError> {
    if topics.is_empty() {
        return Err(TxError::EmptyTopics);
    }
    match topics.iter().find(|topic| !live(ledger, topic, now)) {
        Some(topic) => Err(TxError::UnknownTopic(hex::encode(topic))),
        None => Ok(()),
    }
}

fn check_endpoints(endpoints: &[Endpoint]) -> Result<(), TxError> {
    if endpoints.len() > MAX_ENDPOINTS {
        return Err(TxError::TooMany {
            what: "endpoints",
            got: endpoints.len(),
            limit: MAX_ENDPOINTS,
        });
    }
    Ok(())
}

/// The key hash a credential of a publisher key would be.
#[must_use]
pub fn key_hash(key: &[u8]) -> Hash28 {
    Blake2b::<U28>::digest(key).into()
}

fn check_owner(owner: &Credential, policy: &DatumPolicy) -> Result<(), TxError> {
    match (owner, policy) {
        (Credential::Key(hash), DatumPolicy::Restricted(keys))
            if keys.iter().any(|entry| key_hash(&entry.key) == *hash) =>
        {
            Err(TxError::OwnerIsPublisher)
        }
        _ => Ok(()),
    }
}

/// The node entry of `node`, which the devnet's operator holds.
fn own_node<'a>(
    registries: &Registries,
    ledger: &'a DevnetLedger,
    node: &[u8; 32],
) -> Result<&'a (OutputRef, u64, NodeDatum), TxError> {
    let entry = ledger.node(node).ok_or(TxError::NoSuchEntry)?;
    if entry.2.operator != registries.me() {
        return Err(TxError::NotOperator);
    }
    Ok(entry)
}

/// The topic entry of `topic`, which the devnet's operator owns.
fn own_topic<'a>(
    registries: &Registries,
    ledger: &'a DevnetLedger,
    topic: &[u8; 32],
) -> Result<&'a (OutputRef, u64, TopicDatum), TxError> {
    let entry = ledger.topic(topic).ok_or(TxError::NoSuchEntry)?;
    if entry.2.authority.credential() != Some(registries.me()) {
        return Err(TxError::NotOperator);
    }
    Ok(entry)
}

/// A transaction that spends `place` and creates `outputs`, signed by the
/// operator.
fn continuing(registries: &Registries, place: OutputRef, outputs: Vec<DevnetOutput>) -> DevnetTx {
    DevnetTx {
        inputs: vec![place],
        outputs,
        signers: vec![registries.operator],
    }
}

/// The parameter output, created from `fuel`.
#[must_use]
pub fn create_parameters(
    registries: &Registries,
    datum: &ParametersDatum,
    fuel: OutputRef,
) -> DevnetTx {
    DevnetTx {
        inputs: vec![fuel],
        outputs: vec![output(registries.parameter, 2, encode_parameters(datum))],
        signers: vec![registries.operator],
    }
}

/// A new topic, created from `fuel`, and its identifier.
pub fn create_topic(
    registries: &Registries,
    policy: DatumPolicy,
    retention: u64,
    fuel: OutputRef,
) -> Result<(DevnetTx, [u8; 32]), TxError> {
    if retention == 0 {
        return Err(TxError::RetentionTooSmall);
    }
    check_owner(&registries.me(), &policy)?;
    let id = topic_id::derive(&fuel);
    let datum = TopicDatum {
        topic_id: id,
        authority: TopicAuthority::of(registries.me()),
        policy,
        quorum: 1,
        retention,
        state: TopicEntryState::Live,
        pending: None,
        seq: 0,
    };
    let tx = DevnetTx {
        inputs: vec![fuel],
        outputs: vec![output(
            registries.topic_registry,
            2,
            fits(encode_topic(&datum))?,
        )],
        signers: vec![registries.operator],
    };
    Ok((tx, id))
}

/// The registration of the node `signer` holds, by the devnet's operator,
/// in the epoch `now`, created from `fuel`.
pub fn register_node(
    registries: &Registries,
    ledger: &DevnetLedger,
    signer: &Ed25519Signer,
    topics: BTreeSet<[u8; 32]>,
    endpoints: Vec<Endpoint>,
    now: EpochIndex,
    fuel: OutputRef,
) -> Result<DevnetTx, TxError> {
    let deposit = parameters(ledger)?.deposit;
    let node_id = signer.public_key_bytes();
    if ledger.node(&node_id).is_some() {
        return Err(TxError::AlreadyRegistered);
    }
    check_topics(ledger, &topics, now)?;
    check_endpoints(&endpoints)?;
    let proof = registration::sign_proof(signer, &registries.operator)
        .expect("an Ed25519 key signs a proof");
    let datum = NodeDatum {
        node_id,
        operator: registries.me(),
        topics,
        endpoints,
        deposit,
        registered_epoch: now,
        state: NodeEntryState::Active,
        proof,
        pq_root: None,
        seq: 0,
    };
    Ok(DevnetTx {
        inputs: vec![fuel],
        outputs: vec![output(
            registries.node_registry,
            deposit,
            fits(encode_node(&datum))?,
        )],
        signers: vec![registries.operator],
    })
}

/// The update of `node`'s topics or endpoints, at the epoch `now`. The
/// identity, the proof, the deposit and the state stay as they are.
pub fn update_node(
    registries: &Registries,
    ledger: &DevnetLedger,
    node: &[u8; 32],
    topics: Option<BTreeSet<[u8; 32]>>,
    endpoints: Option<Vec<Endpoint>>,
    now: EpochIndex,
) -> Result<DevnetTx, TxError> {
    let (place, lovelace, datum) = own_node(registries, ledger, node)?;
    let mut datum = datum.clone();
    datum.seq += 1;
    if let Some(topics) = topics {
        // Only the topics newly listed need a live entry.
        let new: BTreeSet<[u8; 32]> = topics.difference(&datum.topics).copied().collect();
        if topics.is_empty() {
            return Err(TxError::EmptyTopics);
        }
        if !new.is_empty() {
            check_topics(ledger, &new, now)?;
        }
        datum.topics = topics;
    }
    if let Some(endpoints) = endpoints {
        check_endpoints(&endpoints)?;
        datum.endpoints = endpoints;
    }
    let out = output(
        registries.node_registry,
        *lovelace,
        fits(encode_node(&datum))?,
    );
    Ok(continuing(registries, *place, vec![out]))
}

/// The retirement of `node` at `now`: its entry becomes withdrawing, and
/// its deposit can be claimed from the epoch [`claimable_from`] gives.
pub fn retire_node(
    registries: &Registries,
    ledger: &DevnetLedger,
    node: &[u8; 32],
    now: Slot,
) -> Result<DevnetTx, TxError> {
    let schedule = schedule(ledger)?;
    let delay = parameters(ledger)?.withdrawal_delay;
    let (place, lovelace, datum) = own_node(registries, ledger, node)?;
    if datum.state != NodeEntryState::Active {
        return Err(TxError::Withdrawing);
    }
    let min_notice = parameters(ledger)?.min_notice;
    let mut datum = datum.clone();
    datum.seq += 1;
    datum.state = NodeEntryState::Withdrawing {
        claimable_from: claimable_from(&schedule, min_notice, delay, now),
    };
    let out = output(registries.node_registry, *lovelace, encode_node(&datum));
    Ok(continuing(registries, *place, vec![out]))
}

/// The first epoch in which the deposit of a node retired at `now` can be
/// claimed: `max(e_wait + delay, e_last + 1)`, where `e_wait` is the first
/// epoch that starts at or after `now`, and `e_last` the last epoch whose
/// start is less than `min_notice` slots after `now`, the last whose
/// snapshot may have been fixed with the node active.
#[must_use]
pub fn claimable_from(
    schedule: &EpochSchedule,
    min_notice: u64,
    delay: u64,
    now: Slot,
) -> EpochIndex {
    let e_wait = match schedule.epoch_at(now) {
        // Before the first epoch: the first epoch starts after `now`.
        None => schedule.anchor_epoch(),
        Some(epoch) if schedule.start_slot(epoch).is_ok_and(|start| start == now) => epoch,
        Some(epoch) => EpochIndex::new(epoch.get().saturating_add(1)),
    };
    let waited = e_wait.get().saturating_add(delay);
    let e_last = now
        .0
        .saturating_add(min_notice)
        .checked_sub(1)
        .and_then(|slot| schedule.epoch_at(Slot(slot)));
    EpochIndex::new(e_last.map_or(waited, |last| waited.max(last.get().saturating_add(1))))
}

/// The claim of `node`'s deposit at `now`: the entry is spent and its
/// lovelace paid to the operator.
pub fn claim_node(
    registries: &Registries,
    ledger: &DevnetLedger,
    node: &[u8; 32],
    now: Slot,
) -> Result<DevnetTx, TxError> {
    let schedule = schedule(ledger)?;
    let (place, lovelace, datum) = own_node(registries, ledger, node)?;
    let NodeEntryState::Withdrawing { claimable_from } = datum.state else {
        return Err(TxError::NotWithdrawing);
    };
    let epoch = epoch_at(&schedule, now);
    if epoch < claimable_from {
        return Err(TxError::ClaimTooEarly {
            claimable_from: claimable_from.get(),
            now: epoch.get(),
        });
    }
    let refund = DevnetOutput {
        payment: registries.operator,
        lovelace: *lovelace,
        tokens: Vec::new(),
        inline_datum: None,
    };
    Ok(continuing(registries, *place, vec![refund]))
}

/// A new publication policy for `topic`.
pub fn set_policy(
    registries: &Registries,
    ledger: &DevnetLedger,
    topic: &[u8; 32],
    policy: DatumPolicy,
) -> Result<DevnetTx, TxError> {
    let (place, lovelace, datum) = own_topic(registries, ledger, topic)?;
    let owner = datum.authority.credential().ok_or(TxError::NotOperator)?;
    check_owner(&owner, &policy)?;
    let mut datum = datum.clone();
    datum.seq += 1;
    datum.policy = policy;
    let out = output(
        registries.topic_registry,
        *lovelace,
        fits(encode_topic(&datum))?,
    );
    Ok(continuing(registries, *place, vec![out]))
}

/// Whether epoch `epoch` starts at least `min_notice` slots after `now`.
fn with_notice(schedule: &EpochSchedule, min_notice: u64, epoch: EpochIndex, now: Slot) -> bool {
    schedule
        .start_slot(epoch)
        .is_ok_and(|start| start.0 >= now.0.saturating_add(min_notice))
}

/// The end of `topic` at the epoch `ends_at`, announced at `now`, or an
/// end announced before moved later.
pub fn announce_end(
    registries: &Registries,
    ledger: &DevnetLedger,
    topic: &[u8; 32],
    ends_at: EpochIndex,
    now: Slot,
) -> Result<DevnetTx, TxError> {
    let schedule = schedule(ledger)?;
    let min_notice = parameters(ledger)?.min_notice;
    let (place, lovelace, datum) = own_topic(registries, ledger, topic)?;
    if let TopicEntryState::Ending { ends_at: before } = datum.state {
        if ends_at < before {
            return Err(TxError::EndBroughtForward);
        }
        if !with_notice(&schedule, min_notice, before, now) {
            return Err(TxError::InsideNotice);
        }
    }
    if !with_notice(&schedule, min_notice, ends_at, now) {
        return Err(TxError::InsideNotice);
    }
    let mut datum = datum.clone();
    datum.seq += 1;
    datum.state = TopicEntryState::Ending { ends_at };
    let out = output(registries.topic_registry, *lovelace, encode_topic(&datum));
    Ok(continuing(registries, *place, vec![out]))
}

/// The cancellation, at `now`, of the end announced for `topic`.
pub fn cancel_end(
    registries: &Registries,
    ledger: &DevnetLedger,
    topic: &[u8; 32],
    now: Slot,
) -> Result<DevnetTx, TxError> {
    let schedule = schedule(ledger)?;
    let min_notice = parameters(ledger)?.min_notice;
    let (place, lovelace, datum) = own_topic(registries, ledger, topic)?;
    let TopicEntryState::Ending { ends_at } = datum.state else {
        return Err(TxError::NotEnding);
    };
    if !with_notice(&schedule, min_notice, ends_at, now) {
        return Err(TxError::InsideNotice);
    }
    let mut datum = datum.clone();
    datum.seq += 1;
    datum.state = TopicEntryState::Live;
    let out = output(registries.topic_registry, *lovelace, encode_topic(&datum));
    Ok(continuing(registries, *place, vec![out]))
}

#[cfg(test)]
mod tests;
