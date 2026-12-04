//! Shared declarative builders for strategy unit tests (the `strategies/`
//! sibling of `connection_state::test_support`): alias-derived ids and the
//! recurring set/map/view fixtures every strategy test constructs.
//!
//! Test-only (`#[cfg(test)]` at the module declaration); adding a field to
//! [`NodeView`] is a one-place change here rather than a per-test-module sweep.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use crate::connection_state::{LinkKey, LinkKind, LinkState};
use crate::crypto::PublicKey;
use crate::epoch::{EpochContext, EpochIndex, EpochRandomness};
use crate::peer::PeerId;
use crate::profile::{CipProfile, DeploymentId, Profile};
use crate::strategies::view::NodeView;
use crate::topic::TopicId;

/// An alias-derived [`PeerId`].
pub(crate) fn peer(s: &str) -> PeerId {
    PeerId::from_str(s).expect("valid peer id")
}

/// A [`TopicId`] from its string form.
pub(crate) fn topic(s: &str) -> TopicId {
    TopicId::from_str(s).expect("valid topic id")
}

/// A subscription set from topic names.
pub(crate) fn subscriptions(topics: &[&str]) -> BTreeSet<TopicId> {
    topics.iter().map(|t| topic(t)).collect()
}

/// A per-topic candidate map from `(topic, members)` entries — the stored
/// (`Arc`-shared, full-membership) shape; include `"self"` among the members
/// to exercise the view's read-time self-exclusion (ADR 0038).
pub(crate) fn candidates(entries: &[(&str, &[&str])]) -> BTreeMap<TopicId, Arc<BTreeSet<PeerId>>> {
    entries
        .iter()
        .map(|(t, peers)| (topic(t), Arc::new(peers.iter().map(|p| peer(p)).collect())))
        .collect()
}

/// The id every `view()` fixture carries as the node's own — matches the
/// `peer("self")` identity the strategy constructors use, so a fixture that
/// lists `"self"` among a topic's members observes the read-time exclusion.
pub(crate) fn view_self() -> &'static PeerId {
    static SELF: OnceLock<PeerId> = OnceLock::new();
    SELF.get_or_init(|| peer("self"))
}

/// A downstream link map of accepted **relay** entries (`Active`) from
/// `(peer, topic)` pairs — the pre-015 "downstream set" fixture.
pub(crate) fn downstream(entries: &[(&str, &str)]) -> BTreeMap<LinkKey, LinkState> {
    links_of(entries, LinkKind::Relay)
}

/// A link map with one `Active` entry of `kind` per `(peer, topic)` pair.
pub(crate) fn links_of(entries: &[(&str, &str)], kind: LinkKind) -> BTreeMap<LinkKey, LinkState> {
    entries
        .iter()
        .map(|(p, t)| (LinkKey::new(topic(t), peer(p), kind), LinkState::Active))
        .collect()
}

/// A shared empty link map for the (majority of) view fixtures that hold no
/// upstream links — keeps the `view()` builder signatures unchanged.
pub(crate) fn no_links() -> &'static BTreeMap<LinkKey, LinkState> {
    static EMPTY: OnceLock<BTreeMap<LinkKey, LinkState>> = OnceLock::new();
    EMPTY.get_or_init(BTreeMap::new)
}

/// A [`NodeView`] over the borrowed fixtures (epoch nonce 0 — the v1 default;
/// no upstream links).
pub(crate) fn view<'a>(
    subs: &'a BTreeSet<TopicId>,
    cands: &'a BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    down: &'a BTreeMap<LinkKey, LinkState>,
) -> NodeView<'a> {
    view_with_nonce(subs, cands, down, 0)
}

/// A [`NodeView`] over the borrowed fixtures in the prototype epoch of an
/// explicit nonce.
pub(crate) fn view_with_nonce<'a>(
    subs: &'a BTreeSet<TopicId>,
    cands: &'a BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    down: &'a BTreeMap<LinkKey, LinkState>,
    epoch_nonce: u64,
) -> NodeView<'a> {
    NodeView {
        subscriptions: subs,
        self_id: view_self(),
        candidates: cands,
        upstream: no_links(),
        downstream: down,
        epoch: EpochContext::prototype(epoch_nonce),
        profile: Profile::Prototype,
        admitted_counts: no_admissions(),
    }
}

/// A shared empty admissions-count map — view fixtures spend no budget
/// unless a test says otherwise via [`view_with_admitted`].
pub(crate) fn no_admissions() -> &'static BTreeMap<(TopicId, LinkKind), usize> {
    static EMPTY: OnceLock<BTreeMap<(TopicId, LinkKind), usize>> = OnceLock::new();
    EMPTY.get_or_init(BTreeMap::new)
}

/// A [`NodeView`] over the borrowed fixtures with an explicit
/// admissions-count map (the ADR 0042 budget's spent counts).
pub(crate) fn view_with_admitted<'a>(
    subs: &'a BTreeSet<TopicId>,
    cands: &'a BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    down: &'a BTreeMap<LinkKey, LinkState>,
    admitted: &'a BTreeMap<(TopicId, LinkKind), usize>,
) -> NodeView<'a> {
    NodeView {
        subscriptions: subs,
        self_id: view_self(),
        candidates: cands,
        upstream: no_links(),
        downstream: down,
        epoch: EpochContext::prototype(0),
        profile: Profile::Prototype,
        admitted_counts: admitted,
    }
}

/// A [`NodeView`] with an explicit **upstream** link map as well (publisher
/// acceptance fixtures count publisher upstreams).
pub(crate) fn view_with_upstream<'a>(
    subs: &'a BTreeSet<TopicId>,
    cands: &'a BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    up: &'a BTreeMap<LinkKey, LinkState>,
    down: &'a BTreeMap<LinkKey, LinkState>,
) -> NodeView<'a> {
    NodeView {
        subscriptions: subs,
        self_id: view_self(),
        candidates: cands,
        upstream: up,
        downstream: down,
        epoch: EpochContext::prototype(0),
        profile: Profile::Prototype,
        admitted_counts: no_admissions(),
    }
}

/// A [`NodeView`] for the node `self_id` under an explicit profile and epoch,
/// with no links held and no admission spent: the fixture of the tests that
/// leave the prototype profile.
pub(crate) fn view_under<'a>(
    profile: Profile,
    epoch: EpochContext,
    self_id: &'a PeerId,
    subs: &'a BTreeSet<TopicId>,
    cands: &'a BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
) -> NodeView<'a> {
    view_under_with_admitted(profile, epoch, self_id, subs, cands, no_admissions())
}

/// [`view_under`] with an explicit admissions-count map: what a symmetric
/// acceptance instance's budget is spent against.
pub(crate) fn view_under_with_admitted<'a>(
    profile: Profile,
    epoch: EpochContext,
    self_id: &'a PeerId,
    subs: &'a BTreeSet<TopicId>,
    cands: &'a BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    admitted: &'a BTreeMap<(TopicId, LinkKind), usize>,
) -> NodeView<'a> {
    NodeView {
        subscriptions: subs,
        self_id,
        candidates: cands,
        upstream: no_links(),
        downstream: no_links(),
        epoch,
        profile,
        admitted_counts: admitted,
    }
}

/// A CIP profile, over a fixed deployment.
pub(crate) fn cip_profile() -> Profile {
    Profile::Cip(CipProfile {
        deployment: DeploymentId::from_script_hash([7; DeploymentId::LEN]),
    })
}

/// The 32-byte key of the numbered node of a CIP-profile fixture: its first
/// two bytes spell `n`, so the nodes sort by their number.
pub(crate) fn cip_key(n: u16) -> [u8; 32] {
    let mut bytes = [0xc0; 32];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    bytes
}

/// The identity of the numbered node of a CIP-profile fixture.
pub(crate) fn cip_peer(n: u16) -> PeerId {
    PeerId::new(PublicKey::new(cip_key(n).to_vec()))
}

/// The stored membership of `topic` with the nodes `0..members` on it.
pub(crate) fn cip_members(
    topic: &TopicId,
    members: u16,
) -> BTreeMap<TopicId, Arc<BTreeSet<PeerId>>> {
    BTreeMap::from([(
        topic.clone(),
        Arc::new((0..members).map(cip_peer).collect()),
    )])
}

/// A CIP-profile epoch: its index and its 32 bytes of randomness.
pub(crate) fn cip_epoch(index: u64, randomness: &[u8; 32]) -> EpochContext {
    EpochContext {
        index: EpochIndex::new(index),
        randomness: EpochRandomness::from_bytes(randomness).expect("32 bytes"),
    }
}
