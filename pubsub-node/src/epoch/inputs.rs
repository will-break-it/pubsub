//! The values the chain reader hands to the node's state: what an epoch is
//! derived from, what the chain has confirmed since, and how the reader is
//! doing.
//!
//! An epoch is derived from a [`RegistrySnapshot`]: the registries as they
//! stood at the epoch's registration cutoff, and never as the chain
//! currently stands (CIP, "The snapshot and the registration cutoff"). The
//! snapshot fixes who is registered, which topics each node lists, and every
//! topic's publication policy, so that all nodes of an epoch derive the same
//! topology and accept the same publishers. [`EpochInputs`] is one epoch's
//! snapshot with its slots and its randomness.
//!
//! One thing does not wait for a snapshot. A change of a topic's policy that
//! takes a publisher's permission away is a revocation, and it holds from
//! the moment the chain confirms it (CIP, "The topic registry"). A
//! [`TipNarrowing`] is what is left of a topic's permissions after every
//! policy the chain has confirmed since the cutoff, and a [`TipView`] carries
//! the narrowings of the epochs a node is in or has prepared.
//!
//! These are plain values. The reader builds them from what it has parsed
//! and the state reads them; nothing here reads the chain, and nothing here
//! knows the node's state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::context::{EpochIndex, EpochRandomness};
use super::schedule::EpochSchedule;
use crate::chain::{BlockRef, Slot};
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::PublicKey;
use crate::profile::DeploymentId;
use crate::topic::TopicId;
use crate::topic_registry::PublicationPolicy;

/// The registries of one deployment as they stood at a registration cutoff.
///
/// Only entries the reader's rules found valid are here, and of several
/// entries with one key or one topic identifier only the one that counts.
///
/// The reader builds a snapshot from 32-byte keys and 32-byte topic
/// identifiers. The fields are public and their types can hold other
/// things (a key of another length, a topic identified by a name); a
/// snapshot that holds one has no digest
/// ([`snapshot_digest`](crate::chain::snapshot_digest)).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrySnapshot {
    /// The deployment whose registries these are.
    pub deployment: DeploymentId,
    /// The registration cutoff the snapshot was read at: every confirmed
    /// transaction with a slot up to this one counts, and none after it.
    pub cutoff: Slot,
    /// The epoch schedule as the parameter output stated it at the cutoff.
    pub schedule: EpochSchedule,
    /// The node entries, by identity key.
    pub nodes: BTreeMap<PublicKey, NodeRecord>,
    /// The topic entries, by topic identifier.
    pub topics: BTreeMap<TopicId, TopicRecord>,
    /// The digest of everything above
    /// ([`snapshot_digest`](crate::chain::snapshot_digest)). Two nodes that
    /// read the same registries at the same cutoff hold the same digest.
    pub digest: [u8; 32],
}

/// One node entry of a snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeRecord {
    /// Whether the entry is active. An entry that is not is withdrawing:
    /// its operator has retired it and its output is not yet spent.
    pub active: bool,
    /// The topics the entry lists, as it lists them. A topic listed here
    /// need not be live, nor be in the snapshot at all.
    pub topics: BTreeSet<TopicId>,
}

/// One topic entry of a snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopicRecord {
    /// Who may publish on the topic.
    pub policy: PublicationPolicy,
    /// The topic's retention window, in epochs.
    pub retention: u64,
    /// The epoch from which the topic has ended, if its owner has announced
    /// an end. `None` for a topic with no end announced.
    pub ends_at: Option<EpochIndex>,
    /// The signature scheme of each publisher of a restricted policy whose
    /// scheme is not Ed25519. A key not here signs with Ed25519: every
    /// publisher of an open topic, every node identity, and every publisher
    /// the prototype profile names. See [`TopicRecord::scheme_of`].
    pub schemes: BTreeMap<PublicKey, SignatureScheme>,
}

impl TopicRecord {
    /// The scheme `publisher` signs with on this topic.
    ///
    /// Whether `publisher` may publish at all is the policy's to say; a key
    /// the policy does not name is given Ed25519 here.
    #[must_use]
    pub fn scheme_of(&self, publisher: &PublicKey) -> SignatureScheme {
        self.schemes
            .get(publisher)
            .copied()
            .unwrap_or(SignatureScheme::Ed25519)
    }
}

impl RegistrySnapshot {
    /// Whether `topic` is live in epoch `e`: the snapshot holds it, and it
    /// has no end announced or ends after `e`. A topic is live in every
    /// epoch before the one it ends at and in none from that one on (CIP,
    /// "The topic registry").
    #[must_use]
    pub fn topic_live(&self, topic: &TopicId, e: EpochIndex) -> bool {
        self.topics
            .get(topic)
            .is_some_and(|record| record.ends_at.is_none_or(|end| end > e))
    }

    /// The members of `topic`: the identity keys of the active entries that
    /// list it, in ascending order. An entry that is withdrawing is not a
    /// member of any topic (CIP, "The registered peers on a topic").
    ///
    /// The node that asks is among the members if its own entry is active
    /// and lists the topic. Whether the topic is live is not looked at:
    /// that is [`topic_live`](Self::topic_live), which needs the epoch.
    pub fn members<'a>(&'a self, topic: &'a TopicId) -> impl Iterator<Item = &'a PublicKey> + 'a {
        self.nodes
            .iter()
            .filter(move |(_, record)| record.active && record.topics.contains(topic))
            .map(|(key, _)| key)
    }

    /// The identity key of every entry, active or withdrawing, in ascending
    /// order. These are the keys that may publish on an open topic: the
    /// publisher's key has to match a node identity key recorded in the
    /// node registry at the epoch's snapshot (CIP, "The topic registry").
    ///
    /// The CIP does not say whether a withdrawing entry's key is one of
    /// these. This implementation reads it as one: the entry is recorded
    /// in the registry until its output is spent, so its key counts.
    pub fn node_keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.nodes.keys()
    }
}

/// What is left of the permission to publish on one topic after the policy
/// states the chain has confirmed since an epoch's registration cutoff.
///
/// Each confirmed state is [observed](Self::observe), and a key is
/// [permitted](Self::permits) only if every observed state permits it. A
/// narrowing therefore only ever narrows: a key that one confirmed state
/// left out stays out for the rest of the epoch, whatever a later state
/// says. A key that is removed and listed again was revoked and then
/// granted, and a grant waits for the next snapshot (CIP, "The topic
/// registry"). Two nodes may also have seen the two changes at different
/// confirmed positions, and only the rule that never restores has them
/// agree.
///
/// The value with nothing observed, which is the default, permits every
/// key.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TipNarrowing {
    /// Some observed state was open: only the identity keys of the
    /// snapshot's node entries are still permitted.
    pub node_keys_only: bool,
    /// If any observed state was restricted, the keys that every observed
    /// restricted state lists: only these are still permitted. `None` if no
    /// observed state was restricted.
    pub listed_only: Option<BTreeSet<PublicKey>>,
}

impl TipNarrowing {
    /// Takes one confirmed policy state of the topic into account.
    ///
    /// The order in which states are observed does not matter, and neither
    /// does observing one twice.
    pub fn observe(&mut self, policy: &PublicationPolicy) {
        match policy {
            PublicationPolicy::Open => self.node_keys_only = true,
            PublicationPolicy::Restricted(listed) => match &mut self.listed_only {
                Some(kept) => kept.retain(|key| listed.contains(key)),
                None => self.listed_only = Some(listed.clone()),
            },
        }
    }

    /// Takes into account every state `other` observed, as if each had
    /// been [observed](Self::observe) here. Absorbing a narrowing that
    /// observed nothing changes nothing, and absorbing one twice changes
    /// nothing more than absorbing it once.
    pub fn absorb(&mut self, other: &Self) {
        self.node_keys_only |= other.node_keys_only;
        if let Some(listed) = &other.listed_only {
            match &mut self.listed_only {
                Some(kept) => kept.retain(|key| listed.contains(key)),
                None => self.listed_only = Some(listed.clone()),
            }
        }
    }

    /// Whether every observed state permits `key`, where `node_keys` are
    /// the identity keys of the epoch's snapshot
    /// ([`RegistrySnapshot::node_keys`]).
    ///
    /// An open state permits the snapshot's node keys and no others, so a
    /// node that registers or retires after the cutoff changes nothing
    /// here. A restricted state permits the keys it lists, whether or not
    /// they are node keys.
    ///
    /// This is not the whole of a publisher's standing: the policy of the
    /// snapshot has to authorise the key as well.
    #[must_use]
    pub fn permits(&self, key: &PublicKey, node_keys: &BTreeSet<PublicKey>) -> bool {
        (!self.node_keys_only || node_keys.contains(key))
            && self
                .listed_only
                .as_ref()
                .is_none_or(|listed| listed.contains(key))
    }
}

/// The narrowings of one epoch, by topic. A topic with no entry has had no
/// policy state confirmed since the epoch's cutoff.
pub type Narrowings = BTreeMap<TopicId, TipNarrowing>;

/// Everything the state needs to install one epoch.
#[derive(Clone, Debug)]
pub struct EpochInputs {
    /// Which epoch this is.
    pub index: EpochIndex,
    /// The epoch's first slot.
    pub start_slot: Slot,
    /// The slot after the epoch's last, under the schedule as read at the
    /// cutoff.
    pub end_slot: Slot,
    /// The epoch's randomness.
    pub eta: EpochRandomness,
    /// The registries at the epoch's registration cutoff. Epochs with the
    /// same cutoff share one snapshot.
    pub snapshot: Arc<RegistrySnapshot>,
    /// The narrowings of the epoch as of the confirmed position at which
    /// these inputs were built.
    pub narrowings: Arc<Narrowings>,
}

/// What the chain has confirmed up to a position, for the epochs the
/// reader has prepared.
#[derive(Clone, Debug)]
pub struct TipView {
    /// The last confirmed block the view takes into account.
    pub horizon: BlockRef,
    /// For each epoch, the narrowings accumulated from its cutoff to the
    /// horizon. Each map is the whole of its epoch's narrowings, and takes
    /// the place of an earlier one.
    pub narrowings: Vec<(EpochIndex, Arc<Narrowings>)>,
}

/// How the chain reader is doing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChainStatus {
    /// The reader follows the chain.
    Healthy {
        /// The last confirmed block the reader has taken in.
        horizon: BlockRef,
    },
    /// The chain source cannot be reached or answers with an error. What
    /// the reader last gave stands.
    Unavailable {
        /// What the source said.
        reason: String,
    },
    /// History the reader had taken as confirmed changed, and the reader is
    /// rebuilding what it knows.
    DeepRollback {
        /// The height at which the history changed.
        height: u64,
    },
    /// At an epoch's cutoff, once final, the parameter output could not be
    /// read.
    ParameterUnreadable {
        /// The epoch that cannot be prepared.
        epoch: EpochIndex,
    },
    /// The parameter output at an epoch's cutoff and the one at the horizon
    /// place the epoch at different slots.
    ScheduleInconsistent {
        /// The epoch that cannot be prepared.
        epoch: EpochIndex,
    },
    /// The snapshot of an epoch, rebuilt after confirmed history changed,
    /// is not the one the reader gave for that epoch before.
    SnapshotDiverged {
        /// The epoch whose snapshot changed.
        epoch: EpochIndex,
    },
}

/// What a node does when its epoch has ended and the next cannot be
/// prepared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DegradedPolicy {
    /// Keep the topology of the epoch that ended, for a bounded time.
    Hold,
    /// Stop taking part at once.
    Stop,
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{NodeRecord, RegistrySnapshot, TipNarrowing, TopicRecord};
    use crate::chain::Slot;
    use crate::crypto::PublicKey;
    use crate::epoch::{EpochIndex, EpochSchedule};
    use crate::profile::DeploymentId;
    use crate::topic::TopicId;
    use crate::topic_registry::{OpenRule, PublicationPolicy};

    // ---- builders -----------------------------------------------------------

    fn key(byte: u8) -> PublicKey {
        PublicKey::new(vec![byte; 32])
    }

    fn keys(bytes: &[u8]) -> BTreeSet<PublicKey> {
        bytes.iter().copied().map(key).collect()
    }

    fn topic(byte: u8) -> TopicId {
        TopicId::from_id([byte; 32])
    }

    fn node(active: bool, topics: &[u8]) -> NodeRecord {
        NodeRecord {
            active,
            topics: topics.iter().copied().map(topic).collect(),
        }
    }

    fn topic_record(ends_at: Option<u64>) -> TopicRecord {
        TopicRecord {
            policy: PublicationPolicy::Open,
            retention: 1,
            ends_at: ends_at.map(EpochIndex::new),
            schemes: BTreeMap::new(),
        }
    }

    fn snapshot(nodes: &[(u8, NodeRecord)], topics: &[(u8, TopicRecord)]) -> RegistrySnapshot {
        RegistrySnapshot {
            deployment: DeploymentId::from_script_hash([0x22; 28]),
            cutoff: Slot(5000),
            schedule: EpochSchedule::new(EpochIndex::ZERO, Slot(1000), 3600, None)
                .expect("a schedule with epochs of 3600 slots"),
            nodes: nodes
                .iter()
                .map(|(byte, record)| (key(*byte), record.clone()))
                .collect(),
            topics: topics
                .iter()
                .map(|(byte, record)| (topic(*byte), record.clone()))
                .collect(),
            digest: [0; 32],
        }
    }

    fn restricted(listed: &[u8]) -> PublicationPolicy {
        PublicationPolicy::Restricted(keys(listed))
    }

    /// The narrowing after `policies`, observed in order.
    fn narrowing_of(policies: &[PublicationPolicy]) -> TipNarrowing {
        let mut narrowing = TipNarrowing::default();
        for policy in policies {
            narrowing.observe(policy);
        }
        narrowing
    }

    // ---- topic_live ---------------------------------------------------------

    #[test]
    fn a_topic_with_no_end_is_live_in_every_epoch() {
        let snapshot = snapshot(&[], &[(1, topic_record(None))]);
        for e in [0, 1, 9, u64::MAX] {
            assert!(snapshot.topic_live(&topic(1), EpochIndex::new(e)), "{e}");
        }
    }

    #[test]
    fn an_ending_topic_is_live_before_its_end_and_not_from_it() {
        let snapshot = snapshot(&[], &[(1, topic_record(Some(9)))]);
        for e in [0, 7, 8] {
            assert!(snapshot.topic_live(&topic(1), EpochIndex::new(e)), "{e}");
        }
        for e in [9, 10, u64::MAX] {
            assert!(!snapshot.topic_live(&topic(1), EpochIndex::new(e)), "{e}");
        }
    }

    #[test]
    fn a_topic_ending_at_the_first_epoch_is_never_live() {
        let snapshot = snapshot(&[], &[(1, topic_record(Some(0)))]);
        for e in [0, 1, u64::MAX] {
            assert!(!snapshot.topic_live(&topic(1), EpochIndex::new(e)), "{e}");
        }
    }

    #[test]
    fn a_topic_ending_at_the_last_epoch_is_live_until_it() {
        let snapshot = snapshot(&[], &[(1, topic_record(Some(u64::MAX)))]);
        assert!(snapshot.topic_live(&topic(1), EpochIndex::new(u64::MAX - 1)));
        assert!(!snapshot.topic_live(&topic(1), EpochIndex::new(u64::MAX)));
    }

    #[test]
    fn a_topic_the_snapshot_does_not_hold_is_not_live() {
        // A node lists topic 2, and no topic entry for it exists.
        let snapshot = snapshot(&[(0xa1, node(true, &[2]))], &[(1, topic_record(None))]);
        for e in [0, 9, u64::MAX] {
            assert!(!snapshot.topic_live(&topic(2), EpochIndex::new(e)), "{e}");
        }
    }

    #[test]
    fn each_topic_is_live_by_its_own_end() {
        let snapshot = snapshot(
            &[],
            &[
                (1, topic_record(Some(3))),
                (2, topic_record(None)),
                (3, topic_record(Some(5))),
            ],
        );
        let live_at = |e: u64| -> Vec<u8> {
            [1, 2, 3]
                .into_iter()
                .filter(|byte| snapshot.topic_live(&topic(*byte), EpochIndex::new(e)))
                .collect()
        };
        assert_eq!(live_at(2), [1, 2, 3]);
        assert_eq!(live_at(3), [2, 3]);
        assert_eq!(live_at(4), [2, 3]);
        assert_eq!(live_at(5), [2]);
    }

    // ---- members and node_keys ----------------------------------------------

    /// Four entries: `a1` active on topics 1 and 2, `a2` withdrawing on
    /// topic 1, `a3` active on topic 2, `a4` active with no topic.
    fn four_nodes() -> RegistrySnapshot {
        snapshot(
            &[
                (0xa1, node(true, &[1, 2])),
                (0xa2, node(false, &[1])),
                (0xa3, node(true, &[2])),
                (0xa4, node(true, &[])),
            ],
            &[(1, topic_record(None)), (2, topic_record(None))],
        )
    }

    fn members_of(snapshot: &RegistrySnapshot, topic: &TopicId) -> Vec<PublicKey> {
        snapshot.members(topic).cloned().collect()
    }

    #[test]
    fn the_members_of_a_topic_are_the_active_entries_that_list_it() {
        let snapshot = four_nodes();
        assert_eq!(members_of(&snapshot, &topic(1)), [key(0xa1)]);
        assert_eq!(members_of(&snapshot, &topic(2)), [key(0xa1), key(0xa3)]);
        assert_eq!(members_of(&snapshot, &topic(3)), []);
    }

    #[test]
    fn a_withdrawing_entry_is_a_node_key_and_not_a_member() {
        let snapshot = four_nodes();
        let withdrawing = key(0xa2);
        assert!(snapshot.node_keys().any(|key| *key == withdrawing));
        assert!(!snapshot.members(&topic(1)).any(|key| *key == withdrawing));
        assert_eq!(
            snapshot.node_keys().cloned().collect::<Vec<_>>(),
            [key(0xa1), key(0xa2), key(0xa3), key(0xa4)]
        );
    }

    #[test]
    fn an_entry_becomes_a_member_when_active_and_stops_when_withdrawing() {
        let mut snapshot = four_nodes();
        snapshot
            .nodes
            .get_mut(&key(0xa2))
            .expect("the entry")
            .active = true;
        assert_eq!(members_of(&snapshot, &topic(1)), [key(0xa1), key(0xa2)]);
        snapshot
            .nodes
            .get_mut(&key(0xa1))
            .expect("the entry")
            .active = false;
        assert_eq!(members_of(&snapshot, &topic(1)), [key(0xa2)]);
        assert_eq!(members_of(&snapshot, &topic(2)), [key(0xa3)]);
        assert_eq!(snapshot.node_keys().count(), 4);
    }

    #[test]
    fn members_does_not_ask_whether_the_topic_is_live() {
        // Topic 1 has ended and topic 3 has no entry; the entries that list
        // them are still what `members` gives. Liveness needs the epoch.
        let snapshot = snapshot(
            &[(0xa1, node(true, &[1, 3]))],
            &[(1, topic_record(Some(0)))],
        );
        assert_eq!(members_of(&snapshot, &topic(1)), [key(0xa1)]);
        assert_eq!(members_of(&snapshot, &topic(3)), [key(0xa1)]);
    }

    // ---- TipNarrowing: examples ---------------------------------------------

    #[test]
    fn with_nothing_observed_every_key_is_permitted() {
        let narrowing = TipNarrowing::default();
        assert_eq!(
            narrowing,
            TipNarrowing {
                node_keys_only: false,
                listed_only: None,
            }
        );
        assert!(narrowing.permits(&key(1), &keys(&[1])));
        assert!(narrowing.permits(&key(2), &keys(&[1])));
        assert!(narrowing.permits(&key(2), &BTreeSet::new()));
    }

    #[test]
    fn an_open_state_permits_the_node_keys_and_no_others() {
        let narrowing = narrowing_of(&[PublicationPolicy::Open]);
        assert_eq!(
            narrowing,
            TipNarrowing {
                node_keys_only: true,
                listed_only: None,
            }
        );
        assert!(narrowing.permits(&key(1), &keys(&[1, 2])));
        assert!(!narrowing.permits(&key(3), &keys(&[1, 2])));
        assert!(!narrowing.permits(&key(1), &BTreeSet::new()));
    }

    #[test]
    fn a_restricted_state_permits_the_keys_it_lists_and_no_others() {
        let narrowing = narrowing_of(&[restricted(&[1, 9])]);
        assert_eq!(
            narrowing,
            TipNarrowing {
                node_keys_only: false,
                listed_only: Some(keys(&[1, 9])),
            }
        );
        // Key 9 is listed and is not a node key; key 2 is a node key and is
        // not listed.
        let node_keys = keys(&[1, 2]);
        assert!(narrowing.permits(&key(1), &node_keys));
        assert!(narrowing.permits(&key(9), &node_keys));
        assert!(!narrowing.permits(&key(2), &node_keys));
    }

    #[test]
    fn a_restricted_state_with_an_empty_list_permits_nobody() {
        let narrowing = narrowing_of(&[restricted(&[])]);
        assert_eq!(narrowing.listed_only, Some(BTreeSet::new()));
        assert!(!narrowing.permits(&key(1), &keys(&[1])));
        // And nothing observed afterwards gives a permission back.
        let later = narrowing_of(&[restricted(&[]), restricted(&[1]), PublicationPolicy::Open]);
        assert!(!later.permits(&key(1), &keys(&[1])));
    }

    #[test]
    fn a_key_removed_and_listed_again_stays_removed() {
        let node_keys = keys(&[1, 2]);
        let mut narrowing = TipNarrowing::default();
        narrowing.observe(&restricted(&[1, 2]));
        assert!(narrowing.permits(&key(1), &node_keys));
        assert!(narrowing.permits(&key(2), &node_keys));
        narrowing.observe(&restricted(&[1]));
        assert!(narrowing.permits(&key(1), &node_keys));
        assert!(!narrowing.permits(&key(2), &node_keys));
        narrowing.observe(&restricted(&[1, 2]));
        assert!(narrowing.permits(&key(1), &node_keys));
        assert!(!narrowing.permits(&key(2), &node_keys));
        assert_eq!(narrowing.listed_only, Some(keys(&[1])));
    }

    #[test]
    fn two_restricted_states_leave_the_keys_both_list() {
        let narrowing = narrowing_of(&[restricted(&[1, 2]), restricted(&[2, 3])]);
        assert_eq!(narrowing.listed_only, Some(keys(&[2])));
        assert!(!narrowing.node_keys_only);
    }

    #[test]
    fn a_topic_opened_and_restricted_again_keeps_the_listed_node_keys_only() {
        let node_keys = keys(&[1, 2]);
        let mut narrowing = TipNarrowing::default();
        narrowing.observe(&restricted(&[1, 9]));
        // Opening the topic revokes key 9, which no node entry holds.
        narrowing.observe(&PublicationPolicy::Open);
        assert_eq!(
            narrowing,
            TipNarrowing {
                node_keys_only: true,
                listed_only: Some(keys(&[1, 9])),
            }
        );
        assert!(narrowing.permits(&key(1), &node_keys));
        assert!(!narrowing.permits(&key(9), &node_keys));
        // Key 2 is a node key that the restricted state did not list.
        assert!(!narrowing.permits(&key(2), &node_keys));
        // Restricting it again to the first list restores nothing.
        narrowing.observe(&restricted(&[1, 9]));
        assert!(!narrowing.permits(&key(9), &node_keys));
        assert!(narrowing.permits(&key(1), &node_keys));
    }

    #[test]
    fn a_node_that_registers_after_the_cutoff_is_not_permitted_by_an_open_state() {
        // The open state is read against the snapshot's node keys, whoever
        // has registered since.
        let narrowing = narrowing_of(&[PublicationPolicy::Open]);
        let snapshot = four_nodes();
        let node_keys: BTreeSet<PublicKey> = snapshot.node_keys().cloned().collect();
        assert!(narrowing.permits(&key(0xa2), &node_keys));
        assert!(!narrowing.permits(&key(0xa5), &node_keys));
    }

    // ---- TipNarrowing: properties -------------------------------------------

    /// The keys the properties ask about: more than any generated policy or
    /// set of node keys holds, so that some key is always outside both.
    const UNIVERSE: u8 = 7;

    fn any_keys() -> impl Strategy<Value = BTreeSet<PublicKey>> {
        prop::collection::btree_set(0..UNIVERSE - 1, 0..=6)
            .prop_map(|bytes| bytes.into_iter().map(key).collect())
    }

    fn any_policy() -> impl Strategy<Value = PublicationPolicy> {
        prop_oneof![
            Just(PublicationPolicy::Open),
            any_keys().prop_map(PublicationPolicy::Restricted),
        ]
    }

    fn any_policies() -> impl Strategy<Value = Vec<PublicationPolicy>> {
        prop::collection::vec(any_policy(), 0..10)
    }

    /// A sequence of policies, and the same policies in another order.
    fn policies_and_a_reordering(
    ) -> impl Strategy<Value = (Vec<PublicationPolicy>, Vec<PublicationPolicy>)> {
        any_policies()
            .prop_flat_map(|policies| (Just(policies.clone()), Just(policies).prop_shuffle()))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        /// Along any sequence of observed states a key that is refused once
        /// is refused ever after, and a key the state just observed leaves
        /// out is refused at once.
        #[test]
        fn a_refused_key_is_never_permitted_again(
            policies in any_policies(),
            node_keys in any_keys(),
        ) {
            let mut narrowing = TipNarrowing::default();
            let mut refused = BTreeSet::new();
            for policy in &policies {
                narrowing.observe(policy);
                for byte in 0..UNIVERSE {
                    let permitted = narrowing.permits(&key(byte), &node_keys);
                    if refused.contains(&byte) {
                        prop_assert!(!permitted, "key {byte} is permitted again");
                    }
                    if !policy.authorises(&key(byte), OpenRule::RegisteredNodes(&node_keys)) {
                        prop_assert!(!permitted, "key {byte} outlives its revocation");
                    }
                    if !permitted {
                        refused.insert(byte);
                    }
                }
            }
        }

        /// A key is permitted exactly when every observed state permits it:
        /// an open one if it is a node key of the snapshot, a restricted
        /// one if it is listed.
        #[test]
        fn a_key_is_permitted_exactly_when_every_observed_state_permits_it(
            policies in any_policies(),
            node_keys in any_keys(),
        ) {
            let narrowing = narrowing_of(&policies);
            for byte in 0..UNIVERSE {
                let by_every_state = policies
                    .iter()
                    .all(|policy| policy.authorises(&key(byte), OpenRule::RegisteredNodes(&node_keys)));
                prop_assert_eq!(
                    narrowing.permits(&key(byte), &node_keys),
                    by_every_state,
                    "key {}", byte
                );
            }
        }

        /// Removing a key and listing it again: whatever is observed
        /// afterwards, the key stays refused.
        #[test]
        fn a_removed_key_stays_removed_whatever_follows(
            listed in prop::collection::btree_set(0..UNIVERSE - 1, 1..=6),
            pick in any::<prop::sample::Index>(),
            later in any_policies(),
        ) {
            let removed = *pick.get(&listed.iter().copied().collect::<Vec<_>>());
            let full: BTreeSet<PublicKey> = listed.iter().copied().map(key).collect();
            let mut without = full.clone();
            without.remove(&key(removed));
            // Every key is a node key, so only the lists decide.
            let node_keys: BTreeSet<PublicKey> = (0..UNIVERSE).map(key).collect();

            let mut narrowing = TipNarrowing::default();
            narrowing.observe(&PublicationPolicy::Restricted(full.clone()));
            prop_assert!(narrowing.permits(&key(removed), &node_keys));
            narrowing.observe(&PublicationPolicy::Restricted(without));
            prop_assert!(!narrowing.permits(&key(removed), &node_keys));
            narrowing.observe(&PublicationPolicy::Restricted(full));
            prop_assert!(!narrowing.permits(&key(removed), &node_keys));
            for policy in &later {
                narrowing.observe(policy);
                prop_assert!(!narrowing.permits(&key(removed), &node_keys));
            }
        }

        /// Absorbing the narrowing of some states is observing them: the
        /// result is the narrowing of both sequences of states, one after
        /// the other.
        #[test]
        fn absorbing_a_narrowing_observes_its_states(
            first in any_policies(),
            second in any_policies(),
        ) {
            let mut narrowing = narrowing_of(&first);
            narrowing.absorb(&narrowing_of(&second));
            let both: Vec<_> = first.iter().chain(&second).cloned().collect();
            prop_assert_eq!(&narrowing, &narrowing_of(&both));
            narrowing.absorb(&narrowing_of(&second));
            prop_assert_eq!(&narrowing, &narrowing_of(&both));
        }

        /// The narrowing is the same value in whatever order the states are
        /// observed, and observing each of them a second time changes
        /// nothing.
        #[test]
        fn neither_the_order_nor_a_repetition_changes_the_narrowing(
            (policies, reordered) in policies_and_a_reordering(),
        ) {
            let narrowing = narrowing_of(&policies);
            prop_assert_eq!(&narrowing_of(&reordered), &narrowing);
            let mut twice = policies.clone();
            twice.extend(reordered);
            prop_assert_eq!(&narrowing_of(&twice), &narrowing);
        }

        /// A topic is live exactly in the epochs before the one it ends at.
        #[test]
        fn a_topic_is_live_exactly_before_its_end(
            end in any::<u64>(),
            around in -3_i64..=3,
            anywhere in any::<u64>(),
        ) {
            let snapshot = snapshot(&[], &[(1, topic_record(Some(end)))]);
            for e in [end.saturating_add_signed(around), anywhere] {
                prop_assert_eq!(
                    snapshot.topic_live(&topic(1), EpochIndex::new(e)),
                    e < end,
                    "epoch {} of a topic ending at {}", e, end
                );
            }
        }

        /// The members of a topic are node keys, each active and listing
        /// the topic, and no active entry that lists it is left out.
        #[test]
        fn the_members_are_the_active_listers_among_the_node_keys(
            nodes in prop::collection::btree_map(
                0_u8..8,
                (any::<bool>(), prop::collection::btree_set(0_u8..4, 0..=4)),
                0..8,
            ),
        ) {
            let records: Vec<(u8, NodeRecord)> = nodes
                .iter()
                .map(|(byte, (active, topics))| {
                    (*byte, node(*active, &topics.iter().copied().collect::<Vec<_>>()))
                })
                .collect();
            let snapshot = snapshot(&records, &[]);
            let node_keys: Vec<PublicKey> = snapshot.node_keys().cloned().collect();
            prop_assert_eq!(
                &node_keys,
                &nodes.keys().copied().map(key).collect::<Vec<_>>()
            );
            for listed in 0_u8..4 {
                let members = members_of(&snapshot, &topic(listed));
                let mut expected = Vec::new();
                for (byte, (active, topics)) in &nodes {
                    if *active && topics.contains(&listed) {
                        expected.push(key(*byte));
                    }
                }
                prop_assert_eq!(&members, &expected, "topic {}", listed);
                prop_assert!(members.iter().all(|member| node_keys.contains(member)));
            }
        }
    }
}
