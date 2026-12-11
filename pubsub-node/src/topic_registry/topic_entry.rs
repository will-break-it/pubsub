//! The per-topic registry entry, as a declarative type.
//!
//! A registered topic's node-facing facts are "who may publish to it": its
//! [`PublicationPolicy`], open or restricted to a list of keys. The entry
//! holds the policy and answers the message-accept path from it, through
//! [`policy`](TopicEntry::policy): that path asks the policy whether it
//! authorises a key under the open rule of the node's profile
//! ([`PublicationPolicy::authorises`]), rather than an inline
//! `set.is_empty() || set.contains(key)` idiom whose "empty ⇒ open" meaning
//! is easy to misread. It is the home future per-topic governance fields
//! (owners, admins, …) attach to without reshaping call sites (the 012
//! consumer). Crate-internal: the node's projection representation, distinct
//! from the public `TopicRegistryEvent`, which keeps carrying a bare
//! `BTreeSet<PublicKey>`.
//!
//! Two sources fill an entry, and an entry remembers which one filled it.
//!
//! The prototype's registry stream carries a set of keys in which **the
//! empty set means open**. [`from_publishers`](TopicEntry::from_publishers)
//! builds an entry of the stream, and
//! [`apply_publishers_diff`](TopicEntry::apply_publishers_diff) changes one
//! in that reading: a set the diff leaves empty is an open topic again.
//!
//! A CIP topic entry states its policy outright, and there a restricted
//! policy with an empty list authorises nobody.
//! [`from_policy`](TopicEntry::from_policy) takes the policy as it is, and
//! the stream's diff does not change such an entry: read as the stream reads
//! it, removing the last listed key would open a topic whose policy keeps it
//! restricted. A stated policy changes only by being stated again.
//!
//! A CIP topic entry also states for how many complete epochs the topic's
//! messages are kept: its [`retention`](TopicEntry::retention). The
//! registry stream states none.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::scheme::SignatureScheme;
use crate::crypto::PublicKey;

/// Who may publish to a topic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicationPolicy {
    /// No list: who may publish is decided by the [`OpenRule`] of the
    /// profile.
    Open,
    /// Only the listed keys may publish. An empty list authorises nobody:
    /// the topic stays restricted, it does not become open.
    Restricted(BTreeSet<PublicKey>),
}

/// What an open topic accepts.
#[derive(Clone, Copy, Debug)]
pub enum OpenRule<'a> {
    /// Any key at all: the prototype profile's open topic.
    AnyKey,
    /// The identity keys of the registered nodes, which is what the CIP's
    /// open topic accepts.
    RegisteredNodes(&'a BTreeSet<PublicKey>),
}

impl PublicationPolicy {
    /// Whether `key` may publish under this policy. A restricted policy
    /// answers from its list alone, whatever `open` is: a listed key need not
    /// belong to a registered node, and a registered node that is not listed
    /// may not publish. An open policy answers by `open`.
    #[must_use]
    pub fn authorises(&self, key: &PublicKey, open: OpenRule<'_>) -> bool {
        match self {
            Self::Open => match open {
                OpenRule::AnyKey => true,
                OpenRule::RegisteredNodes(nodes) => nodes.contains(key),
            },
            Self::Restricted(publishers) => publishers.contains(key),
        }
    }
}

/// Which source filled an entry, and so whether the registry stream's diff
/// applies to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Source {
    /// The registry stream's set of keys, in which the empty set means open.
    Stream,
    /// A policy stated outright.
    Stated,
}

/// A registered topic's publication policy, with the source that gave it,
/// and the retention the topic states if it states one. Two entries are
/// equal when all three are.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TopicEntry {
    policy: PublicationPolicy,
    source: Source,
    retention: Option<u64>,
    /// The publishers of a restricted policy whose scheme is not Ed25519.
    /// Empty but in the CIP profile's entries built from a snapshot.
    schemes: BTreeMap<PublicKey, SignatureScheme>,
}

impl TopicEntry {
    /// Build an entry from a stated policy. A restricted policy with an
    /// empty list is kept as it is and authorises nobody, and
    /// [`apply_publishers_diff`](Self::apply_publishers_diff) leaves the
    /// entry as it is.
    pub(crate) fn from_policy(policy: PublicationPolicy) -> Self {
        Self {
            policy,
            source: Source::Stated,
            retention: None,
            schemes: BTreeMap::new(),
        }
    }

    /// This entry, with the scheme of each publisher that is not Ed25519
    /// ([`TopicRecord::schemes`](crate::epoch::inputs::TopicRecord::schemes)).
    #[must_use]
    pub(crate) fn with_schemes(mut self, schemes: BTreeMap<PublicKey, SignatureScheme>) -> Self {
        self.schemes = schemes;
        self
    }

    /// The schemes other than Ed25519 the entry lists a publisher under.
    pub(crate) fn listed_schemes(&self) -> impl Iterator<Item = SignatureScheme> + '_ {
        self.schemes.values().copied()
    }

    /// The scheme `key` signs with on this topic: the one the entry states
    /// for it, else Ed25519.
    pub(crate) fn scheme_of(&self, key: &PublicKey) -> SignatureScheme {
        self.schemes
            .get(key)
            .copied()
            .unwrap_or(SignatureScheme::Ed25519)
    }

    /// This entry, stating that the topic's messages are kept for
    /// `retention` complete epochs. The value is the topic's own and is
    /// kept as stated; what a node honours of it is the node's to decide.
    #[must_use]
    pub(crate) fn with_retention(mut self, retention: u64) -> Self {
        self.retention = Some(retention);
        self
    }

    /// For how many complete epochs the topic's messages are kept, if the
    /// entry states it. An entry of the registry stream states none.
    pub(crate) fn retention(&self) -> Option<u64> {
        self.retention
    }

    /// The topic's publication policy.
    pub(crate) fn policy(&self) -> &PublicationPolicy {
        &self.policy
    }

    /// Build an entry from an authorized-publisher set (as carried on a
    /// `TopicRegistryEvent::Registered`). An empty set is an open topic.
    pub(crate) fn from_publishers(publishers: BTreeSet<PublicKey>) -> Self {
        Self {
            policy: policy_of_set(publishers),
            source: Source::Stream,
            retention: None,
            schemes: BTreeMap::new(),
        }
    }

    /// Whether the topic is **open** — no publisher restriction, any publisher
    /// accepted.
    // Authorisation is answered by the policy, so nothing but the tests asks
    // this; it is compiled for them until something else does.
    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        matches!(self.policy, PublicationPolicy::Open)
    }

    /// Whether `key` may publish to this topic under the prototype profile's
    /// reading: true on an open topic, otherwise only when `key` is in the
    /// authorized set.
    // The node asks the policy, with the open rule of its profile, so
    // nothing but the tests asks this; it is compiled for them.
    #[cfg(test)]
    pub(crate) fn is_publisher_authorized(&self, key: &PublicKey) -> bool {
        self.policy().authorises(key, OpenRule::AnyKey)
    }

    /// Apply a `PublishersChanged` diff to the authorized set, in the
    /// registry stream's reading: an open topic is the empty set, and a set
    /// the diff leaves empty is an open topic again.
    ///
    /// That reading is for an entry of the stream
    /// ([`from_publishers`](Self::from_publishers)) and for no other. An
    /// entry whose policy was stated ([`from_policy`](Self::from_policy)) is
    /// left exactly as it is, whatever the diff carries: the stream neither
    /// lists a key on it nor removes one, and above all does not open a
    /// restricted topic by emptying its list.
    pub(crate) fn apply_publishers_diff(
        &mut self,
        added: BTreeSet<PublicKey>,
        removed: &BTreeSet<PublicKey>,
    ) {
        if self.source == Source::Stated {
            return;
        }
        let mut publishers = match std::mem::replace(&mut self.policy, PublicationPolicy::Open) {
            PublicationPolicy::Open => BTreeSet::new(),
            PublicationPolicy::Restricted(publishers) => publishers,
        };
        for key in added {
            publishers.insert(key);
        }
        for key in removed {
            publishers.remove(key);
        }
        self.policy = policy_of_set(publishers);
    }
}

/// The policy a set of keys stands for in the registry stream: open when the
/// set is empty, otherwise restricted to the set.
fn policy_of_set(publishers: BTreeSet<PublicKey>) -> PublicationPolicy {
    if publishers.is_empty() {
        PublicationPolicy::Open
    } else {
        PublicationPolicy::Restricted(publishers)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{OpenRule, PublicationPolicy, TopicEntry};
    use crate::crypto::PublicKey;
    use std::collections::BTreeSet;

    fn pk(bytes: &[u8]) -> PublicKey {
        PublicKey::new(bytes.to_vec())
    }

    #[test]
    fn empty_set_is_open_and_authorizes_anyone() {
        let entry = TopicEntry::from_publishers(BTreeSet::new());
        assert!(entry.is_open());
        assert!(entry.is_publisher_authorized(&pk(b"anyone")));
    }

    #[test]
    fn restricted_authorizes_only_listed_keys() {
        let entry = TopicEntry::from_publishers(BTreeSet::from([pk(b"k1")]));
        assert!(!entry.is_open());
        assert!(entry.is_publisher_authorized(&pk(b"k1")));
        assert!(!entry.is_publisher_authorized(&pk(b"k2")));
    }

    #[test]
    fn diff_adds_removes_and_can_reopen() {
        let mut entry = TopicEntry::from_publishers(BTreeSet::from([pk(b"k1")]));
        entry.apply_publishers_diff(BTreeSet::from([pk(b"k2")]), &BTreeSet::new());
        assert!(entry.is_publisher_authorized(&pk(b"k2")));
        // Remove every key → open again.
        entry.apply_publishers_diff(BTreeSet::new(), &BTreeSet::from([pk(b"k1"), pk(b"k2")]));
        assert!(entry.is_open());
    }

    fn keys(names: &[&[u8]]) -> BTreeSet<PublicKey> {
        names.iter().map(|name| pk(name)).collect()
    }

    // The whole truth table of `authorises` over a listed key, a registered
    // node's key, a key that is both and a key that is neither.
    #[test]
    fn authorises_truth_table() {
        let nodes = keys(&[b"node", b"both"]);
        let listed = keys(&[b"listed", b"both"]);
        let nobody = BTreeSet::new();
        let open = PublicationPolicy::Open;
        let restricted = PublicationPolicy::Restricted(listed);
        let restricted_empty = PublicationPolicy::Restricted(BTreeSet::new());

        // Per key: open under any key, open under the registered nodes, open
        // with no node registered, restricted to the list, restricted to the
        // empty list.
        let table: [(&[u8], [bool; 5]); 4] = [
            (b"listed", [true, false, false, true, false]),
            (b"node", [true, true, false, false, false]),
            (b"both", [true, true, false, true, false]),
            (b"neither", [true, false, false, false, false]),
        ];
        for (name, [open_any, open_nodes, open_no_nodes, in_list, in_empty_list]) in table {
            let key = pk(name);
            let label = String::from_utf8_lossy(name);
            assert_eq!(open.authorises(&key, OpenRule::AnyKey), open_any, "{label}");
            assert_eq!(
                open.authorises(&key, OpenRule::RegisteredNodes(&nodes)),
                open_nodes,
                "{label}",
            );
            assert_eq!(
                open.authorises(&key, OpenRule::RegisteredNodes(&nobody)),
                open_no_nodes,
                "{label}",
            );
            // A restricted policy answers from its list under either rule.
            for rule in [
                OpenRule::AnyKey,
                OpenRule::RegisteredNodes(&nodes),
                OpenRule::RegisteredNodes(&nobody),
            ] {
                assert_eq!(restricted.authorises(&key, rule), in_list, "{label}");
                assert_eq!(
                    restricted_empty.authorises(&key, rule),
                    in_empty_list,
                    "{label}",
                );
            }
        }
    }

    // A restricted policy with an empty list is not the open policy: it
    // authorises nobody, where the open one authorises every key (prototype)
    // or every registered node (CIP).
    #[test]
    fn restricted_with_an_empty_list_authorises_nobody() {
        let nodes = keys(&[b"node"]);
        let policy = PublicationPolicy::Restricted(BTreeSet::new());
        assert_ne!(policy, PublicationPolicy::Open);
        assert!(!policy.authorises(&pk(b"node"), OpenRule::AnyKey));
        assert!(!policy.authorises(&pk(b"node"), OpenRule::RegisteredNodes(&nodes)));

        let entry = TopicEntry::from_policy(policy.clone());
        assert_eq!(entry.policy(), &policy);
        assert!(!entry.is_open());
        assert!(!entry.is_publisher_authorized(&pk(b"node")));
        assert!(!entry.is_publisher_authorized(&pk(b"anyone")));
    }

    #[test]
    fn from_policy_keeps_the_policy_it_was_given() {
        for policy in [
            PublicationPolicy::Open,
            PublicationPolicy::Restricted(BTreeSet::new()),
            PublicationPolicy::Restricted(keys(&[b"k1", b"k2"])),
        ] {
            assert_eq!(TopicEntry::from_policy(policy.clone()).policy(), &policy);
        }
    }

    // The registry stream's reading: the empty set is the open policy, any
    // other set the restricted policy over it.
    #[test]
    fn from_publishers_reads_the_empty_set_as_open() {
        assert_eq!(
            TopicEntry::from_publishers(BTreeSet::new()).policy(),
            &PublicationPolicy::Open,
        );
        assert_eq!(
            TopicEntry::from_publishers(keys(&[b"k1"])).policy(),
            &PublicationPolicy::Restricted(keys(&[b"k1"])),
        );
    }

    // A diff on an open topic starts from the empty set.
    #[test]
    fn a_diff_on_an_open_topic_restricts_it_to_what_was_added() {
        let mut entry = TopicEntry::from_publishers(BTreeSet::new());
        entry.apply_publishers_diff(keys(&[b"k1"]), &keys(&[b"absent"]));
        assert_eq!(
            entry.policy(),
            &PublicationPolicy::Restricted(keys(&[b"k1"])),
        );
        assert!(!entry.is_open());
        assert!(entry.is_publisher_authorized(&pk(b"k1")));
        assert!(!entry.is_publisher_authorized(&pk(b"k2")));
    }

    // The stream's diff reads an emptied set as an open topic. A policy that
    // was stated outright is not the stream's to change: no diff, of any
    // content, makes `Restricted(∅)` open, and removing the last listed key
    // of a restricted policy does not open it either.
    #[test]
    fn a_diff_does_not_open_a_topic_whose_policy_was_stated_as_restricted() {
        let nodes = keys(&[b"node"]);

        let nobody = PublicationPolicy::Restricted(BTreeSet::new());
        // What each diff adds, then what it removes.
        let diffs = [
            (keys(&[]), keys(&[])),
            (keys(&[]), keys(&[b"absent"])),
            (keys(&[b"k1"]), keys(&[])),
            (keys(&[b"k1"]), keys(&[b"k1"])),
        ];
        for (added, removed) in diffs {
            let mut entry = TopicEntry::from_policy(nobody.clone());
            entry.apply_publishers_diff(added, &removed);
            assert_eq!(entry.policy(), &nobody);
            assert!(!entry.is_publisher_authorized(&pk(b"anyone")));
            assert!(!entry
                .policy()
                .authorises(&pk(b"node"), OpenRule::RegisteredNodes(&nodes)));
        }

        // The last listed key removed, at once and then key by key.
        let listed = PublicationPolicy::Restricted(keys(&[b"k1", b"k2"]));
        let mut entry = TopicEntry::from_policy(listed.clone());
        entry.apply_publishers_diff(BTreeSet::new(), &keys(&[b"k1", b"k2"]));
        assert_ne!(entry.policy(), &PublicationPolicy::Open);
        assert!(!entry.is_publisher_authorized(&pk(b"anyone")));
        assert!(!entry
            .policy()
            .authorises(&pk(b"node"), OpenRule::RegisteredNodes(&nodes)));

        let mut entry = TopicEntry::from_policy(listed);
        entry.apply_publishers_diff(BTreeSet::new(), &keys(&[b"k1"]));
        entry.apply_publishers_diff(BTreeSet::new(), &keys(&[b"k2"]));
        assert_ne!(entry.policy(), &PublicationPolicy::Open);
        assert!(!entry.is_publisher_authorized(&pk(b"anyone")));
    }

    // A stated policy is left exactly as it was stated: the diff adds no
    // key to a restricted list, removes none, and restricts no open topic.
    #[test]
    fn a_diff_leaves_a_stated_policy_as_it_was_stated() {
        for policy in [
            PublicationPolicy::Open,
            PublicationPolicy::Restricted(BTreeSet::new()),
            PublicationPolicy::Restricted(keys(&[b"k1"])),
            PublicationPolicy::Restricted(keys(&[b"k1", b"k2"])),
        ] {
            let mut entry = TopicEntry::from_policy(policy.clone());
            entry.apply_publishers_diff(keys(&[b"k3"]), &keys(&[b"k1"]));
            assert_eq!(entry.policy(), &policy);
            assert_eq!(entry, TopicEntry::from_policy(policy));
        }
    }

    // An entry of the stream and an entry of a stated policy are different
    // entries even where the policy is the same, because a diff changes the
    // one and not the other.
    #[test]
    fn an_entry_of_the_stream_is_not_an_entry_of_a_stated_policy() {
        let mut of_stream = TopicEntry::from_publishers(keys(&[b"k1"]));
        let mut stated = TopicEntry::from_policy(PublicationPolicy::Restricted(keys(&[b"k1"])));
        assert_eq!(of_stream.policy(), stated.policy());
        assert_ne!(of_stream, stated);

        of_stream.apply_publishers_diff(BTreeSet::new(), &keys(&[b"k1"]));
        stated.apply_publishers_diff(BTreeSet::new(), &keys(&[b"k1"]));
        assert_eq!(of_stream.policy(), &PublicationPolicy::Open);
        assert_eq!(
            stated.policy(),
            &PublicationPolicy::Restricted(keys(&[b"k1"])),
        );
    }

    #[test]
    fn an_entry_states_no_retention_until_it_is_given_one() {
        assert_eq!(
            TopicEntry::from_policy(PublicationPolicy::Open).retention(),
            None
        );
        assert_eq!(
            TopicEntry::from_publishers(keys(&[b"k1"])).retention(),
            None
        );
    }

    // The value is kept as stated, whatever it is: a node holds it to what
    // it honours when it uses it. Stating one changes nothing else, and the
    // last statement stands.
    #[test]
    fn a_stated_retention_is_kept_as_stated() {
        for retention in [0, 1, 5, u64::MAX] {
            let entry = TopicEntry::from_policy(PublicationPolicy::Restricted(keys(&[b"k1"])))
                .with_retention(retention);
            assert_eq!(entry.retention(), Some(retention));
            assert_eq!(
                entry.policy(),
                &PublicationPolicy::Restricted(keys(&[b"k1"]))
            );
        }
        let restated = TopicEntry::from_policy(PublicationPolicy::Open)
            .with_retention(5)
            .with_retention(9);
        assert_eq!(restated.retention(), Some(9));
    }

    #[test]
    fn two_entries_that_differ_in_retention_are_not_equal() {
        let plain = TopicEntry::from_policy(PublicationPolicy::Open);
        assert_ne!(plain.clone().with_retention(5), plain);
        assert_ne!(
            plain.clone().with_retention(5),
            plain.clone().with_retention(6)
        );
        assert_eq!(plain.clone().with_retention(5), plain.with_retention(5));
    }

    // A diff of the registry stream is about who may publish; it leaves the
    // retention where it was.
    #[test]
    fn a_diff_leaves_the_retention_as_it_was() {
        let mut stated = TopicEntry::from_policy(PublicationPolicy::Open).with_retention(5);
        stated.apply_publishers_diff(keys(&[b"k1"]), &BTreeSet::new());
        assert_eq!(stated.retention(), Some(5));

        let mut of_stream = TopicEntry::from_publishers(keys(&[b"k1"])).with_retention(5);
        of_stream.apply_publishers_diff(keys(&[b"k2"]), &keys(&[b"k1"]));
        assert_eq!(of_stream.retention(), Some(5));
        assert_eq!(
            of_stream.policy(),
            &PublicationPolicy::Restricted(keys(&[b"k2"]))
        );
    }

    fn any_key() -> impl Strategy<Value = PublicKey> {
        // A small alphabet, so that sets drawn from it overlap.
        (0u8..12).prop_map(|byte| PublicKey::new(vec![byte]))
    }

    fn any_keys() -> impl Strategy<Value = BTreeSet<PublicKey>> {
        proptest::collection::btree_set(any_key(), 0..8)
    }

    fn any_policy() -> impl Strategy<Value = PublicationPolicy> {
        prop_oneof![
            Just(PublicationPolicy::Open),
            any_keys().prop_map(PublicationPolicy::Restricted),
        ]
    }

    proptest! {
        // `authorises` against its statement, for any key, list and node set.
        #[test]
        fn authorises_is_membership_of_the_list_or_of_the_open_rule(
            key in any_key(),
            listed in any_keys(),
            nodes in any_keys(),
        ) {
            let restricted = PublicationPolicy::Restricted(listed.clone());
            prop_assert_eq!(
                restricted.authorises(&key, OpenRule::AnyKey),
                listed.contains(&key),
            );
            prop_assert_eq!(
                restricted.authorises(&key, OpenRule::RegisteredNodes(&nodes)),
                listed.contains(&key),
            );
            prop_assert!(PublicationPolicy::Open.authorises(&key, OpenRule::AnyKey));
            prop_assert_eq!(
                PublicationPolicy::Open.authorises(&key, OpenRule::RegisteredNodes(&nodes)),
                nodes.contains(&key),
            );
        }

        // The entry's existing interface behaves as it did when the entry
        // was a bare set in which empty meant open: built from a set and
        // changed by any sequence of diffs, it answers as that set does.
        #[test]
        fn the_set_interface_behaves_as_the_bare_set_did(
            initial in any_keys(),
            diffs in proptest::collection::vec((any_keys(), any_keys()), 0..6),
            probe in any_key(),
        ) {
            let mut entry = TopicEntry::from_publishers(initial.clone());
            // The entry as it was before it held a policy.
            let mut set = initial;
            for (added, removed) in diffs {
                entry.apply_publishers_diff(added.clone(), &removed);
                for key in added {
                    set.insert(key);
                }
                for key in &removed {
                    set.remove(key);
                }
                prop_assert_eq!(entry.is_open(), set.is_empty());
                prop_assert_eq!(
                    entry.is_publisher_authorized(&probe),
                    set.is_empty() || set.contains(&probe),
                );
                prop_assert_eq!(&entry, &TopicEntry::from_publishers(set.clone()));
            }
        }

        // No sequence of diffs changes a policy that was stated, and so
        // none widens it: whoever it authorised before, under either rule
        // for an open topic, it authorises after, and nobody else.
        #[test]
        fn no_diff_changes_a_stated_policy(
            policy in any_policy(),
            diffs in proptest::collection::vec((any_keys(), any_keys()), 0..6),
            probe in any_key(),
            nodes in any_keys(),
        ) {
            let mut entry = TopicEntry::from_policy(policy.clone());
            for (added, removed) in diffs {
                entry.apply_publishers_diff(added, &removed);
                prop_assert_eq!(entry.policy(), &policy);
                prop_assert_eq!(
                    entry.is_publisher_authorized(&probe),
                    policy.authorises(&probe, OpenRule::AnyKey),
                );
                prop_assert_eq!(
                    entry.policy().authorises(&probe, OpenRule::RegisteredNodes(&nodes)),
                    policy.authorises(&probe, OpenRule::RegisteredNodes(&nodes)),
                );
            }
        }
    }
}
