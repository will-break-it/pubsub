//! What a node reports of itself: its epoch, its topics with their links,
//! and the counters of its recovery state.
//!
//! [`NodeState::status`] reads the state and changes nothing. The value it
//! gives is a plain one, of the crate's own types: a layer that shows it to
//! an operator turns it into the text it shows. Two states that an operator
//! could not tell apart give equal values, which is what lets a watcher be
//! woken only when something it can see has changed.

use std::collections::{BTreeMap, BTreeSet};

use super::{EpochPhase, FrozenStatus, NodeState, Standing};
use crate::chain::Slot;
use crate::cip::table2;
use crate::connection_state::LinkState;
use crate::crypto::PublicKey;
use crate::epoch::{ChainStatus, EpochIndex, EpochRandomness};
use crate::peer::PeerId;
use crate::profile::Profile;
use crate::recovery::RecoveryStatus;
use crate::topic::TopicId;
use crate::topic_registry::PublicationPolicy;

/// How many revoked publisher keys of a topic the status names. A topic
/// with more states how many there are ([`TopicStatus::revoked_total`]).
pub const MAX_REVOKED_SHOWN: usize = 16;

/// The topic populations a deployment's profile was computed for: the
/// least and the greatest number of members of a topic, both included.
///
/// The parameters a deployment publishes hold for topics of these sizes.
/// A node goes on in a topic outside the range, and says so in its status
/// ([`TopicStatus::population_in_range`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PopulationRange {
    min: u64,
    max: u64,
}

impl PopulationRange {
    /// Every population: the range of a node that was given none.
    pub const ANY: Self = Self {
        min: 0,
        max: u64::MAX,
    };

    /// The range from `min` to `max`, both included; `None` if `min` is
    /// above `max`.
    #[must_use]
    pub const fn new(min: u64, max: u64) -> Option<Self> {
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }

    /// The least population in the range.
    #[must_use]
    pub const fn min(&self) -> u64 {
        self.min
    }

    /// The greatest population in the range.
    #[must_use]
    pub const fn max(&self) -> u64 {
        self.max
    }

    /// Whether a topic of `population` members is in the range.
    #[must_use]
    pub fn contains(&self, population: usize) -> bool {
        // A count that does not fit 64 bits is above every range but the
        // one that has no upper end.
        u64::try_from(population).map_or(self.max == u64::MAX, |population| {
            (self.min..=self.max).contains(&population)
        })
    }
}

/// What a node reports of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreStatus {
    /// The node's identity.
    pub node_id: PeerId,
    /// Where the node stands with respect to its dissemination epochs. A
    /// node of the prototype profile is always
    /// [`Idle`](EpochPhase::Idle): its epoch is a nonce, not an installed
    /// one.
    pub phase: EpochPhase,
    /// The dissemination epoch the node installed last; `None` until it
    /// has installed one. A node that has stopped still names the epoch
    /// it was in, and its phase says that it takes no part.
    pub epoch: Option<EpochView>,
    /// The greatest slot the slot clock has told.
    pub now_slot: Slot,
    /// For how many slots the node has kept the topology of an epoch that
    /// ended; `None` in every phase but [`EpochPhase::Overrun`].
    pub overrun_slots: Option<u64>,
    /// Whether the epoch the node is in is frozen, and since when; `None`
    /// on chain epochs (ADR 0066).
    pub frozen: Option<FrozenStatus>,
    /// How the chain reader is doing, as it last said; `None` until it
    /// has.
    pub chain: Option<ChainStatus>,
    /// Whether the node's own registration is active in the snapshot of
    /// the epoch it installed last. In the prototype profile, which has
    /// no snapshot: whether the node is a member of a topic.
    pub registered: bool,
    /// The topics the node is a member of, in ascending order of their
    /// identifiers.
    pub topics: Vec<TopicStatus>,
    /// The counters of the recovery state; `None` in the prototype
    /// profile, which has none.
    pub recovery: Option<RecoveryStatus>,
}

/// A dissemination epoch, as a node installed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochView {
    /// Which epoch this is.
    pub index: EpochIndex,
    /// The epoch's first slot.
    pub start_slot: Slot,
    /// The slot after the epoch's last.
    pub end_slot: Slot,
    /// The epoch's randomness.
    pub randomness: EpochRandomness,
    /// The digest of the snapshot the epoch was derived from. Two nodes in
    /// the same epoch hold the same.
    pub snapshot_digest: [u8; 32],
}

/// Who may publish on a topic, in kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyKind {
    /// An open topic.
    Open,
    /// A topic whose policy lists its publishers.
    Restricted,
}

/// What a node reports of one topic it is a member of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicStatus {
    /// The topic.
    pub topic: TopicId,
    /// The topic's population: its members, this node among them.
    pub members: usize,
    /// The bucket count the CIP's table gives a topic of that population;
    /// 1 says that the gate is off.
    pub bucket_count: usize,
    /// Whether the population is one the deployment's profile was
    /// computed for.
    pub population_in_range: bool,
    /// The kind of the topic's publication policy.
    pub policy: PolicyKind,
    /// The topic's retention, in complete dissemination epochs, if its
    /// registration states one.
    pub retention: Option<u64>,
    /// The node's links on the topic, one for each peer, in ascending
    /// order of the peers.
    pub links: Vec<LinkStatus>,
    /// How many peers were granted an admission on the topic in this
    /// dissemination epoch.
    pub admissions_granted: usize,
    /// Publisher keys the epoch's snapshot permits and the chain tip has
    /// revoked, in ascending order: the first [`MAX_REVOKED_SHOWN`] of
    /// them.
    pub revoked: Vec<PublicKey>,
    /// How many such keys there are.
    pub revoked_total: usize,
    /// How many new messages of peers the node refused because the topic's
    /// budget did not cover them, since the node became a member. A
    /// message that several peers brought counts for each; one that is of
    /// its stream's past, or that the node holds already, does not count.
    pub refused_messages: u64,
    /// Their bytes, as the budget counts them.
    pub refused_bytes: u64,
}

/// One link of a node on a topic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkStatus {
    /// The peer the link is with.
    pub peer: PeerId,
    /// Whether the link is established, or the node has asked for it and
    /// the peer has not answered.
    pub state: LinkState,
}

impl NodeState {
    /// What the node reports of itself. A pure reading of the state.
    #[must_use]
    pub(crate) fn status(&self) -> CoreStatus {
        let epoch = self.epoch_status();
        let installed = match (epoch.index, epoch.start_slot, epoch.end_slot) {
            (Some(index), Some(start_slot), Some(end_slot)) => Some(EpochView {
                index,
                start_slot,
                end_slot,
                randomness: self.epoch.randomness,
                snapshot_digest: epoch.snapshot_digest.unwrap_or_default(),
            }),
            _ => None,
        };
        let registered = match self.profile {
            Profile::Prototype => !self.subscriptions.is_empty(),
            Profile::Cip(_) => self
                .epoch_state
                .is_active_in_snapshot(self.self_id.as_public_key()),
        };
        let mut links = self.links_by_topic();
        let topics = self
            .subscriptions
            .iter()
            .filter_map(|topic| {
                let links = links.remove(topic).unwrap_or_default();
                self.topic_status(topic, links)
            })
            .collect();
        CoreStatus {
            node_id: self.self_id.clone(),
            phase: epoch.phase,
            epoch: installed,
            now_slot: epoch.now,
            overrun_slots: epoch.overrun_slots,
            frozen: epoch.frozen,
            chain: epoch.chain,
            registered,
            topics,
            recovery: self
                .recovery
                .as_ref()
                .map(crate::recovery::Recovery::status),
        }
    }

    /// The node's links, by topic and then by peer. A link the node holds
    /// in both directions, as every link of the CIP profile is held, is
    /// one link here: established if either half is, and asked for
    /// otherwise.
    fn links_by_topic(&self) -> BTreeMap<&TopicId, BTreeMap<&PeerId, LinkState>> {
        let mut links: BTreeMap<&TopicId, BTreeMap<&PeerId, LinkState>> = BTreeMap::new();
        for (key, state) in self.upstream.iter().chain(&self.downstream) {
            let held = links
                .entry(&key.topic)
                .or_default()
                .entry(&key.peer)
                .or_insert(*state);
            if *state == LinkState::Active {
                *held = LinkState::Active;
            }
        }
        links
    }

    /// What the node reports of `topic`, whose links are `links`. `None`
    /// for a topic that is not registered, which no topic the node is a
    /// member of is.
    fn topic_status(
        &self,
        topic: &TopicId,
        links: BTreeMap<&PeerId, LinkState>,
    ) -> Option<TopicStatus> {
        let entry = self.registered_topics.get(topic)?;
        let members = self
            .candidates
            .get(topic)
            .map_or(0, |members| members.len());
        let admissions_granted = match self.profile {
            Profile::Prototype => self
                .admitted_counts
                .iter()
                .filter(|((counted, _), _)| counted == topic)
                .fold(0usize, |total, (_, count)| total.saturating_add(*count)),
            Profile::Cip(_) => self.admitted.get(topic).map_or(0, BTreeSet::len),
        };
        // The keys the policy names: nothing is confirmed at the tip of a
        // topic without a narrowing, and nobody is revoked.
        let mut revoked = Vec::new();
        let mut revoked_total = 0usize;
        if self.epoch_state.narrowing(topic).is_some() {
            let named = match entry.policy() {
                PublicationPolicy::Open => &*self.registered_nodes,
                PublicationPolicy::Restricted(listed) => listed,
            };
            for key in named {
                if self.standing_under(topic, entry, key) == Standing::RevokedAtTip {
                    revoked_total = revoked_total.saturating_add(1);
                    if revoked.len() < MAX_REVOKED_SHOWN {
                        revoked.push(key.clone());
                    }
                }
            }
        }
        let (refused_messages, refused_bytes) = self
            .recovery
            .as_ref()
            .map_or((0, 0), |recovery| recovery.refused_on_topic(topic));
        Some(TopicStatus {
            topic: topic.clone(),
            members,
            bucket_count: table2::bucket_count(members),
            population_in_range: self.population.contains(members),
            policy: match entry.policy() {
                PublicationPolicy::Open => PolicyKind::Open,
                PublicationPolicy::Restricted(_) => PolicyKind::Restricted,
            },
            retention: entry.retention(),
            links: links
                .into_iter()
                .map(|(peer, state)| LinkStatus {
                    peer: peer.clone(),
                    state,
                })
                .collect(),
            admissions_granted,
            revoked,
            revoked_total,
            refused_messages,
            refused_bytes,
        })
    }
}
