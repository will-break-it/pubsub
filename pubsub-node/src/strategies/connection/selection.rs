//! The unified dial-side selection policy: [`Selection`] — one implementation
//! over the two plane knobs, the **bucket count** (hash-gate width) and the
//! **pick count** (seeded uniform picks among gate survivors).
//!
//! Each knob is held as a rule ([`BucketRule`], [`PickRule`]) and resolved
//! per topic against the topic's population. The count builders set the
//! fixed rules, which resolve to their value on every topic.

use std::collections::BTreeSet;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

use super::ConnectionStrategy;
use crate::cip::lp::lp_into;
use crate::cip::tags;
use crate::connection_state::LinkKind;
use crate::epoch::{EpochContext, EpochIndex};
use crate::message::push_len_prefixed;
use crate::peer::PeerId;
use crate::profile::Profile;
use crate::strategies::edge::{edge_holds, EdgeDraw};
use crate::strategies::rules::{BucketRule, PickRule};
use crate::strategies::view::NodeView;
use crate::topic::TopicId;

/// Domain tag for the **relay** instance's per-topic draw — the sampling
/// twin of the edge predicate's per-seam domain split, so one node's two
/// seam instances never derive the same RNG stream over a shared seed.
const RELAY_DRAW_DOMAIN: &[u8] = b"pubsub/uniform-selection/relay/v1";

/// Domain tag for the **publisher** instance's per-topic draw: an
/// independent stream from the relay instance's over the same (seed,
/// self-identity, nonce, topic). There is no symmetric draw domain — the
/// symmetric switch changes the gate predicate and the handshake vocabulary,
/// not the draw.
const PUBLISHER_DRAW_DOMAIN: &[u8] = b"pubsub/uniform-selection/publisher/v1";

/// The unified link-selection policy: per subscribed topic, **gate**
/// candidates by the seam's verifiable edge predicate at the configured
/// bucket count, then **pick** exactly `min(pick count, survivors)` seeded
/// uniform picks without replacement.
///
/// The two knobs are independently optional:
///
/// - **bucket count** absent ≡ `B = 1`: every candidate survives the gate
///   (the predicate's existing short-circuit — the filter is skipped
///   entirely). Present: survivors are exactly the candidates the shared
///   edge predicate admits under the seam's hash domain, so every dialed
///   edge is acceptor-checkable.
/// - **pick count** absent: dial every gate survivor. `0`: dial none.
///   `k ≥ 1`: exactly `min(k, survivors)` uniform picks, without
///   replacement, drawn from the instance's seed.
///
/// The four pre-017 dial strategies are points of this plane: connect-to-all
/// (both absent), uniform sampling (pick count only), hash-gated (bucket
/// count only), and gated picks (both).
///
/// Selection is pure and reproducible: the result is a function of the
/// instance's fields and the [`NodeView`] (candidate sets, epoch),
/// order-independent in the candidate set — repeated dial ticks over the
/// same view re-dial the same set (the heartbeat retry primitive). The seed
/// is read only when a pick count `≥ 1` is configured.
///
/// The draw the picks are made from follows the view's profile. Under the
/// prototype profile it is the per-seam derivation over the epoch's
/// randomness. Under the CIP profile it is private to the node: derived
/// from the instance's seed as the node's selection secret, its key, the
/// epoch's index and the topic, and never from the epoch's randomness, so
/// that no other node can predict the picks.
// 017-FR-001, 017-FR-002, 017-FR-004 (per-seam instances + symmetric
// composition); research R1/R2.
pub struct Selection {
    self_id: PeerId,
    kind: LinkKind,
    symmetric: bool,
    symmetric_ordered: bool,
    bucket_rule: BucketRule,
    pick_rule: PickRule,
    seed: [u8; 32],
}

impl Selection {
    /// Build the policy at the plane origin — both knobs absent, so every
    /// candidate on every joined topic is expected (the connect-to-all
    /// default). `seed` feeds the pick draw and is read only once a pick
    /// count is configured via [`with_pick_count`](Self::with_pick_count).
    // 017-FR-016: the constructor takes the 32 seed bytes directly — the
    // experiments driver's per-participant seed injection is unchanged.
    #[must_use]
    pub fn new(self_id: PeerId, seed: [u8; 32]) -> Self {
        Self {
            self_id,
            kind: LinkKind::Relay,
            symmetric: false,
            symmetric_ordered: false,
            bucket_rule: BucketRule::Fixed(None),
            pick_rule: PickRule::Fixed(None),
            seed,
        }
    }

    /// Configure the bucket count `B` the gate filters at. `None` (the
    /// constructor default) is ungated — equivalent to `B = 1`, where the
    /// predicate admits everyone. A pinned `B` larger than a topic's
    /// candidate count can leave zero survivors, hence zero expected links
    /// on that topic (no retry) — the parameter-setter's responsibility.
    ///
    /// This is [`with_bucket_rule`](Self::with_bucket_rule) with the fixed
    /// rule: the same count on every topic.
    #[must_use]
    pub fn with_bucket_count(self, bucket_count: Option<usize>) -> Self {
        self.with_bucket_rule(BucketRule::Fixed(bucket_count))
    }

    /// Configure how the bucket count is found for each topic: a fixed
    /// count, or the CIP's table looked up by the topic's population.
    #[must_use]
    pub fn with_bucket_rule(mut self, rule: BucketRule) -> Self {
        self.bucket_rule = rule;
        self
    }

    /// Configure the pick count: `None` (the constructor default) expects
    /// every gate survivor; `Some(k)` draws exactly `min(k, survivors)`
    /// seeded uniform picks; `Some(0)` expects nothing (the dial-none
    /// boundary).
    ///
    /// This is [`with_pick_rule`](Self::with_pick_rule) with the fixed rule:
    /// the same count on every topic.
    #[must_use]
    pub fn with_pick_count(self, pick_count: Option<usize>) -> Self {
        self.with_pick_rule(PickRule::Fixed(pick_count))
    }

    /// Configure how the pick count is found for each topic: a fixed count,
    /// or the CIP's configured count with every peer picked on a small
    /// topic.
    #[must_use]
    pub fn with_pick_rule(mut self, rule: PickRule) -> Self {
        self.pick_rule = rule;
        self
    }

    /// Re-target the instance at a link kind (`Relay` is the constructor
    /// default): the kind selects both the hash domain the gate filters
    /// under and the domain the pick draw derives from — the publisher
    /// instance's gate AND picks are independent draws from the relay
    /// instance's over the same view and seed.
    #[must_use]
    pub fn for_kind(mut self, kind: LinkKind) -> Self {
        self.kind = kind;
        self
    }

    /// Switch the gate to the **symmetric** edge predicate: survivors are
    /// gated for the unordered pair under the dedicated symmetric domain, so
    /// both ends of a valid edge see it and reciprocity is constructed by
    /// the symmetric handshake (ADR 0034). Applies to relay instances; the
    /// publisher seam stays directional and never sets this.
    #[must_use]
    pub fn with_symmetric(mut self, symmetric: bool) -> Self {
        self.symmetric = symmetric;
        self
    }

    /// Switch a symmetric instance's gate to the **ordered** comparison
    /// predicate (ADR 0043): the directional draw under its own dedicated
    /// domain — the measured comparison arm for the construction N-039
    /// rejected. Legal only together with the symmetric switch; selected by
    /// the experiments configuration, never an operator option.
    #[must_use]
    pub fn with_symmetric_ordered(mut self, ordered: bool) -> Self {
        self.symmetric_ordered = ordered;
        self
    }

    /// The per-topic sampling seed feeding the pick draw's RNG under the
    /// **prototype** profile:
    /// `SHA-256( lp(domain) ‖ lp(seed) ‖ lp(self-id key bytes) ‖ nonce_le8 ‖
    /// lp(topic) )` with `lp` the crate's one length-prefix primitive and the
    /// domain selected per seam by the instance's link kind. Each component
    /// carries a property: the per-seam domain → one node's relay and
    /// publisher instances draw independently; self-identity → a
    /// fleet-shared seed still yields per-node-independent draws; the epoch
    /// nonce → picks re-randomise on an epoch change and stay stable across
    /// heartbeats within one; the length prefixes → no concatenation
    /// collisions across distinct tuples. The nonce bytes are the epoch's
    /// randomness, written as it is: a prototype-profile epoch's randomness
    /// is its nonce's eight little-endian bytes.
    // 017-FR-015/FR-026 commit B (017-T024): supersedes the commit-A
    // reproduction of the experiments sampler derivation — the one
    // deliberate, re-baselined result change (research R2; analysis.md I2).
    fn topic_seed(&self, epoch: &EpochContext, topic: &TopicId) -> [u8; 32] {
        let domain = match self.kind {
            LinkKind::Relay => RELAY_DRAW_DOMAIN,
            LinkKind::Publisher => PUBLISHER_DRAW_DOMAIN,
        };
        let mut preimage = Vec::new();
        push_len_prefixed(&mut preimage, domain);
        push_len_prefixed(&mut preimage, &self.seed);
        push_len_prefixed(&mut preimage, self.self_id.as_public_key().as_bytes());
        preimage.extend_from_slice(epoch.randomness.as_bytes());
        push_len_prefixed(&mut preimage, topic.as_bytes());
        Sha256::digest(&preimage).into()
    }

    /// The per-topic sampling seed feeding the pick draw's RNG under the
    /// **CIP** profile:
    /// `SHA-256( LP("pubsub-node/selection/v1") ‖ LP(secret) ‖ LP(self key)
    /// ‖ e ‖ LP(T) )`, with `LP` the CIP's four-byte big-endian length
    /// prefix, `secret` the instance's seed (the node's selection secret),
    /// `e` the epoch's index as eight big-endian bytes and `T` the topic's
    /// 32-byte identifier.
    ///
    /// The CIP requires the randomness of the pick to be private to the
    /// node, unpredictable to others and not derived from the epoch's
    /// randomness. The secret gives the first two, and the epoch enters by
    /// its index alone. The seed is the same after a restart within an
    /// epoch, so a restarted node dials the peers it dialled before. It is
    /// this implementation's own derivation: no other node reads it, and
    /// none could check it.
    ///
    /// `None` where the CIP profile has no form for the draw: the topic is
    /// not an identifier, or the node's key is not a 32-byte key. Neither is
    /// decided by a length: a name of 32 bytes is not an identifier.
    fn cip_topic_seed(&self, index: EpochIndex, topic: &TopicId) -> Option<[u8; 32]> {
        let topic = topic.id()?;
        let key = self.self_id.as_public_key().ed25519_bytes()?;
        let mut preimage = Vec::with_capacity(144);
        lp_into(&mut preimage, tags::SELECTION_DRAW_V1);
        lp_into(&mut preimage, &self.seed);
        lp_into(&mut preimage, key);
        preimage.extend_from_slice(&index.to_be_bytes());
        lp_into(&mut preimage, topic);
        Some(Sha256::digest(&preimage).into())
    }

    /// The number the node begins at among its peers on `topic` in the
    /// catch-up round numbered `round` of the epoch `index`, under the
    /// **CIP** profile: the first eight bytes, big-endian, of
    /// `SHA-256( LP("pubsub-node/catchup-offset/v1") ‖ LP(secret) ‖ LP(T) ‖
    /// e ‖ round )`, with `LP` the CIP's four-byte big-endian length
    /// prefix, `secret` the instance's seed (the node's selection secret),
    /// `T` the topic's 32-byte identifier, and `e` and `round` eight
    /// big-endian bytes each.
    ///
    /// Like the pick draw it is private to the node and reads the epoch by
    /// its index alone: a peer cannot tell where the node begins, and so
    /// cannot arrange to be among the first it asks. It is this
    /// implementation's own derivation: no other node reads it, and none
    /// could check it.
    ///
    /// `None` for a topic that is not an identifier.
    fn cip_catch_up_offset(&self, topic: &TopicId, index: EpochIndex, round: u64) -> Option<u64> {
        let topic = topic.id()?;
        let mut preimage = Vec::with_capacity(124);
        lp_into(&mut preimage, tags::CATCHUP_OFFSET_V1);
        lp_into(&mut preimage, &self.seed);
        lp_into(&mut preimage, topic);
        preimage.extend_from_slice(&index.to_be_bytes());
        preimage.extend_from_slice(&round.to_be_bytes());
        let digest = Sha256::digest(&preimage);
        let mut first = [0_u8; 8];
        first.copy_from_slice(&digest[..8]);
        Some(u64::from_be_bytes(first))
    }

    /// The seed of the pick draw on `topic` under `profile`, or `None` if
    /// the profile has no draw for it (then the node picks nobody there).
    fn pick_seed(
        &self,
        profile: Profile,
        epoch: &EpochContext,
        topic: &TopicId,
    ) -> Option<[u8; 32]> {
        match profile {
            Profile::Prototype => Some(self.topic_seed(epoch, topic)),
            Profile::Cip(_) => self.cip_topic_seed(epoch.index, topic),
        }
    }

    /// The gate draw this instance evaluates: its link kind's, or the pair
    /// draw (and its ordered comparison arm) under the symmetric switch.
    fn draw(&self) -> EdgeDraw {
        EdgeDraw::select(self.kind, self.symmetric, self.symmetric_ordered)
    }
}

impl ConnectionStrategy for Selection {
    fn built_for(&self) -> Option<&PeerId> {
        Some(&self.self_id)
    }

    fn catch_up_offset(&self, topic: &TopicId, epoch: EpochIndex, round: u64) -> Option<u64> {
        self.cip_catch_up_offset(topic, epoch, round)
    }

    fn expected_links(&self, view: &NodeView<'_>) -> BTreeSet<(PeerId, TopicId)> {
        let mut expected = BTreeSet::new();
        for topic in view.subscriptions {
            // Both knobs are resolved for this topic. A fixed rule is its
            // value; a CIP rule is looked up by the topic's population.
            let population = view.population(topic);
            // Gate: survivors in the view's sorted, self-excluded order. An
            // absent bucket count skips the filter entirely (≡ B = 1 — the
            // predicate's short-circuit admits everyone), so the survivor
            // list IS the candidate list, in the same order.
            let survivors: Vec<&PeerId> = match self.bucket_rule.resolve(population) {
                None => view.candidates_for(topic).collect(),
                Some(buckets) => view
                    .candidates_for(topic)
                    .filter(|candidate| {
                        // The node is the requester of its own dials. Under
                        // the ordered comparison arm (ADR 0043) that is the
                        // dial side drawing its own direction only: the far
                        // end's draw reaches this node as its inbound dial.
                        edge_holds(
                            view.profile,
                            self.draw(),
                            &view.epoch,
                            topic,
                            &self.self_id,
                            candidate,
                            buckets,
                        )
                    })
                    .collect(),
            };
            match self.pick_rule.resolve(population) {
                // All survivors — the previous connect-to-all/hash-gated
                // behaviours, depending on the gate.
                None => {
                    for candidate in survivors {
                        expected.insert((candidate.clone(), topic.clone()));
                    }
                }
                // Exactly min(pick count, survivors) uniform picks without
                // replacement: index sampling over the ordered survivor list
                // is deterministic in (seed, survivor set) — a pure function
                // of the set, order-independent by construction.
                Some(pick_count) => {
                    if survivors.is_empty() {
                        continue;
                    }
                    // No draw under the view's profile: nobody is picked.
                    let Some(seed) = self.pick_seed(view.profile, &view.epoch, topic) else {
                        continue;
                    };
                    let amount = pick_count.min(survivors.len());
                    let mut rng = ChaCha20Rng::from_seed(seed);
                    for index in rand::seq::index::sample(&mut rng, survivors.len(), amount) {
                        expected.insert((survivors[index].clone(), topic.clone()));
                    }
                }
            }
        }
        expected
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Selection;
    use crate::connection_state::LinkKind;
    use crate::peer::PeerId;
    use crate::strategies::connection::ConnectionStrategy;
    use crate::strategies::edge::{
        is_valid_edge, is_valid_edge_publisher, is_valid_edge_sym, is_valid_edge_sym_ordered,
    };
    use crate::strategies::test_support::{
        candidates, no_links, peer, subscriptions, topic, view, view_with_nonce,
    };
    use crate::topic::TopicId;

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("c{i:03}")).collect()
    }

    /// The expected set of a `Selection` over a fresh single-topic view of
    /// `n` candidates named `c000..`.
    fn expected_of(selection: &Selection, n: usize) -> BTreeSet<(PeerId, TopicId)> {
        let ids = ids(n);
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &refs)]);
        selection.expected_links(&view(&subs, &cands, no_links()))
    }

    /// The `(candidate, topic)` pairs among `n` generated candidates that
    /// pass `predicate` — the directly computed gate-survivor set the
    /// strategy's output is compared against.
    fn survivors_by(n: usize, predicate: impl Fn(&PeerId) -> bool) -> BTreeSet<(PeerId, TopicId)> {
        ids(n)
            .iter()
            .map(|name| peer(name))
            .filter(predicate)
            .map(|p| (p, topic("t1")))
            .collect()
    }

    // 017-FR-001: exactly min(pick count, survivors) picks, without
    // replacement (the BTreeSet result deduplicates, so its size proves the
    // without-replacement property).
    #[test]
    fn picks_exactly_the_pick_count_when_enough_survivors() {
        let selection = Selection::new(peer("self"), [7u8; 32]).with_pick_count(Some(5));
        assert_eq!(expected_of(&selection, 20).len(), 5);
    }

    // 017-FR-001: min(pick count, survivors) degeneracy — fewer survivors
    // than the pick count means all of them are picked (matches the previous
    // small-topic behaviour's direction; no retry or back-fill).
    #[test]
    fn degenerates_to_all_survivors_when_short() {
        let selection = Selection::new(peer("self"), [7u8; 32]).with_pick_count(Some(8));
        let expected = expected_of(&selection, 3);
        assert_eq!(expected.len(), 3);
    }

    // 017-FR-002: pick count absent selects every gate survivor — ungated,
    // that is every candidate (the connect-to-all point, both knobs absent).
    #[test]
    fn pick_count_absent_selects_every_candidate_when_ungated() {
        let selection = Selection::new(peer("self"), [7u8; 32]);
        assert_eq!(expected_of(&selection, 20).len(), 20);
    }

    // 017-FR-002: pick count 0 selects nothing (the dial-none boundary, M1).
    #[test]
    fn pick_count_zero_selects_nothing() {
        let selection = Selection::new(peer("self"), [7u8; 32]).with_pick_count(Some(0));
        assert!(expected_of(&selection, 20).is_empty());
    }

    // 017-FR-001: bucket count present, pick count absent — the previous
    // hash-gated behaviour: exactly the predicate survivors are selected.
    #[test]
    fn gate_present_pick_absent_selects_the_predicate_survivors() {
        let selection = Selection::new(peer("self"), [7u8; 32]).with_bucket_count(Some(3));
        let expected = expected_of(&selection, 60);
        let survivors = survivors_by(60, |p| is_valid_edge(0, &topic("t1"), &peer("self"), p, 3));
        assert_eq!(expected, survivors);
    }

    // 017-FR-001: gate-then-pick composition — every pick passes the
    // predicate and the pick count binds within the survivor set.
    #[test]
    fn gate_then_pick_composes() {
        let survivors = survivors_by(60, |p| is_valid_edge(0, &topic("t1"), &peer("self"), p, 3));
        let selection = Selection::new(peer("self"), [7u8; 32])
            .with_bucket_count(Some(3))
            .with_pick_count(Some(4));
        let expected = expected_of(&selection, 60);
        assert_eq!(expected.len(), 4.min(survivors.len()));
        assert!(
            expected.is_subset(&survivors),
            "every dialed edge must pass the predicate",
        );
    }

    // The degenerate gated direction: a gate wider than the candidate set
    // leaves fewer survivors than the pick count — all survivors selected.
    #[test]
    fn pick_count_exceeding_gate_survivors_selects_all_survivors() {
        let survivors = survivors_by(60, |p| is_valid_edge(0, &topic("t1"), &peer("self"), p, 40));
        let selection = Selection::new(peer("self"), [7u8; 32])
            .with_bucket_count(Some(40))
            .with_pick_count(Some(5));
        let expected = expected_of(&selection, 60);
        assert!(survivors.len() < 5, "fixture: the gate must bind first");
        assert_eq!(expected, survivors);
    }

    // 017-FR-002 boundary: bucket count 1 (legal in core construction — the
    // sweep config's ungated axis point) selects identically to absent.
    #[test]
    fn bucket_count_one_equals_absent() {
        let gated = Selection::new(peer("self"), [7u8; 32])
            .with_bucket_count(Some(1))
            .with_pick_count(Some(5));
        let ungated = Selection::new(peer("self"), [7u8; 32]).with_pick_count(Some(5));
        assert_eq!(expected_of(&gated, 20), expected_of(&ungated, 20));
    }

    // 005-era invariant preserved: selection is a function of the candidate
    // *set*, not its declaration order.
    #[test]
    fn selection_is_order_independent() {
        let ids = ids(40);
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let mut rev = refs.clone();
        rev.reverse();
        let subs = subscriptions(&["t1"]);
        let selection = Selection::new(peer("self"), [7u8; 32])
            .with_bucket_count(Some(2))
            .with_pick_count(Some(5));
        let one = selection.expected_links(&view(&subs, &candidates(&[("t1", &refs)]), no_links()));
        let two = selection.expected_links(&view(&subs, &candidates(&[("t1", &rev)]), no_links()));
        assert_eq!(one, two, "selection must not depend on iteration order");
    }

    // ADR 0038 (the N-035 regression family): the node's own id in the
    // stored membership set must not shift the sampled indices — the view
    // excludes self before the survivor list is ordered and indexed, so
    // picks with self stored mid-range equal picks without it. The candidate
    // names straddle "self" (a-block below, z-block above), so an unexcluded
    // self would shift every z-block index by one.
    #[test]
    fn stored_self_does_not_shift_the_sample() {
        let names: Vec<String> = (0..10)
            .map(|i| format!("a{i:02}"))
            .chain((0..10).map(|i| format!("z{i:02}")))
            .collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut with_self_stored = refs.clone();
        with_self_stored.push("self"); // sorts between the a- and z-blocks
        let subs = subscriptions(&["t1"]);
        let selection = Selection::new(peer("self"), [7u8; 32]).with_pick_count(Some(5));

        let baseline =
            selection.expected_links(&view(&subs, &candidates(&[("t1", &refs)]), no_links()));
        assert!(
            baseline
                .iter()
                .any(|(p, _)| names[10..].contains(&p.to_string())),
            "fixture: some pick must land in the z-block, above the stored self",
        );

        let stored = selection.expected_links(&view(
            &subs,
            &candidates(&[("t1", &with_self_stored)]),
            no_links(),
        ));
        assert_eq!(
            baseline, stored,
            "an unexcluded stored self would shift every index above it",
        );
    }

    // The heartbeat retry primitive: the same instance and view yield the
    // same expected set on every call (repeated heartbeats within an epoch
    // re-dial the SAME set).
    #[test]
    fn repeated_calls_yield_the_same_set() {
        let selection = Selection::new(peer("self"), [9u8; 32])
            .with_bucket_count(Some(2))
            .with_pick_count(Some(5));
        assert_eq!(expected_of(&selection, 20), expected_of(&selection, 20));
    }

    // Distinct seeds draw distinct pick sets (deterministically checked pair).
    #[test]
    fn distinct_seeds_draw_distinct_sets() {
        let a = Selection::new(peer("self"), [0u8; 32]).with_pick_count(Some(5));
        let b = Selection::new(peer("self"), [1u8; 32]).with_pick_count(Some(5));
        assert_ne!(expected_of(&a, 40), expected_of(&b, 40));
    }

    // The seed feeds only the pick draw: with the pick count absent the
    // expected set is seed-independent (gate-only configurations need no
    // sampling randomness).
    #[test]
    fn seed_is_unread_without_a_pick_count() {
        let a = Selection::new(peer("self"), [0u8; 32]).with_bucket_count(Some(3));
        let b = Selection::new(peer("self"), [1u8; 32]).with_bucket_count(Some(3));
        assert_eq!(expected_of(&a, 60), expected_of(&b, 60));
    }

    // 017-FR-004: the per-kind hash domains are preserved — a publisher
    // instance gates under the publisher domain, an independent draw from
    // the relay instance's over the same view.
    #[test]
    fn publisher_instances_gate_under_the_publisher_domain() {
        let selection = Selection::new(peer("self"), [7u8; 32])
            .for_kind(LinkKind::Publisher)
            .with_bucket_count(Some(3));
        let expected = expected_of(&selection, 60);
        let survivors = survivors_by(60, |p| {
            is_valid_edge_publisher(0, &topic("t1"), &peer("self"), p, 3)
        });
        assert_eq!(expected, survivors);
    }

    // 017-FR-004: symmetric composes with the plane — the gate draws the
    // unordered-pair predicate under the symmetric domain, and picks stay
    // within its survivors.
    #[test]
    fn symmetric_gate_uses_the_unordered_pair_predicate() {
        let survivors = survivors_by(60, |p| {
            is_valid_edge_sym(0, &topic("t1"), &peer("self"), p, 3)
        });
        let gate_only = Selection::new(peer("self"), [7u8; 32])
            .with_symmetric(true)
            .with_bucket_count(Some(3));
        assert_eq!(expected_of(&gate_only, 60), survivors);

        let gated_picks = Selection::new(peer("self"), [7u8; 32])
            .with_symmetric(true)
            .with_bucket_count(Some(3))
            .with_pick_count(Some(4));
        let expected = expected_of(&gated_picks, 60);
        assert_eq!(expected.len(), 4.min(survivors.len()));
        assert!(expected.is_subset(&survivors));
    }

    // ADR 0043: the ordered switch swaps a symmetric gate to the ordered
    // comparison predicate — survivors are exactly the self→candidate
    // ordered draws, not the pair draws.
    #[test]
    fn symmetric_ordered_gate_uses_the_ordered_predicate() {
        let survivors = survivors_by(60, |p| {
            is_valid_edge_sym_ordered(0, &topic("t1"), &peer("self"), p, 3)
        });
        let pair_survivors = survivors_by(60, |p| {
            is_valid_edge_sym(0, &topic("t1"), &peer("self"), p, 3)
        });
        assert_ne!(survivors, pair_survivors, "the domains must diverge");
        let ordered = Selection::new(peer("self"), [7u8; 32])
            .with_symmetric(true)
            .with_symmetric_ordered(true)
            .with_bucket_count(Some(3));
        assert_eq!(expected_of(&ordered, 60), survivors);
    }

    // ADR 0031: the epoch nonce is read from the view for the gate — some
    // nonce among many must gate differently from nonce 0.
    #[test]
    fn gate_varies_by_epoch_nonce() {
        let ids = ids(60);
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &refs)]);
        let selection = Selection::new(peer("self"), [7u8; 32]).with_bucket_count(Some(3));
        let at_zero = selection.expected_links(&view(&subs, &cands, no_links()));
        let diverges = (1..=16u64).any(|n| {
            selection.expected_links(&view_with_nonce(&subs, &cands, no_links(), n)) != at_zero
        });
        assert!(diverges, "the epoch nonce must vary the gate");
    }
}

/// The gate of a view that is not in the prototype profile: the selection
/// evaluates whatever gate the view's profile has, through the one entry
/// point.
#[cfg(test)]
mod profile_gate {
    use std::collections::BTreeSet;

    use super::Selection;
    use crate::cip;
    use crate::connection_state::LinkKind;
    use crate::profile::Profile;
    use crate::strategies::connection::ConnectionStrategy;
    use crate::strategies::test_support::{
        cip_epoch, cip_key as key, cip_members, cip_peer as id, cip_profile as cip, view_under,
    };
    use crate::topic::TopicId;

    const ETA: [u8; 32] = [0x5e; 32];
    const TOPIC: [u8; 32] = [0x70; 32];

    /// What `selection` dials as node 0 of a topic of nodes `0..members`,
    /// under `profile`, as the numbers of the dialled nodes.
    fn dialled(selection: &Selection, profile: Profile, members: u16) -> BTreeSet<u16> {
        let topic = TopicId::from_id(TOPIC);
        let subs = BTreeSet::from([topic.clone()]);
        let cands = cip_members(&topic, members);
        let self_id = id(0);
        let view = view_under(profile, cip_epoch(3, &ETA), &self_id, &subs, &cands);
        let links = selection.expected_links(&view);
        assert!(links.iter().all(|(_, t)| *t == topic));
        (1..members)
            .filter(|n| links.contains(&(id(*n), topic.clone())))
            .collect()
    }

    // Under the CIP profile a symmetric selection dials exactly the peers
    // the CIP's gate admits for the pair, at the bucket count it was given.
    #[test]
    fn a_symmetric_selection_dials_the_survivors_of_the_cip_gate() {
        for buckets in [2usize, 4, 8] {
            let selection = Selection::new(id(0), [9; 32])
                .with_symmetric(true)
                .with_bucket_count(Some(buckets));
            let survivors: BTreeSet<u16> = (1..200)
                .filter(|n| cip::gate::holds(&ETA, &TOPIC, &key(0), &key(*n), buckets as u64))
                .collect();
            assert!(!survivors.is_empty() && survivors.len() < 199, "fixture");
            assert_eq!(dialled(&selection, cip(), 200), survivors, "{buckets}");
            // The prototype profile gates the same view otherwise.
            assert_ne!(
                dialled(&selection, Profile::Prototype, 200),
                survivors,
                "{buckets}"
            );
        }
    }

    // The CIP has no directional gate: a selection that is not symmetric,
    // of either kind or of the ordered arm, finds no pair legal under the
    // CIP profile once a bucket count asks the gate.
    #[test]
    fn a_selection_that_is_not_the_pair_draw_dials_nobody_under_the_cip_gate() {
        let directional = [
            Selection::new(id(0), [9; 32]),
            Selection::new(id(0), [9; 32]).for_kind(LinkKind::Publisher),
            Selection::new(id(0), [9; 32])
                .with_symmetric(true)
                .with_symmetric_ordered(true),
        ];
        for selection in directional {
            let gated = selection.with_bucket_count(Some(2));
            assert_eq!(dialled(&gated, cip(), 60), BTreeSet::new());
            assert!(!dialled(&gated, Profile::Prototype, 60).is_empty());
        }
    }
}

/// The derivation value pin (017-T004 lineage). The commit-A fixtures —
/// verified value-for-value against the experiments `UniformSampler` before
/// its deletion, and byte-identity-proven against the recorded baselines at
/// the 017-T017 gate — were superseded **by design** at the commit-B
/// derivation swap (017-T024, 017-FR-026): the values below pin the
/// commit-B derivation (per-seam domain, self-identity, epoch nonce,
/// length-prefixed preimage) as independent literals, guarding against
/// silent drift; the layout itself is reconstructed end to end in
/// `seed_properties::draw_preimage_layout_is_pinned`.
#[cfg(test)]
mod derivation_pin {
    use std::collections::BTreeSet;

    use super::Selection;
    use crate::peer::PeerId;
    use crate::strategies::connection::ConnectionStrategy;
    use crate::strategies::test_support::{candidates, no_links, peer, subscriptions, view};
    use crate::topic::TopicId;

    fn picks(seed: [u8; 32], pick_count: usize, n: usize) -> BTreeSet<(PeerId, TopicId)> {
        let ids: Vec<String> = (0..n).map(|i| format!("c{i:03}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let subs = subscriptions(&["t0"]);
        let cands = candidates(&[("t0", &refs)]);
        let v = view(&subs, &cands, no_links());
        Selection::new(peer("pin"), seed)
            .with_pick_count(Some(pick_count))
            .expected_links(&v)
    }

    fn expected(names: &[&str]) -> BTreeSet<(PeerId, TopicId)> {
        names
            .iter()
            .map(|n| (peer(n), "t0".parse::<TopicId>().expect("valid topic id")))
            .collect()
    }

    // Commit-B values: unlike the commit-A pin, these are specific to the
    // instance identity ("pin"), the relay draw domain, and epoch nonce 0 —
    // all now preimage components.
    #[test]
    fn pick_sets_match_the_commit_b_derivation() {
        assert_eq!(
            picks([7u8; 32], 5, 20),
            expected(&["c007", "c011", "c013", "c014", "c018"]),
        );
        assert_eq!(picks([9u8; 32], 3, 8), expected(&["c001", "c005", "c006"]));
    }
}

/// 017-T023 — the seed-property battery for the commit-B draw derivation
/// (017-FR-015; spec US4 scenarios): the per-topic draw is a pure function
/// of (the seam's domain, seed, self-identity key bytes, epoch nonce,
/// topic).
#[cfg(test)]
mod seed_properties {
    use std::collections::BTreeSet;

    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use sha2::{Digest, Sha256};

    use super::Selection;
    use crate::connection_state::LinkKind;
    use crate::message::push_len_prefixed;
    use crate::peer::PeerId;
    use crate::strategies::connection::ConnectionStrategy;
    use crate::strategies::test_support::{
        candidates, no_links, peer, subscriptions, view_with_nonce,
    };
    use crate::topic::TopicId;

    /// Picks of `selection` over a fresh 20-candidate single-topic view at
    /// `nonce`.
    fn picks_at(selection: &Selection, nonce: u64) -> BTreeSet<(PeerId, TopicId)> {
        let ids: Vec<String> = (0..20).map(|i| format!("c{i:03}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let subs = subscriptions(&["t0"]);
        let cands = candidates(&[("t0", &refs)]);
        selection.expected_links(&view_with_nonce(&subs, &cands, no_links(), nonce))
    }

    // Purity: the same (seed, self-identity, nonce, view) reproduces the
    // identical picks on every call.
    #[test]
    fn identical_inputs_reproduce_identical_picks() {
        let selection = Selection::new(peer("node"), [7u8; 32]).with_pick_count(Some(3));
        assert_eq!(picks_at(&selection, 5), picks_at(&selection, 5));
    }

    // US4 scenario 2: two nodes sharing one seed value draw independently —
    // self-identity is mixed into the draw preimage, so a fleet-shared seed
    // never yields correlated topologies.
    #[test]
    fn fleet_shared_seed_draws_per_node_independent_picks() {
        let one = Selection::new(peer("one"), [7u8; 32]).with_pick_count(Some(3));
        let two = Selection::new(peer("two"), [7u8; 32]).with_pick_count(Some(3));
        assert_ne!(
            picks_at(&one, 0),
            picks_at(&two, 0),
            "self-identity must decorrelate a fleet-shared seed",
        );
    }

    // Analysis I2: one node's relay and publisher instances draw under
    // separate per-seam domains — the sampling analogue of edge.rs's
    // publisher_domain_is_an_independent_draw — so an M3/M5 node's publisher
    // targets are uncorrelated with its relay upstreams even over one shared
    // seed, ungated seams, and equal pick counts.
    #[test]
    fn relay_and_publisher_instances_draw_independently() {
        let relay = Selection::new(peer("node"), [7u8; 32]).with_pick_count(Some(3));
        let publisher = Selection::new(peer("node"), [7u8; 32])
            .for_kind(LinkKind::Publisher)
            .with_pick_count(Some(3));
        assert_ne!(
            picks_at(&relay, 0),
            picks_at(&publisher, 0),
            "the two seam instances must not derive the same RNG stream",
        );
    }

    // US4 scenario 3: picks are stable across repeated dial ticks within an
    // epoch and re-drawn when the epoch nonce changes — exactly as the gate's
    // edges re-shuffle.
    #[test]
    fn nonce_change_redraws_and_heartbeats_stay_stable() {
        let selection = Selection::new(peer("node"), [9u8; 32]).with_pick_count(Some(3));
        assert_eq!(
            picks_at(&selection, 0),
            picks_at(&selection, 0),
            "a repeated heartbeat re-dials the same set",
        );
        assert_ne!(
            picks_at(&selection, 0),
            picks_at(&selection, 1),
            "an epoch-nonce change must re-randomise the picks",
        );
    }

    // The pinned preimage layout (017-FR-015; research R2): the per-topic
    // draw seed is SHA-256( lp(per-seam domain) ‖ lp(seed) ‖ lp(self-id key
    // bytes) ‖ nonce_le8 ‖ lp(topic) ) with lp the crate's one length-prefix
    // primitive, and the draw is index sampling over the sorted survivor
    // list from a ChaCha20 stream keyed by it. Reconstructed here
    // independently, end to end.
    #[test]
    fn draw_preimage_layout_is_pinned() {
        let self_id = peer("pin");
        let seed = [7u8; 32];
        let nonce = 5u64;
        let ids: Vec<String> = (0..20).map(|i| format!("c{i:03}")).collect();

        let mut preimage = Vec::new();
        push_len_prefixed(&mut preimage, b"pubsub/uniform-selection/relay/v1");
        push_len_prefixed(&mut preimage, &seed);
        push_len_prefixed(&mut preimage, self_id.as_public_key().as_bytes());
        preimage.extend_from_slice(&nonce.to_le_bytes());
        push_len_prefixed(&mut preimage, b"t0");
        let topic_seed: [u8; 32] = Sha256::digest(&preimage).into();

        let mut rng = ChaCha20Rng::from_seed(topic_seed);
        let expected: BTreeSet<(PeerId, TopicId)> = rand::seq::index::sample(&mut rng, 20, 3)
            .into_iter()
            .map(|index| {
                (
                    peer(&ids[index]),
                    "t0".parse::<TopicId>().expect("valid topic id"),
                )
            })
            .collect();

        let selection = Selection::new(self_id, seed).with_pick_count(Some(3));
        assert_eq!(picks_at(&selection, nonce), expected);
    }
}

/// The pick-draw seed against its reference copy
/// (`strategies::prototype_reference`). The experiments keep the epoch nonce
/// at zero, so these comparisons over non-zero nonces, with the layout pin in
/// `seed_properties`, are what holds the nonce's bytes in the seed preimage.
#[cfg(test)]
mod reference_seed {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::Selection;
    use crate::connection_state::LinkKind;
    use crate::crypto::PublicKey;
    use crate::epoch::EpochContext;
    use crate::peer::PeerId;
    use crate::strategies::prototype_reference::{hex, pick_seed, NONCES};
    use crate::strategies::test_support::peer;
    use crate::topic::TopicId;

    const KINDS: [LinkKind; 2] = [LinkKind::Relay, LinkKind::Publisher];

    /// The seed the production code derives for `self_id` on the topic named
    /// `name` at the prototype epoch of `nonce`.
    fn production_seed(
        kind: LinkKind,
        seed: [u8; 32],
        self_id: &PeerId,
        nonce: u64,
        name: &str,
    ) -> [u8; 32] {
        let topic: TopicId = name.parse().expect("valid topic id");
        Selection::new(self_id.clone(), seed)
            .for_kind(kind)
            .topic_seed(&EpochContext::prototype(nonce), &topic)
    }

    #[test]
    fn topic_seed_equals_the_reference_at_the_fixed_nonces() {
        let self_id = peer("pin");
        for kind in KINDS {
            for nonce in NONCES {
                assert_eq!(
                    production_seed(kind, [7u8; 32], &self_id, nonce, "t0"),
                    pick_seed(
                        kind,
                        &[7u8; 32],
                        self_id.as_public_key().as_bytes(),
                        nonce,
                        b"t0"
                    ),
                    "{kind:?} at nonce {nonce:#018x}",
                );
            }
        }
    }

    // Literal seeds at a nonce whose eight bytes are pairwise distinct,
    // computed before the epoch context replaced the nonce.
    #[test]
    fn topic_seed_matches_the_recorded_values() {
        let nonce = 0x0102_0304_0506_0708;
        assert_eq!(
            hex(&production_seed(
                LinkKind::Relay,
                [7u8; 32],
                &peer("self"),
                nonce,
                "t0"
            )),
            "27b3e52ba457d818ab4c8565df188d9ce09b011a31bf2312e2b0b96c68ca8aaa",
        );
        assert_eq!(
            hex(&production_seed(
                LinkKind::Publisher,
                [7u8; 32],
                &peer("self"),
                nonce,
                "t0"
            )),
            "e0c118c558b7498c6903338924c8cb95b90a773e67e78c134b4c3e6dea5c557e",
        );
    }

    /// The prototype length prefix, written here: four big-endian bytes.
    fn lp(bytes: &[u8]) -> Vec<u8> {
        let len = u32::try_from(bytes.len()).expect("fits in u32");
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    // A topic given by its identifier enters the seed preimage as its 32
    // bytes, length-prefixed like a name, on both seams: not as the 64
    // characters it prints as. The preimage is written out here, `LP(domain)
    // ‖ LP(seed) ‖ LP(own key) ‖ nonce_le8 ‖ LP(identifier)`, and the
    // reference copy agrees with it.
    #[test]
    fn topic_seed_of_an_identifier_topic_hashes_its_32_bytes() {
        let domains: [(LinkKind, &[u8]); 2] = [
            (LinkKind::Relay, b"pubsub/uniform-selection/relay/v1"),
            (
                LinkKind::Publisher,
                b"pubsub/uniform-selection/publisher/v1",
            ),
        ];
        let mut id = [0u8; TopicId::ID_LEN];
        for (byte, value) in id.iter_mut().zip(0x40u8..) {
            *byte = value;
        }
        let by_id = TopicId::from_id(id);
        let self_id = peer("pin");
        let own_key = self_id.as_public_key().as_bytes();
        let seed = [7u8; 32];

        for (kind, domain) in domains {
            for nonce in NONCES {
                let mut preimage = lp(domain);
                preimage.extend(lp(&seed));
                preimage.extend(lp(own_key));
                preimage.extend_from_slice(&nonce.to_le_bytes());
                preimage.extend(lp(&id));
                let written_out: [u8; 32] = Sha256::digest(&preimage).into();

                let production = Selection::new(self_id.clone(), seed)
                    .for_kind(kind)
                    .topic_seed(&EpochContext::prototype(nonce), &by_id);
                assert_eq!(production, written_out, "{kind:?} at nonce {nonce:#018x}");
                assert_eq!(
                    pick_seed(kind, &seed, own_key, nonce, &id),
                    written_out,
                    "{kind:?} at nonce {nonce:#018x}: the reference copy",
                );
                // The name spelled as the identifier's 64 characters is
                // another topic, with another seed.
                assert_ne!(
                    production,
                    production_seed(kind, seed, &self_id, nonce, &by_id.to_string()),
                    "{kind:?} at nonce {nonce:#018x}",
                );
            }
        }
    }

    proptest! {
        // For any seam, seed, identity, nonce and identifier the seed equals
        // the reference copy's over the identifier's 32 bytes.
        #[test]
        fn topic_seed_of_an_identifier_equals_the_reference(
            kind in proptest::sample::select(KINDS.to_vec()),
            seed in any::<[u8; 32]>(),
            key in proptest::collection::vec(any::<u8>(), 1..48),
            nonce in prop_oneof![
                3 => any::<u64>(),
                1 => proptest::sample::select(NONCES.to_vec()),
            ],
            id in any::<[u8; 32]>(),
        ) {
            let self_id = PeerId::new(PublicKey::new(key.clone()));
            let production = Selection::new(self_id, seed)
                .for_kind(kind)
                .topic_seed(&EpochContext::prototype(nonce), &TopicId::from_id(id));
            prop_assert_eq!(production, pick_seed(kind, &seed, &key, nonce, &id));
        }

        // For any seam, seed, identity, nonce and topic the seed equals the
        // reference copy's.
        #[test]
        fn topic_seed_equals_the_reference(
            kind in proptest::sample::select(KINDS.to_vec()),
            seed in any::<[u8; 32]>(),
            key in proptest::collection::vec(any::<u8>(), 1..48),
            nonce in prop_oneof![
                3 => any::<u64>(),
                1 => proptest::sample::select(NONCES.to_vec()),
            ],
            name in "[^\\x00]{1,24}",
        ) {
            let self_id = PeerId::new(PublicKey::new(key.clone()));
            prop_assert_eq!(
                production_seed(kind, seed, &self_id, nonce, &name),
                pick_seed(kind, &seed, &key, nonce, name.as_bytes()),
            );
        }
    }
}

/// The two knobs as rules, and the private draw of the CIP profile.
#[cfg(test)]
mod rules_and_cip_draw {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::Selection;
    use crate::cip;
    use crate::crypto::PublicKey;
    use crate::epoch::EpochIndex;
    use crate::peer::PeerId;
    use crate::profile::Profile;
    use crate::strategies::connection::ConnectionStrategy;
    use crate::strategies::rules::{BucketRule, PickRule};
    use crate::strategies::test_support::{
        cip_epoch, cip_key, cip_members, cip_peer, cip_profile, peer, view_under,
    };
    use crate::topic::TopicId;

    const ETA: [u8; 32] = [0x5e; 32];
    const TOPIC: [u8; 32] = [0x70; 32];
    const SECRET: [u8; 32] = [0xa5; 32];

    /// What `selection` dials as node 0 of a topic of nodes `0..members`,
    /// as the numbers of the dialled nodes.
    fn dialled(
        selection: &Selection,
        profile: Profile,
        index: u64,
        randomness: &[u8; 32],
        members: u16,
    ) -> BTreeSet<u16> {
        let topic = TopicId::from_id(TOPIC);
        let subs = BTreeSet::from([topic.clone()]);
        let cands = cip_members(&topic, members);
        let self_id = cip_peer(0);
        let epoch = cip_epoch(index, randomness);
        let view = view_under(profile, epoch, &self_id, &subs, &cands);
        let links = selection.expected_links(&view);
        (1..members)
            .filter(|n| links.contains(&(cip_peer(*n), topic.clone())))
            .collect()
    }

    // The experiments build their selections through the count builders.
    // Those set the fixed rules, also over a rule set before, and a new
    // selection starts at the fixed rules with no count.
    #[test]
    fn the_count_builders_set_the_fixed_rules() {
        let fresh = Selection::new(peer("self"), [1; 32]);
        assert_eq!(fresh.bucket_rule, BucketRule::Fixed(None));
        assert_eq!(fresh.pick_rule, PickRule::Fixed(None));

        let built = fresh
            .with_bucket_rule(BucketRule::CipTable2)
            .with_pick_rule(PickRule::CipSmallTopic { k: 3 })
            .with_bucket_count(Some(7))
            .with_pick_count(Some(2));
        assert_eq!(built.bucket_rule, BucketRule::Fixed(Some(7)));
        assert_eq!(built.pick_rule, PickRule::Fixed(Some(2)));

        let cleared = built.with_bucket_count(None).with_pick_count(None);
        assert_eq!(cleared.bucket_rule, BucketRule::Fixed(None));
        assert_eq!(cleared.pick_rule, PickRule::Fixed(None));
    }

    // A rule is resolved for each topic by that topic's population: one
    // selection on two topics picks every peer of the small one and the
    // configured count on the other.
    #[test]
    fn the_rules_are_resolved_for_each_topic_by_its_population() {
        let small = TopicId::from_id([0x71; 32]);
        let large = TopicId::from_id([0x72; 32]);
        let subs = BTreeSet::from([small.clone(), large.clone()]);
        let mut cands = cip_members(&small, 5);
        cands.extend(cip_members(&large, 30));
        let self_id = cip_peer(0);
        let view = view_under(cip_profile(), cip_epoch(3, &ETA), &self_id, &subs, &cands);
        let selection = Selection::new(cip_peer(0), SECRET)
            .with_symmetric(true)
            .with_bucket_rule(BucketRule::CipTable2)
            .with_pick_rule(PickRule::CipSmallTopic { k: 3 });

        let links = selection.expected_links(&view);
        let on = |topic: &TopicId| links.iter().filter(|(_, t)| t == topic).count();
        assert_eq!(on(&small), 4);
        assert_eq!(on(&large), 3);
    }

    // The pick rule is looked up by the topic's population, as the bucket
    // rule is, and not by the number of peers the gate leaves. Of the 59
    // peers of a topic of 60 the gate at 8 buckets leaves node 0 no more
    // than ten, which is how many a node picks in full on a small topic.
    // The topic is not small, so the node picks its configured count among
    // them.
    #[test]
    fn the_pick_rule_reads_the_population_and_not_the_gate_survivors() {
        const MEMBERS: u16 = 60;
        const BUCKETS: usize = 8;
        const K: usize = 3;
        let survivors: BTreeSet<u16> = (1..MEMBERS)
            .filter(|n| cip::gate::holds(&ETA, &TOPIC, &cip_key(0), &cip_key(*n), BUCKETS as u64))
            .collect();
        assert!(
            survivors.len() > K && survivors.len() <= 10,
            "fixture: {} survivors",
            survivors.len(),
        );

        let selection = Selection::new(cip_peer(0), SECRET)
            .with_symmetric(true)
            .with_bucket_count(Some(BUCKETS))
            .with_pick_rule(PickRule::CipSmallTopic { k: K });
        let picks = dialled(&selection, cip_profile(), 3, &ETA, MEMBERS);
        assert_eq!(picks.len(), K);
        assert!(picks.is_subset(&survivors));
    }

    // The seed of the CIP profile's draw, field by field:
    // LP(tag) ‖ LP(secret) ‖ LP(own key) ‖ epoch index, big-endian ‖ LP(T).
    #[test]
    fn the_cip_draw_seed_is_the_hash_of_the_written_out_preimage() {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&[0, 0, 0, 24]);
        preimage.extend_from_slice(b"pubsub-node/selection/v1");
        preimage.extend_from_slice(&[0, 0, 0, 32]);
        preimage.extend_from_slice(&SECRET);
        preimage.extend_from_slice(&[0, 0, 0, 32]);
        preimage.extend_from_slice(&cip_key(1));
        preimage.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        preimage.extend_from_slice(&[0, 0, 0, 32]);
        preimage.extend_from_slice(&TOPIC);
        assert_eq!(preimage.len(), 144);
        let expected: [u8; 32] = Sha256::digest(&preimage).into();

        let selection = Selection::new(cip_peer(1), SECRET);
        let seed = selection
            .cip_topic_seed(
                EpochIndex::new(0x0102_0304_0506_0708),
                &TopicId::from_id(TOPIC),
            )
            .expect("an identifier and a 32-byte key");
        assert_eq!(seed, expected);
        // The same value, computed outside this crate.
        assert_eq!(
            hex::encode(seed),
            "f817cfd283133f37e68eb43fdb64b406ba9532c82c3483b4075e5838896af9db",
        );
    }

    // Where a catch-up round begins among the node's peers, field by
    // field: LP(tag) ‖ LP(secret) ‖ LP(T) ‖ epoch index ‖ round, the two
    // numbers big-endian. The number is the first eight bytes of the hash,
    // big-endian.
    #[test]
    fn the_catch_up_offset_is_read_off_the_hash_of_the_written_out_preimage() {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&[0, 0, 0, 29]);
        preimage.extend_from_slice(b"pubsub-node/catchup-offset/v1");
        preimage.extend_from_slice(&[0, 0, 0, 32]);
        preimage.extend_from_slice(&SECRET);
        preimage.extend_from_slice(&[0, 0, 0, 32]);
        preimage.extend_from_slice(&TOPIC);
        preimage.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        preimage.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(preimage.len(), 121);
        let digest: [u8; 32] = Sha256::digest(&preimage).into();
        let mut first = [0_u8; 8];
        first.copy_from_slice(&digest[..8]);

        let selection = Selection::new(cip_peer(1), SECRET);
        let offset = selection.catch_up_offset(
            &TopicId::from_id(TOPIC),
            EpochIndex::new(0x0102_0304_0506_0708),
            9,
        );
        assert_eq!(offset, Some(u64::from_be_bytes(first)));
        // The same value, computed outside this crate.
        assert_eq!(offset, Some(0xd8f7_68bc_bb01_cc7c));
        // The node's own key is no part of it: the secret is the node's.
        assert_eq!(
            Selection::new(cip_peer(2), SECRET).catch_up_offset(
                &TopicId::from_id(TOPIC),
                EpochIndex::new(0x0102_0304_0506_0708),
                9,
            ),
            offset
        );
    }

    // A topic that is a name has no offset, and a policy that holds no
    // secret has none for any topic: its node begins at its first peer.
    #[test]
    fn there_is_no_catch_up_offset_without_an_identifier_or_a_secret() {
        struct NoSecret;
        impl ConnectionStrategy for NoSecret {
            fn expected_links(
                &self,
                _view: &crate::strategies::view::NodeView<'_>,
            ) -> BTreeSet<(PeerId, TopicId)> {
                BTreeSet::new()
            }
        }
        let index = EpochIndex::new(3);
        let name: TopicId = "t".repeat(32).parse().expect("a name");
        assert_eq!(
            Selection::new(cip_peer(1), SECRET).catch_up_offset(&name, index, 0),
            None
        );
        assert_eq!(
            NoSecret.catch_up_offset(&TopicId::from_id(TOPIC), index, 0),
            None
        );
    }

    // No CIP form, no seed: a topic that is a name (one of 32 bytes among
    // them) and a node whose key is not a 32-byte key.
    #[test]
    fn the_cip_draw_has_no_seed_without_a_cip_form() {
        let index = EpochIndex::new(3);
        let keyed = Selection::new(cip_peer(1), SECRET);
        let name_of_32_bytes: TopicId = "t".repeat(32).parse().expect("a name");
        assert_eq!(name_of_32_bytes.as_bytes().len(), 32);
        assert_eq!(keyed.cip_topic_seed(index, &name_of_32_bytes), None);
        let short_name: TopicId = "t1".parse().expect("a name");
        assert_eq!(keyed.cip_topic_seed(index, &short_name), None);

        let topic = TopicId::from_id(TOPIC);
        assert_eq!(
            Selection::new(peer("self"), SECRET).cip_topic_seed(index, &topic),
            None
        );
        let short_key = PeerId::new(PublicKey::new(vec![0xc0; 31]));
        assert_eq!(
            Selection::new(short_key, SECRET).cip_topic_seed(index, &topic),
            None
        );
    }

    // Where the CIP profile has no draw the node picks nobody, even with no
    // gate to refuse the candidates first; the prototype profile draws on
    // the same view.
    #[test]
    fn a_pick_without_a_cip_draw_dials_nobody() {
        let topic: TopicId = "t".repeat(32).parse().expect("a name");
        let subs = BTreeSet::from([topic.clone()]);
        let cands = BTreeMap::from([(
            topic.clone(),
            Arc::new((0..20).map(cip_peer).collect::<BTreeSet<_>>()),
        )]);
        let self_id = cip_peer(0);
        let selection = Selection::new(cip_peer(0), SECRET).with_pick_count(Some(4));

        let cip = view_under(cip_profile(), cip_epoch(3, &ETA), &self_id, &subs, &cands);
        assert_eq!(selection.expected_links(&cip), BTreeSet::new());
        let prototype = view_under(
            Profile::Prototype,
            cip_epoch(3, &ETA),
            &self_id,
            &subs,
            &cands,
        );
        assert_eq!(selection.expected_links(&prototype).len(), 4);
    }

    // The CIP profile's picks are the node's own. On a topic with no gate
    // (30 members) they are the same at every heartbeat of an epoch and
    // under any epoch randomness, they change with the epoch's index, and
    // they change with the secret.
    #[test]
    fn the_cip_picks_follow_the_secret_and_the_epoch_index_and_not_the_randomness() {
        let selection = |secret: [u8; 32]| {
            Selection::new(cip_peer(0), secret)
                .with_symmetric(true)
                .with_bucket_rule(BucketRule::CipTable2)
                .with_pick_rule(PickRule::CipSmallTopic { k: 5 })
        };
        let picks = dialled(&selection(SECRET), cip_profile(), 3, &ETA, 30);
        assert_eq!(picks.len(), 5);

        // The same again, and for another instance built from the same
        // secret: a restarted node dials the peers it dialled before.
        assert_eq!(
            dialled(&selection(SECRET), cip_profile(), 3, &ETA, 30),
            picks
        );
        // Another epoch randomness: the same picks.
        assert_eq!(
            dialled(&selection(SECRET), cip_profile(), 3, &[0x11; 32], 30),
            picks,
        );
        // Another epoch index: other picks.
        assert_ne!(
            dialled(&selection(SECRET), cip_profile(), 4, &ETA, 30),
            picks
        );
        // Another secret: other picks.
        assert_ne!(
            dialled(&selection([0xa6; 32]), cip_profile(), 3, &ETA, 30),
            picks,
        );
    }

    // The two profiles draw differently from one seed over one view: the
    // prototype's draw is the per-seam derivation over the randomness.
    #[test]
    fn the_draw_follows_the_profile() {
        let selection = Selection::new(cip_peer(0), SECRET).with_pick_count(Some(5));
        let under_cip = dialled(&selection, cip_profile(), 3, &ETA, 30);
        let under_prototype = dialled(&selection, Profile::Prototype, 3, &ETA, 30);
        assert_eq!(under_cip.len(), 5);
        assert_eq!(under_prototype.len(), 5);
        assert_ne!(under_cip, under_prototype);
        // The prototype's draw reads the randomness; the CIP's does not.
        assert_ne!(
            dialled(&selection, Profile::Prototype, 3, &[0x11; 32], 30),
            under_prototype,
        );
    }

    proptest! {
        // Each of the four inputs of the CIP draw seed separates: two
        // tuples that differ in the secret, the node's key, the epoch index
        // or the topic have different seeds.
        #[test]
        fn the_cip_draw_seed_separates_its_inputs(
            secret in any::<[u8; 32]>(),
            key in any::<[u8; 32]>(),
            index in any::<u64>(),
            topic in any::<[u8; 32]>(),
            other_secret in any::<[u8; 32]>(),
            other_key in any::<[u8; 32]>(),
            other_index in any::<u64>(),
            other_topic in any::<[u8; 32]>(),
        ) {
            let id = |key: [u8; 32]| PeerId::new(PublicKey::new(key.to_vec()));
            let seed = |secret: [u8; 32], key: [u8; 32], index: u64, topic: [u8; 32]| {
                Selection::new(id(key), secret)
                    .cip_topic_seed(EpochIndex::new(index), &TopicId::from_id(topic))
                    .expect("an identifier and a 32-byte key")
            };
            let base = seed(secret, key, index, topic);
            prop_assert_eq!(seed(secret, key, index, topic), base);
            prop_assert_eq!(seed(other_secret, key, index, topic) == base, other_secret == secret);
            prop_assert_eq!(seed(secret, other_key, index, topic) == base, other_key == key);
            prop_assert_eq!(seed(secret, key, other_index, topic) == base, other_index == index);
            prop_assert_eq!(seed(secret, key, index, other_topic) == base, other_topic == topic);
        }

        // Each of the four inputs of the catch-up offset separates: the
        // secret, the topic, the epoch index and the round. Two numbers of
        // 64 bits that come from different inputs are taken to differ.
        #[test]
        fn the_catch_up_offset_separates_its_inputs(
            secret in any::<[u8; 32]>(),
            topic in any::<[u8; 32]>(),
            index in any::<u64>(),
            round in any::<u64>(),
            other_secret in any::<[u8; 32]>(),
            other_topic in any::<[u8; 32]>(),
            other_index in any::<u64>(),
            other_round in any::<u64>(),
        ) {
            let offset = |secret: [u8; 32], topic: [u8; 32], index: u64, round: u64| {
                Selection::new(cip_peer(0), secret)
                    .catch_up_offset(&TopicId::from_id(topic), EpochIndex::new(index), round)
                    .expect("an identifier")
            };
            let base = offset(secret, topic, index, round);
            prop_assert_eq!(offset(secret, topic, index, round), base);
            prop_assert_eq!(offset(other_secret, topic, index, round) == base, other_secret == secret);
            prop_assert_eq!(offset(secret, other_topic, index, round) == base, other_topic == topic);
            prop_assert_eq!(offset(secret, topic, other_index, round) == base, other_index == index);
            prop_assert_eq!(offset(secret, topic, index, other_round) == base, other_round == round);
        }
    }
}
