//! The unified inbound-acceptance policy: [`UnifiedAcceptance`] — gate
//! verification and the serving cap as two independent dimensions.
//!
//! Each dimension is held as a rule ([`BucketRule`], [`CapRule`]) and
//! resolved per topic against the topic's population. The count builders set
//! the fixed rules, which resolve to their value on every topic.

use super::{admit_prelude, Admission, ConnectionAcceptanceStrategy};
use crate::connection_state::LinkKind;
use crate::peer::PeerId;
use crate::strategies::edge::{edge_holds, EdgeDraw};
use crate::strategies::rules::{BucketRule, CapRule};
use crate::strategies::view::NodeView;
use crate::topic::TopicId;

/// The unified acceptance policy: one implementation whose two independent,
/// individually optional dimensions replace the four one-dimensional
/// baselines (which remain expressible as knob combinations).
///
/// - **Gate** (`gate: Option<B>`): verify the inbound request against the
///   seam's verifiable edge predicate at `B` — the same bucket count the
///   dialers use (the agreement condition verifiability rests on). A
///   predicate failure is a **silent** [`Admission::RejectIllegitimate`].
///   `None` skips verification entirely — either the seam is ungated (the
///   gate is vacuous) or the operator opted out of verification (the
///   trusting-acceptors comparison arm); both resolve to `None` at
///   construction, never as a runtime branch.
/// - **Cap** (`accept_cap: Option<C>`): bound **admissions** at `C`, refusing
///   over-budget requests with [`Admission::RejectOverCapacity`] (an explicit
///   `Rejected` reply — the dialer cleans up its pending entry). On a
///   directional instance the admitted set is exactly the kind-scoped link
///   scan, so the scan is the count; on a **symmetric** instance the mirrored
///   link set counts both roles, so the cap reads the per-epoch
///   admitted-count instead (ADR 0042): the node's own picks never spend it
///   and crossings are exempt at the handler, so `C` bounds precisely the
///   edges other peers chose. `None` is unbounded; `0` admits no one: every
///   fresh link is refused with the explicit rejection.
///
/// The decision order is prelude (membership, then the idempotent
/// already-held re-Accept) → gate → cap, so a predicate-failing request is
/// never reported as over-capacity and a re-dialed held link is re-affirmed
/// ahead of both dimensions.
///
/// The four pre-017 acceptance baselines are knob combinations:
///
/// | previous baseline | gate | cap |
/// |---|---|---|
/// | membership only (accept-from-all) | `None` | `None` |
/// | capped (bounded) | `None` | `Some(C)` |
/// | verifying (hash-gated) | `Some(B)` | `None` |
/// | verifying + capped (hash-gated-bounded) | `Some(B)` | `Some(C)` |
// 017-FR-010, 017-FR-011, 017-FR-013; research R1; data-model decision order.
pub struct UnifiedAcceptance {
    self_id: PeerId,
    kind: LinkKind,
    symmetric: bool,
    symmetric_ordered: bool,
    gate: BucketRule,
    accept_cap: CapRule,
}

impl UnifiedAcceptance {
    /// Build the policy at the plane origin — no gate verification, no cap:
    /// every membership-valid request is accepted (the accept-from-all
    /// point).
    #[must_use]
    pub fn new(self_id: PeerId) -> Self {
        Self {
            self_id,
            kind: LinkKind::Relay,
            symmetric: false,
            symmetric_ordered: false,
            gate: BucketRule::Fixed(None),
            accept_cap: CapRule::Fixed(None),
        }
    }

    /// Configure the bucket count the gate verifies at. Feed the seam's
    /// bucket count so acceptors verify exactly the `B` the dialers use;
    /// `None` (the constructor default) admits without predicate
    /// verification — the edge maps the verification opt-out here, so the
    /// opt-out is a construction-time resolution.
    ///
    /// This is [`with_bucket_rule`](Self::with_bucket_rule) with the fixed
    /// rule: the same count on every topic.
    #[must_use]
    pub fn with_gate(self, gate: Option<usize>) -> Self {
        self.with_bucket_rule(BucketRule::Fixed(gate))
    }

    /// Configure how the bucket count the gate verifies at is found for
    /// each topic: a fixed count, or the CIP's table looked up by the
    /// topic's population. It must be the rule the dialers select by.
    #[must_use]
    pub fn with_bucket_rule(mut self, rule: BucketRule) -> Self {
        self.gate = rule;
        self
    }

    /// Configure the absolute per-topic admissions bound for the instance's
    /// link kind. `None` (the constructor default) is unbounded; `Some(0)`
    /// refuses every fresh link with the explicit over-capacity rejection.
    ///
    /// This is [`with_cap_rule`](Self::with_cap_rule) with the fixed rule:
    /// the same bound on every topic.
    #[must_use]
    pub fn with_accept_cap(self, accept_cap: Option<usize>) -> Self {
        self.with_cap_rule(CapRule::Fixed(accept_cap))
    }

    /// Configure how the admissions bound is found for each topic: a fixed
    /// bound, or the CIP's configured budget raised to the number of the
    /// node's peers where the gate is off.
    #[must_use]
    pub fn with_cap_rule(mut self, rule: CapRule) -> Self {
        self.accept_cap = rule;
        self
    }

    /// Re-target the instance at a link kind (`Relay` is the constructor
    /// default): the kind selects the hash domain the gate verifies under
    /// and which accepted-link class the cap counts (capacities are
    /// disjoint per kind).
    #[must_use]
    pub fn for_kind(mut self, kind: LinkKind) -> Self {
        self.kind = kind;
        self
    }

    /// Verify inbound requests against the **symmetric** edge predicate,
    /// and bound the cap against the per-epoch admitted-count instead of
    /// the (both-role) link scan (ADR 0042): both relay seams must switch
    /// together (one flag drives the dial side, the acceptance side, and
    /// the handshake vocabulary). Applies to relay instances; the publisher
    /// seam stays directional and never sets this.
    #[must_use]
    pub fn with_symmetric(mut self, symmetric: bool) -> Self {
        self.symmetric = symmetric;
        self
    }

    /// Verify a symmetric instance's inbound requests against the
    /// **ordered** comparison predicate (ADR 0043) — the dialer's own
    /// directional draw, `emitter → self`, under the dedicated ordered
    /// domain. Legal only together with the symmetric switch; the cap
    /// semantics (the admissions budget) are unchanged. Selected by the
    /// experiments configuration, never an operator option.
    #[must_use]
    pub fn with_symmetric_ordered(mut self, ordered: bool) -> Self {
        self.symmetric_ordered = ordered;
        self
    }
}

impl ConnectionAcceptanceStrategy for UnifiedAcceptance {
    fn built_for(&self) -> Option<&PeerId> {
        Some(&self.self_id)
    }

    fn admit(&self, emitter: &PeerId, topic: &TopicId, view: &NodeView<'_>) -> Admission {
        // Membership, then the idempotent already-held re-Accept — the
        // shared prelude every refusing policy runs first (see
        // `acceptance::admit_prelude` for the half-open-link rationale).
        let accepted_on_topic = match admit_prelude(self.kind, emitter, topic, view) {
            Ok(count) => count,
            Err(decision) => return decision,
        };
        // Both dimensions are resolved for this topic. A fixed rule is its
        // value; a CIP rule is looked up by the topic's population.
        let population = view.population(topic);
        // Gate: verify against the same edge predicate and bucket count the
        // dialer used (the agreement condition — one per-seam value feeds
        // both sides at construction). The emitter is the requester, this
        // node the candidate. `None` means no verification: the seam is
        // ungated, or the operator opted out at the edge.
        if let Some(buckets) = self.gate.resolve(population) {
            // Under the ordered comparison arm (ADR 0043) this verifies the
            // DIALER's directional draw, emitter → self.
            let draw = EdgeDraw::select(self.kind, self.symmetric, self.symmetric_ordered);
            let valid = edge_holds(
                view.profile,
                draw,
                &view.epoch,
                topic,
                emitter,
                &self.self_id,
                buckets,
            );
            if !valid {
                return Admission::RejectIllegitimate;
            }
        }
        // Cap: the fed absolute admissions bound; 0 refuses every fresh link
        // (017-FR-013 — the explicit rejection, never a silent drop). A
        // symmetric instance bounds the per-epoch admitted-count — never the
        // link scan, which counts both roles of every mirrored edge
        // (ADR 0042); a directional instance's scan IS its admitted set.
        if let Some(cap) = self.accept_cap.resolve(population) {
            let spent = if self.symmetric {
                view.admitted_count(self.kind, topic)
            } else {
                accepted_on_topic
            };
            if spent >= cap {
                return Admission::RejectOverCapacity;
            }
        }
        Admission::Accept
    }

    /// A symmetric instance reads the per-epoch admitted count (ADR 0042);
    /// a directional one scans the links it holds.
    fn counts_admissions_as_granted(&self) -> bool {
        self.symmetric
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::UnifiedAcceptance;
    use crate::connection_state::LinkKind;
    use crate::strategies::acceptance::{Admission, ConnectionAcceptanceStrategy};
    use crate::strategies::edge::{
        is_valid_edge, is_valid_edge_publisher, is_valid_edge_sym, is_valid_edge_sym_ordered,
    };
    use crate::strategies::test_support::{
        candidates, downstream, links_of, no_admissions, no_links, peer, subscriptions, topic,
        view, view_with_admitted, view_with_upstream,
    };

    /// The first generated candidate name satisfying `predicate` — the
    /// robust-to-the-exact-hash search the acceptance suites use instead of
    /// betting on a handful of names.
    fn find_candidate(predicate: impl Fn(&str) -> bool) -> String {
        (0..10_000)
            .map(|i| format!("cand-{i}"))
            .find(|n| predicate(n))
            .expect("some generated candidate satisfies the predicate")
    }

    // The prelude runs first: a request that is not membership-valid is a
    // silent RejectMembership regardless of the knobs.
    #[test]
    fn membership_invalid_is_rejected() {
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t2", &["a"])]);
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_gate(Some(2))
            .with_accept_cap(Some(4));
        let got = policy.admit(&peer("a"), &topic("t2"), &view(&subs, &cands, no_links()));
        assert_eq!(got, Admission::RejectMembership);
    }

    // 017-FR-010: the (no gate, no cap) point is the accept-from-all
    // baseline — every membership-valid request is accepted, unbounded.
    #[test]
    fn ungated_uncapped_admits_every_member() {
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &["a"])]);
        let policy = UnifiedAcceptance::new(peer("self"));
        // Unbounded: a well-served topic still accepts.
        let held = downstream(&[("w", "t1"), ("x", "t1"), ("y", "t1"), ("z", "t1")]);
        assert_eq!(
            policy.admit(&peer("a"), &topic("t1"), &view(&subs, &cands, &held)),
            Admission::Accept,
        );
    }

    // 017-FR-011: gate present — a membership-valid request whose edge
    // predicate fails at B is a silent RejectIllegitimate.
    #[test]
    fn gate_rejects_predicate_failing_requests() {
        let t = topic("t1");
        let failing = find_candidate(|n| !is_valid_edge(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[failing.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let policy = UnifiedAcceptance::new(peer("self")).with_gate(Some(2));
        assert_eq!(
            policy.admit(&peer(&failing), &t, &view(&subs, &cands, no_links())),
            Admission::RejectIllegitimate,
        );
    }

    // 017-FR-011: gate present — a predicate-passing request is accepted.
    #[test]
    fn gate_admits_predicate_passing_requests() {
        let t = topic("t1");
        let passing = find_candidate(|n| is_valid_edge(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[passing.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let policy = UnifiedAcceptance::new(peer("self")).with_gate(Some(2));
        assert_eq!(
            policy.admit(&peer(&passing), &t, &view(&subs, &cands, no_links())),
            Admission::Accept,
        );
    }

    // 017-FR-011: gate None admits predicate-failing requests — the
    // trusting-acceptors arm (gated dialers, non-verifying acceptors) is a
    // construction-time resolution.
    #[test]
    fn gate_none_admits_predicate_failing_requests() {
        let t = topic("t1");
        let failing = find_candidate(|n| !is_valid_edge(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[failing.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let policy = UnifiedAcceptance::new(peer("self"));
        assert_eq!(
            policy.admit(&peer(&failing), &t, &view(&subs, &cands, no_links())),
            Admission::Accept,
        );
    }

    // 017-FR-010: cap present — Accept below the cap, RejectOverCapacity at
    // it (the explicit-rejection dimension, independent of the gate).
    #[test]
    fn cap_bounds_admission() {
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &["a"])]);
        let policy = UnifiedAcceptance::new(peer("self")).with_accept_cap(Some(4));

        let below = downstream(&[("x", "t1"), ("y", "t1"), ("z", "t1")]);
        assert_eq!(
            policy.admit(&peer("a"), &topic("t1"), &view(&subs, &cands, &below)),
            Admission::Accept,
        );

        let at = downstream(&[("w", "t1"), ("x", "t1"), ("y", "t1"), ("z", "t1")]);
        assert_eq!(
            policy.admit(&peer("a"), &topic("t1"), &view(&subs, &cands, &at)),
            Admission::RejectOverCapacity,
        );
    }

    // 017-FR-013: an accept cap of 0 refuses every new link with the
    // explicit over-capacity rejection (the deliberate change from the
    // deleted off-switch's silent drop — the dialer cleans up its pending
    // entry on the resulting Rejected).
    #[test]
    fn cap_zero_refuses_every_new_link() {
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &["a"])]);
        let policy = UnifiedAcceptance::new(peer("self")).with_accept_cap(Some(0));
        assert_eq!(
            policy.admit(&peer("a"), &topic("t1"), &view(&subs, &cands, no_links())),
            Admission::RejectOverCapacity,
        );
    }

    // The prelude's idempotent re-Accept fires ahead of both dimensions: a
    // re-dial of an already-held link is re-affirmed even at cap 0, so a
    // lost/late Accepted repairs the link instead of stranding it half-open.
    #[test]
    fn already_held_link_reaccepts_ahead_of_gate_and_cap() {
        let t = topic("t1");
        // No dependence on the predicate: the short-circuit fires first.
        let failing = find_candidate(|n| !is_valid_edge(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[failing.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let held = downstream(&[(failing.as_str(), "t1")]);
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_gate(Some(2))
            .with_accept_cap(Some(0));
        assert_eq!(
            policy.admit(&peer(&failing), &t, &view(&subs, &cands, &held)),
            Admission::Accept,
        );
    }

    // Data-model decision order: the gate fires before the cap — a
    // predicate-failing request on a full topic reads RejectIllegitimate,
    // never RejectOverCapacity.
    #[test]
    fn gate_fires_before_the_cap() {
        let t = topic("t1");
        let failing = find_candidate(|n| !is_valid_edge(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[failing.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_gate(Some(2))
            .with_accept_cap(Some(0));
        assert_eq!(
            policy.admit(&peer(&failing), &t, &view(&subs, &cands, no_links())),
            Admission::RejectIllegitimate,
        );
    }

    // 017-FR-010 (both dimensions): a predicate-passing request on a full
    // topic is refused over capacity — the gated+capped compound behaviour.
    #[test]
    fn gated_and_capped_composes() {
        let t = topic("t1");
        let passing = find_candidate(|n| is_valid_edge(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[passing.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_gate(Some(2))
            .with_accept_cap(Some(1));
        let held = downstream(&[("x", "t1")]);
        assert_eq!(
            policy.admit(&peer(&passing), &t, &view(&subs, &cands, &held)),
            Admission::RejectOverCapacity,
        );
        assert_eq!(
            policy.admit(&peer(&passing), &t, &view(&subs, &cands, no_links())),
            Admission::Accept,
        );
    }

    // The per-kind capacity scan is disjoint: a publisher instance counts
    // accepted publisher upstreams and ignores relay downstream entries.
    #[test]
    fn publisher_instances_count_publisher_upstreams_only() {
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &["a", "p", "q"])]);
        let policy = UnifiedAcceptance::new(peer("self"))
            .for_kind(LinkKind::Publisher)
            .with_accept_cap(Some(2));

        // Two accepted publisher upstreams: at cap for the publisher class.
        let up = links_of(&[("p", "t1"), ("q", "t1")], LinkKind::Publisher);
        // A crowded relay downstream must not count against it.
        let down = downstream(&[("w", "t1"), ("x", "t1"), ("y", "t1")]);
        assert_eq!(
            policy.admit(
                &peer("a"),
                &topic("t1"),
                &view_with_upstream(&subs, &cands, &up, &down),
            ),
            Admission::RejectOverCapacity,
        );

        // One publisher upstream: below cap, the relay entries still ignored.
        let up_one = links_of(&[("p", "t1")], LinkKind::Publisher);
        assert_eq!(
            policy.admit(
                &peer("a"),
                &topic("t1"),
                &view_with_upstream(&subs, &cands, &up_one, &down),
            ),
            Admission::Accept,
        );
    }

    // A publisher-kind gate verifies under the publisher hash domain, not
    // the relay one: a request passing the relay predicate but failing the
    // publisher predicate at the same B is rejected by a publisher instance.
    #[test]
    fn publisher_instances_verify_under_the_publisher_domain() {
        let t = topic("t1");
        let name = find_candidate(|n| {
            is_valid_edge(0, &t, &peer(n), &peer("self"), 2)
                && !is_valid_edge_publisher(0, &t, &peer(n), &peer("self"), 2)
        });
        let cands = candidates(&[("t1", &[name.as_str()])]);
        let subs = subscriptions(&["t1"]);
        let empty = BTreeMap::new();
        let policy = UnifiedAcceptance::new(peer("self"))
            .for_kind(LinkKind::Publisher)
            .with_gate(Some(2));
        assert_eq!(
            policy.admit(
                &peer(&name),
                &t,
                &view_with_upstream(&subs, &cands, &empty, no_links()),
            ),
            Admission::RejectIllegitimate,
        );
    }

    // ADR 0042: a symmetric instance's cap bounds the per-epoch admissions
    // count, never the link scan — mirrored symmetric state counts both
    // roles of every edge, and the node's own picks are not admissions. A
    // crowded downstream with no budget spent admits; an empty downstream
    // with the budget spent refuses.
    #[test]
    fn symmetric_cap_reads_the_admissions_budget_not_the_scan() {
        let subs = subscriptions(&["t1"]);
        let cands = candidates(&[("t1", &["a"])]);
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_symmetric(true)
            .with_accept_cap(Some(2));

        // Five held links (own picks and their mirrors under symmetric),
        // zero admissions spent: the scan would refuse, the budget admits.
        let held = downstream(&[
            ("v", "t1"),
            ("w", "t1"),
            ("x", "t1"),
            ("y", "t1"),
            ("z", "t1"),
        ]);
        assert_eq!(
            policy.admit(
                &peer("a"),
                &topic("t1"),
                &view_with_admitted(&subs, &cands, &held, no_admissions()),
            ),
            Admission::Accept,
        );

        // No links held, budget spent: the scan would admit, the budget
        // refuses.
        let spent = BTreeMap::from([((topic("t1"), LinkKind::Relay), 2usize)]);
        assert_eq!(
            policy.admit(
                &peer("a"),
                &topic("t1"),
                &view_with_admitted(&subs, &cands, no_links(), &spent),
            ),
            Admission::RejectOverCapacity,
        );

        // What each instance counts is what it says it counts.
        assert!(policy.counts_admissions_as_granted());

        // A directional instance at the same knobs keeps the scan.
        let directional = UnifiedAcceptance::new(peer("self")).with_accept_cap(Some(2));
        assert!(!directional.counts_admissions_as_granted());
        assert_eq!(
            directional.admit(
                &peer("a"),
                &topic("t1"),
                &view_with_admitted(&subs, &cands, &held, no_admissions()),
            ),
            Admission::RejectOverCapacity,
        );
    }

    // ADR 0043: an ordered symmetric instance verifies the DIALER's
    // directional draw (emitter → self) under the ordered domain — a
    // request passing the pair draw but failing the ordered one is
    // rejected, and vice versa.
    #[test]
    fn ordered_instances_verify_the_dialers_direction() {
        let t = topic("t1");
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_gate(Some(2))
            .with_symmetric(true)
            .with_symmetric_ordered(true);

        let ordered_fails_pair_passes = find_candidate(|n| {
            !is_valid_edge_sym_ordered(0, &t, &peer(n), &peer("self"), 2)
                && is_valid_edge_sym(0, &t, &peer(n), &peer("self"), 2)
        });
        let cands = candidates(&[("t1", &[ordered_fails_pair_passes.as_str()])]);
        let subs = subscriptions(&["t1"]);
        assert_eq!(
            policy.admit(
                &peer(&ordered_fails_pair_passes),
                &t,
                &view(&subs, &cands, no_links()),
            ),
            Admission::RejectIllegitimate,
        );

        let ordered_passes =
            find_candidate(|n| is_valid_edge_sym_ordered(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[ordered_passes.as_str()])]);
        assert_eq!(
            policy.admit(&peer(&ordered_passes), &t, &view(&subs, &cands, no_links())),
            Admission::Accept,
        );
    }

    // 017-FR-004/FR-011: a symmetric instance verifies the unordered-pair
    // predicate — a request failing the symmetric draw is rejected even
    // where the directional predicate would admit it, and vice versa.
    #[test]
    fn symmetric_instances_verify_the_unordered_pair_predicate() {
        let t = topic("t1");
        let policy = UnifiedAcceptance::new(peer("self"))
            .with_gate(Some(2))
            .with_symmetric(true);

        let sym_fails_dir_passes = find_candidate(|n| {
            !is_valid_edge_sym(0, &t, &peer(n), &peer("self"), 2)
                && is_valid_edge(0, &t, &peer(n), &peer("self"), 2)
        });
        let cands = candidates(&[("t1", &[sym_fails_dir_passes.as_str()])]);
        let subs = subscriptions(&["t1"]);
        assert_eq!(
            policy.admit(
                &peer(&sym_fails_dir_passes),
                &t,
                &view(&subs, &cands, no_links()),
            ),
            Admission::RejectIllegitimate,
        );

        let sym_passes = find_candidate(|n| is_valid_edge_sym(0, &t, &peer(n), &peer("self"), 2));
        let cands = candidates(&[("t1", &[sym_passes.as_str()])]);
        assert_eq!(
            policy.admit(&peer(&sym_passes), &t, &view(&subs, &cands, no_links())),
            Admission::Accept,
        );
    }
}

/// The gate of a view that is not in the prototype profile: the acceptance
/// verifies whatever gate the view's profile has, through the one entry
/// point the selection dials by.
#[cfg(test)]
mod profile_gate {
    use std::collections::BTreeSet;

    use super::UnifiedAcceptance;
    use crate::cip;
    use crate::connection_state::LinkKind;
    use crate::profile::Profile;
    use crate::strategies::acceptance::{Admission, ConnectionAcceptanceStrategy};
    use crate::strategies::test_support::{
        cip_epoch, cip_key as key, cip_members, cip_peer as id, cip_profile as cip, view_under,
    };
    use crate::topic::TopicId;

    const ETA: [u8; 32] = [0x5e; 32];
    const TOPIC: [u8; 32] = [0x70; 32];
    const MEMBERS: u16 = 200;

    /// What `policy`, as node 0 of a topic of nodes `0..MEMBERS`, answers a
    /// request from each other node, under `profile`.
    fn answers(policy: &UnifiedAcceptance, profile: Profile) -> Vec<Admission> {
        let topic = TopicId::from_id(TOPIC);
        let subs = BTreeSet::from([topic.clone()]);
        let cands = cip_members(&topic, MEMBERS);
        let self_id = id(0);
        let view = view_under(profile, cip_epoch(3, &ETA), &self_id, &subs, &cands);
        (1..MEMBERS)
            .map(|n| policy.admit(&id(n), &topic, &view))
            .collect()
    }

    // Under the CIP profile a symmetric acceptance admits a request exactly
    // when the CIP's gate admits the pair at its bucket count, and refuses
    // the others silently.
    #[test]
    fn a_symmetric_acceptance_verifies_the_cip_gate() {
        for buckets in [2usize, 4, 8] {
            let policy = UnifiedAcceptance::new(id(0))
                .with_symmetric(true)
                .with_gate(Some(buckets));
            let expected: Vec<Admission> = (1..MEMBERS)
                .map(|n| {
                    if cip::gate::holds(&ETA, &TOPIC, &key(n), &key(0), buckets as u64) {
                        Admission::Accept
                    } else {
                        Admission::RejectIllegitimate
                    }
                })
                .collect();
            assert!(expected.contains(&Admission::Accept), "fixture");
            assert!(expected.contains(&Admission::RejectIllegitimate), "fixture");
            assert_eq!(answers(&policy, cip()), expected, "{buckets} buckets");
            // The prototype profile verifies another gate over the same view.
            assert_ne!(
                answers(&policy, Profile::Prototype),
                expected,
                "{buckets} buckets"
            );
        }
    }

    // The CIP has no directional gate: an acceptance that is not symmetric,
    // of either kind or of the ordered arm, finds no request legal under
    // the CIP profile once a bucket count asks the gate.
    #[test]
    fn an_acceptance_that_is_not_the_pair_draw_admits_nobody_under_the_cip_gate() {
        let directional = [
            UnifiedAcceptance::new(id(0)),
            UnifiedAcceptance::new(id(0)).for_kind(LinkKind::Publisher),
            UnifiedAcceptance::new(id(0))
                .with_symmetric(true)
                .with_symmetric_ordered(true),
        ];
        for policy in directional {
            let gated = policy.with_gate(Some(2));
            assert!(answers(&gated, cip())
                .iter()
                .all(|answer| *answer == Admission::RejectIllegitimate));
            assert!(answers(&gated, Profile::Prototype).contains(&Admission::Accept));
        }
    }
}

/// The two dimensions as rules.
#[cfg(test)]
mod rules {
    use std::collections::{BTreeMap, BTreeSet};

    use super::UnifiedAcceptance;
    use crate::cip;
    use crate::connection_state::LinkKind;
    use crate::strategies::acceptance::{Admission, ConnectionAcceptanceStrategy};
    use crate::strategies::rules::{BucketRule, CapRule};
    use crate::strategies::test_support::{
        cip_epoch, cip_key, cip_members, cip_peer, cip_profile, peer, view_under_with_admitted,
    };
    use crate::topic::TopicId;

    const ETA: [u8; 32] = [0x5e; 32];
    const TOPIC: [u8; 32] = [0x70; 32];

    /// What `policy`, as node 0 of a topic of nodes `0..members` with
    /// `admitted` admissions spent, answers a request from node `emitter`,
    /// under the CIP profile.
    fn answer(
        policy: &UnifiedAcceptance,
        members: u16,
        admitted: usize,
        emitter: u16,
    ) -> Admission {
        let topic = TopicId::from_id(TOPIC);
        let subs = BTreeSet::from([topic.clone()]);
        let cands = cip_members(&topic, members);
        let spent = BTreeMap::from([((topic.clone(), LinkKind::Relay), admitted)]);
        let self_id = cip_peer(0);
        let view = view_under_with_admitted(
            cip_profile(),
            cip_epoch(3, &ETA),
            &self_id,
            &subs,
            &cands,
            &spent,
        );
        policy.admit(&cip_peer(emitter), &topic, &view)
    }

    /// The acceptance side of the CIP profile with admission budget `c`.
    fn cip_acceptance(c: usize) -> UnifiedAcceptance {
        UnifiedAcceptance::new(cip_peer(0))
            .with_symmetric(true)
            .with_bucket_rule(BucketRule::CipTable2)
            .with_cap_rule(CapRule::CipSmallTopic { c })
    }

    /// The first node of `1..members` for which the CIP gate, at `buckets`,
    /// answers `holds` for the pair with node 0.
    fn first_peer(members: u16, buckets: u64, holds: bool) -> u16 {
        (1..members)
            .find(|n| cip::gate::holds(&ETA, &TOPIC, &cip_key(*n), &cip_key(0), buckets) == holds)
            .expect("the fixture has a peer on each side of the gate")
    }

    // The experiments build their acceptance through the count builders.
    // Those set the fixed rules, also over a rule set before, and a new
    // policy starts at the fixed rules with no count.
    #[test]
    fn the_count_builders_set_the_fixed_rules() {
        let fresh = UnifiedAcceptance::new(peer("self"));
        assert_eq!(fresh.gate, BucketRule::Fixed(None));
        assert_eq!(fresh.accept_cap, CapRule::Fixed(None));

        let built = fresh
            .with_bucket_rule(BucketRule::CipTable2)
            .with_cap_rule(CapRule::CipSmallTopic { c: 3 })
            .with_gate(Some(7))
            .with_accept_cap(Some(2));
        assert_eq!(built.gate, BucketRule::Fixed(Some(7)));
        assert_eq!(built.accept_cap, CapRule::Fixed(Some(2)));

        let cleared = built.with_gate(None).with_accept_cap(None);
        assert_eq!(cleared.gate, BucketRule::Fixed(None));
        assert_eq!(cleared.accept_cap, CapRule::Fixed(None));
    }

    // Up to 40 members the table gives one bucket: every member's request
    // passes the gate, and the budget is raised so that the node can serve
    // every one of its peers, whatever the configured budget.
    #[test]
    fn with_the_gate_off_the_budget_covers_every_peer() {
        // (members, configured budget, the budget that applies)
        let cases = [
            (2u16, 0usize, 1usize),
            (2, 2, 2),
            (11, 0, 10),
            (11, 2, 10),
            (12, 2, 11),
            (40, 0, 39),
            (40, 2, 39),
        ];
        for (members, c, budget) in cases {
            let policy = cip_acceptance(c);
            for emitter in 1..members {
                assert_eq!(
                    answer(&policy, members, budget - 1, emitter),
                    Admission::Accept,
                    "{members} members, budget {c}, emitter {emitter}",
                );
            }
            // The raised budget is still a budget.
            assert_eq!(
                answer(&policy, members, budget, 1),
                Admission::RejectOverCapacity,
                "{members} members, budget {c}",
            );
        }
        // A configured budget above the number of peers stands.
        let roomy = cip_acceptance(50);
        assert_eq!(answer(&roomy, 40, 49, 1), Admission::Accept);
        assert_eq!(answer(&roomy, 40, 50, 1), Admission::RejectOverCapacity);
    }

    // From 41 members on the table's gate is verified, at the table's
    // bucket count for the population, and the budget is the configured
    // one.
    #[test]
    fn with_the_gate_on_the_table_count_is_verified_and_the_budget_is_as_configured() {
        // (members, the bucket count of Table 2)
        for (members, buckets) in [(41u16, 2u64), (80, 2), (81, 4), (200, 8)] {
            let policy = cip_acceptance(2);
            let inside = first_peer(members, buckets, true);
            let outside = first_peer(members, buckets, false);
            assert_eq!(
                answer(&policy, members, 0, outside),
                Admission::RejectIllegitimate
            );
            assert_eq!(answer(&policy, members, 0, inside), Admission::Accept);
            assert_eq!(answer(&policy, members, 1, inside), Admission::Accept);
            assert_eq!(
                answer(&policy, members, 2, inside),
                Admission::RejectOverCapacity,
                "{members} members",
            );
            // Every member's answer is the gate's at that bucket count.
            for emitter in 1..members {
                let holds = cip::gate::holds(&ETA, &TOPIC, &cip_key(emitter), &cip_key(0), buckets);
                assert_eq!(
                    answer(&policy, members, 0, emitter) == Admission::Accept,
                    holds,
                    "{members} members, emitter {emitter}",
                );
            }
        }
        // A budget of zero is as configured where the gate is on.
        let none = cip_acceptance(0);
        assert_eq!(
            answer(&none, 41, 0, first_peer(41, 2, true)),
            Admission::RejectOverCapacity,
        );
    }
}
