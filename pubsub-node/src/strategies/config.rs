//! Selection-plane strategy construction (ADR 0028's principle — construction
//! and parameter validation live with the strategy, not scattered across the
//! edge — over the 017 knob surface).
//!
//! [`NodeStrategies::new`] builds the whole set from per-seam plane knobs
//! ([`SelectionParams`] / [`AcceptanceParams`]) — already-parsed values, no
//! `clap` in the core — in one fallible call: the relay pair always, the
//! publisher pair when its params are supplied. The first
//! [`StrategyConfigError`] surfaces to the edge, which maps it **once**.
//! (Fan-out stays injected separately; it is not built through this seam.)
//!
//! [`NodeStrategies::cip`] builds the set of the CIP profile from
//! [`CipStrategyParams`]: one link role, with the bucket count, the pick
//! count and the admission budget looked up per topic.

use std::fmt;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::connection_state::LinkKind;
use crate::message::push_len_prefixed;
use crate::peer::PeerId;
use crate::strategies::acceptance::{ConnectionAcceptanceStrategy, UnifiedAcceptance};
use crate::strategies::connection::{ConnectionStrategy, Selection};
use crate::strategies::rules::{BucketRule, CapRule, PickRule};

/// Expand an operator-supplied u64 sampling seed into the 32-byte
/// constructor seed [`SelectionParams::seed`] takes:
/// `SHA-256( lp("pubsub/selection-seed/v1") ‖ seed_le8 )` with `lp` the
/// crate's one length-prefix primitive.
///
/// A pure format expansion: self-identity and the epoch nonce are **not**
/// mixed here — they enter in the selection instance's per-topic draw
/// preimage, so the independence and re-randomisation properties live in
/// one place for every construction site (the experiments driver injects
/// its own per-participant 32-byte seeds and never calls this).
// 017-T025; research R8. The operator flag is a reproducibility knob, not
// secret material — the privacy posture is recorded with the seed
// derivation decision.
#[must_use]
pub fn selection_seed_bytes(seed: u64) -> [u8; 32] {
    let mut preimage = Vec::new();
    push_len_prefixed(&mut preimage, b"pubsub/selection-seed/v1");
    preimage.extend_from_slice(&seed.to_le_bytes());
    Sha256::digest(&preimage).into()
}

/// The error strategy construction raises when the configuration lacks or
/// mis-values a parameter.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StrategyConfigError {
    /// The named strategy requires a parameter that was not supplied.
    #[error("the '{strategy}' strategy requires {parameter}")]
    MissingParameter {
        /// The strategy that needs the parameter (its config name).
        strategy: &'static str,
        /// The missing parameter, in operator-facing terms.
        parameter: &'static str,
    },
    /// The named strategy was supplied a parameter it cannot use.
    #[error("the '{strategy}' strategy requires {parameter} to be {constraint}")]
    InvalidParameter {
        /// The strategy that rejects the value (its config name).
        strategy: &'static str,
        /// The offending parameter, in operator-facing terms.
        parameter: &'static str,
        /// The constraint the value violated, in operator-facing terms.
        constraint: &'static str,
    },
    /// The relay pair's two sides disagree on the symmetric switch.
    #[error("the relay selection and acceptance parameters must agree on the symmetric switch: one switch drives the dial gate, the verification predicate, and the handshake vocabulary together")]
    SymmetricMismatch,
    /// The relay pair's two sides disagree on the ordered-predicate switch.
    #[error("the relay selection and acceptance parameters must agree on the ordered-predicate switch: one switch drives the dial draw and its verification together")]
    OrderedMismatch,
    /// The ordered comparison predicate was requested without the symmetric
    /// switch.
    #[error("the ordered comparison predicate requires the symmetric switch: it is a variant of the symmetric-handshake gate")]
    OrderedRequiresSymmetric,
    /// Publisher parameters carried the symmetric switch.
    #[error("publisher parameters cannot be symmetric: publisher links are directional")]
    SymmetricPublisher,
}

/// The concrete strategy set handed to [`Node::new`](crate::Node::new), produced
/// by [`NodeStrategies::new`] (the selection-plane construction) or by
/// [`NodeStrategies::relay_only`] for
/// direct construction. Four link seams: the relay pair (required) and the
/// publisher pair (optional — `None` disables publisher links: no dials on the
/// selection side, inbound publisher requests dropped on the acceptance side).
/// Fan-out stays injected separately — it is not built through this seam.
pub struct NodeStrategies {
    /// The relay-link selection (dial/upstream) strategy.
    pub relay_connection: Arc<dyn ConnectionStrategy>,
    /// The relay-link acceptance (downstream) strategy.
    pub relay_acceptance: Arc<dyn ConnectionAcceptanceStrategy>,
    /// The publisher-link selection strategy (standing initiation dials).
    pub publisher_connection: Option<Arc<dyn ConnectionStrategy>>,
    /// The publisher-link acceptance strategy (inbound initiation links).
    pub publisher_acceptance: Option<Arc<dyn ConnectionAcceptanceStrategy>>,
    /// Whether relay links are established with the **symmetric**
    /// (bidirectional) handshake — M4 (ADR 0034): the dial pass speaks the
    /// symmetric vocabulary and one accept decision records each link in both
    /// directions on both ends. `false` (the default) on every directional
    /// model; inbound symmetric handshakes are then dropped outright.
    pub symmetric_edges: bool,
}

impl NodeStrategies {
    /// A relay-only strategy set from already-constructed instances — the M2
    /// baseline shape (publisher links disabled), and the concise form for
    /// tests that inject concrete strategies directly.
    #[must_use]
    pub fn relay_only(
        relay_connection: Arc<dyn ConnectionStrategy>,
        relay_acceptance: Arc<dyn ConnectionAcceptanceStrategy>,
    ) -> Self {
        Self {
            relay_connection,
            relay_acceptance,
            publisher_connection: None,
            publisher_acceptance: None,
            symmetric_edges: false,
        }
    }

    /// Switch the set to the symmetric (bidirectional) relay handshake — M4.
    /// Pair it with relay strategies drawing the symmetric predicate.
    #[must_use]
    pub fn with_symmetric_edges(mut self, symmetric: bool) -> Self {
        self.symmetric_edges = symmetric;
        self
    }
}

/// Already-parsed parameters for one seam's [`Selection`] instance: the
/// selection-plane knobs plus the sampling seed.
// 017-FR-001/FR-002 knob domains; research R1/R5.
#[derive(Clone, Debug)]
pub struct SelectionParams {
    /// The node's own identity (the requester side of the edge predicate).
    pub self_id: PeerId,
    /// The link kind the built instance dials — selects the hash domain.
    pub kind: LinkKind,
    /// Use the symmetric edge predicate on the gate. One flag sets this on
    /// the relay selection AND acceptance params together; publisher params
    /// leave it `false` (no published model defines symmetric publisher
    /// links — ADR 0034's boundary).
    pub symmetric: bool,
    /// Use the **ordered** comparison predicate on a symmetric gate
    /// (ADR 0043) — the experiments-only measurement arm; requires
    /// `symmetric` and is set on both relay params together.
    pub symmetric_ordered: bool,
    /// The bucket count (hash-gate width). `None` = ungated. `Some(0)` is
    /// rejected at construction; `Some(1)` is legal here (≡ ungated — the
    /// sweep config's axis point) even where the operator CLI rejects it.
    pub bucket_count: Option<usize>,
    /// The pick count: `None` = dial every gate survivor; `Some(0)` = dial
    /// none; `Some(k)` = exactly `min(k, survivors)` seeded uniform picks.
    pub pick_count: Option<usize>,
    /// The 32-byte sampling seed; read only when the pick count is `≥ 1`.
    pub seed: [u8; 32],
}

/// Already-parsed parameters for one seam's [`UnifiedAcceptance`] instance.
// 017-FR-010/FR-011/FR-012; research R1/R5.
#[derive(Clone, Debug)]
pub struct AcceptanceParams {
    /// The node's own identity (the candidate side of the verified edge).
    pub self_id: PeerId,
    /// The link kind the built instance admits — selects the hash domain and
    /// which accepted-link class its capacity counts.
    pub kind: LinkKind,
    /// Verify with the symmetric edge predicate — set from the same flag as
    /// the dial side (both relay seams switch together).
    pub symmetric: bool,
    /// Verify with the **ordered** comparison predicate (ADR 0043) — set
    /// from the same flag as the dial side; requires `symmetric`.
    pub symmetric_ordered: bool,
    /// The bucket count the acceptor verifies at — the **post-opt-out gate
    /// value**: the edge passes the seam's bucket count so acceptors verify
    /// exactly the `B` the dialers use, or `None` when verification is
    /// opted out (or the seam is ungated). Domain as on
    /// [`SelectionParams::bucket_count`].
    pub bucket_count: Option<usize>,
    /// The absolute per-topic serving cap: `None` = unbounded; `Some(0)` =
    /// serve none (every new link refused with the explicit rejection).
    pub accept_cap: Option<usize>,
}

/// Validate a plane bucket count for construction: `Some(0)` is rejected (a
/// zero-bucket gate is meaningless); `Some(1)` is legal (≡ ungated — the
/// sweep config's boundary axis point; the operator CLI applies its own
/// stricter rule at the edge).
fn validate_plane_bucket_count(
    strategy: &'static str,
    kind: LinkKind,
    bucket_count: Option<usize>,
) -> Result<Option<usize>, StrategyConfigError> {
    if bucket_count == Some(0) {
        return Err(StrategyConfigError::InvalidParameter {
            strategy,
            parameter: match kind {
                LinkKind::Relay => "the relay bucket count",
                LinkKind::Publisher => "the publisher bucket count",
            },
            constraint: "at least 1",
        });
    }
    Ok(bucket_count)
}

/// Build one seam's [`Selection`] instance from its plane params.
fn build_selection(
    params: SelectionParams,
) -> Result<Arc<dyn ConnectionStrategy>, StrategyConfigError> {
    let bucket_count = validate_plane_bucket_count("selection", params.kind, params.bucket_count)?;
    Ok(Arc::new(
        Selection::new(params.self_id, params.seed)
            .for_kind(params.kind)
            .with_symmetric(params.symmetric)
            .with_symmetric_ordered(params.symmetric_ordered)
            .with_bucket_count(bucket_count)
            .with_pick_count(params.pick_count),
    ))
}

/// Build one seam's [`UnifiedAcceptance`] instance from its plane params.
fn build_unified_acceptance(
    params: AcceptanceParams,
) -> Result<Arc<dyn ConnectionAcceptanceStrategy>, StrategyConfigError> {
    let gate = validate_plane_bucket_count("acceptance", params.kind, params.bucket_count)?;
    Ok(Arc::new(
        UnifiedAcceptance::new(params.self_id)
            .for_kind(params.kind)
            .with_symmetric(params.symmetric)
            .with_symmetric_ordered(params.symmetric_ordered)
            .with_gate(gate)
            .with_accept_cap(params.accept_cap),
    ))
}

impl NodeStrategies {
    /// Construct the full strategy set from selection-plane knobs — one
    /// fallible call building the relay pair always and the publisher pair
    /// when its params are supplied (`None` keeps the publisher seam off by
    /// construction: no dial pass, inbound publisher requests dropped). The
    /// first [`StrategyConfigError`] surfaces here, so the edge maps it
    /// once — the publisher pair no longer bypasses construction.
    // 017-FR-008 (seam off by construction), 017-FR-016 (seed threading);
    // research R5 (absorbs §1.2 item 6).
    pub fn new(
        relay_selection: SelectionParams,
        relay_acceptance: AcceptanceParams,
        publisher: Option<(SelectionParams, AcceptanceParams)>,
    ) -> Result<Self, StrategyConfigError> {
        // One flag configures the predicate on both relay params AND the
        // handshake vocabulary (a symmetric dial pass is what makes the
        // symmetric draws materialise as constructed pairs) — so a pair
        // disagreeing on the switch would dial symmetric while verifying
        // directional (or vice versa), silently. Rejected here, where
        // construction validates (ADR 0028's principle).
        if relay_selection.symmetric != relay_acceptance.symmetric {
            return Err(StrategyConfigError::SymmetricMismatch);
        }
        // The ordered comparison predicate (ADR 0043) rides the same
        // one-source doctrine, and is a symmetric-gate variant only.
        if relay_selection.symmetric_ordered != relay_acceptance.symmetric_ordered {
            return Err(StrategyConfigError::OrderedMismatch);
        }
        if relay_selection.symmetric_ordered && !relay_selection.symmetric {
            return Err(StrategyConfigError::OrderedRequiresSymmetric);
        }
        let symmetric_edges = relay_selection.symmetric;
        let relay_connection = build_selection(relay_selection)?;
        let relay_acceptance = build_unified_acceptance(relay_acceptance)?;
        let (publisher_connection, publisher_acceptance) = match publisher {
            None => (None, None),
            Some((selection, acceptance)) => {
                // Publisher instances are never symmetric (ADR 0034's
                // boundary — no flag exists; params default false).
                if selection.symmetric || acceptance.symmetric {
                    return Err(StrategyConfigError::SymmetricPublisher);
                }
                (
                    Some(build_selection(selection)?),
                    Some(build_unified_acceptance(acceptance)?),
                )
            }
        };
        Ok(Self {
            relay_connection,
            relay_acceptance,
            publisher_connection,
            publisher_acceptance,
            symmetric_edges,
        })
    }
}

/// What the CIP profile's strategy set is built from: the node's identity,
/// the two configured numbers of the profile, and the node's private
/// selection secret.
///
/// The bucket count is not among them: every node looks it up from the same
/// table, by the topic's population.
#[derive(Clone)]
pub struct CipStrategyParams {
    /// The node's own identity: one end of every pair it gates.
    pub self_id: PeerId,
    /// The pick count `k`: how many peers the node picks on a topic that is
    /// not small. At least 1.
    pub pick_count: usize,
    /// The admission budget `C`: how many links chosen by other nodes this
    /// node admits per topic and epoch, where the gate is on.
    pub admission_budget: usize,
    /// The secret the node's pick order is derived from
    /// ([`Ed25519Signer::selection_secret`](crate::Ed25519Signer::selection_secret)).
    /// Whoever knows it can predict which peers the node picks.
    pub selection_secret: [u8; 32],
}

/// The secret is left out: the value is what makes the node's picks
/// unpredictable to others, and a debug form ends up in logs.
impl fmt::Debug for CipStrategyParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipStrategyParams")
            .field("self_id", &self.self_id)
            .field("pick_count", &self.pick_count)
            .field("admission_budget", &self.admission_budget)
            .field("selection_secret", &"[REDACTED]")
            .finish()
    }
}

impl NodeStrategies {
    /// The strategy set of the CIP profile.
    ///
    /// The CIP has one link role: a link carries a topic in both directions
    /// and both ends evaluate the same gate for the pair. So the set is the
    /// symmetric relay pair and no publisher seam.
    ///
    /// - Selection: the bucket count from the CIP's table by the topic's
    ///   population; `pick_count` peers among the gate's survivors, or every
    ///   peer on a topic small enough to be made complete; the picks drawn
    ///   from `selection_secret`, privately.
    /// - Acceptance: the same gate at the same bucket count; the admission
    ///   budget `admission_budget`, raised to the number of the node's peers
    ///   where the table turns the gate off.
    ///
    /// # Errors
    ///
    /// [`StrategyConfigError::InvalidParameter`] if `pick_count` is zero: a
    /// node that picks nobody relies on other nodes picking it.
    pub fn cip(params: CipStrategyParams) -> Result<Self, StrategyConfigError> {
        if params.pick_count == 0 {
            return Err(StrategyConfigError::InvalidParameter {
                strategy: "selection",
                parameter: "the pick count",
                constraint: "at least 1",
            });
        }
        let relay_connection = Selection::new(params.self_id.clone(), params.selection_secret)
            .with_symmetric(true)
            .with_bucket_rule(BucketRule::CipTable2)
            .with_pick_rule(PickRule::CipSmallTopic {
                k: params.pick_count,
            });
        let relay_acceptance = UnifiedAcceptance::new(params.self_id)
            .with_symmetric(true)
            .with_bucket_rule(BucketRule::CipTable2)
            .with_cap_rule(CapRule::CipSmallTopic {
                c: params.admission_budget,
            });
        Ok(Self {
            relay_connection: Arc::new(relay_connection),
            relay_acceptance: Arc::new(relay_acceptance),
            publisher_connection: None,
            publisher_acceptance: None,
            symmetric_edges: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        selection_seed_bytes, AcceptanceParams, NodeStrategies, SelectionParams,
        StrategyConfigError,
    };
    use crate::connection_state::LinkKind;
    use crate::strategies::test_support::peer;

    // 017-T025 (research R8): the operator-seed expansion is the documented
    // domain-separated derivation — deterministic, seed-sensitive, and
    // byte-for-byte the length-prefixed construction.
    #[test]
    fn selection_seed_expansion_is_pinned() {
        use sha2::{Digest, Sha256};

        assert_eq!(selection_seed_bytes(7), selection_seed_bytes(7));
        assert_ne!(selection_seed_bytes(7), selection_seed_bytes(8));

        let mut preimage = Vec::new();
        crate::message::push_len_prefixed(&mut preimage, b"pubsub/selection-seed/v1");
        preimage.extend_from_slice(&7u64.to_le_bytes());
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(selection_seed_bytes(7), expected);
    }

    fn selection_params(kind: LinkKind) -> SelectionParams {
        SelectionParams {
            self_id: peer("self"),
            kind,
            symmetric: false,
            symmetric_ordered: false,
            bucket_count: None,
            pick_count: None,
            seed: [0u8; 32],
        }
    }

    fn acceptance_params(kind: LinkKind) -> AcceptanceParams {
        AcceptanceParams {
            self_id: peer("self"),
            kind,
            symmetric: false,
            symmetric_ordered: false,
            bucket_count: None,
            accept_cap: None,
        }
    }

    // 017-FR-008: no publisher params ⇒ the publisher seam stays off by
    // construction; the relay pair always builds.
    #[test]
    fn relay_only_construction_leaves_the_publisher_seam_off() {
        let strategies = NodeStrategies::new(
            selection_params(LinkKind::Relay),
            acceptance_params(LinkKind::Relay),
            None,
        )
        .expect("plane origin builds");
        assert!(strategies.publisher_connection.is_none());
        assert!(strategies.publisher_acceptance.is_none());
        assert!(!strategies.symmetric_edges);
    }

    // Publisher params supplied ⇒ both publisher seams are built through the
    // same call (no bypass — one error-map site).
    #[test]
    fn publisher_params_build_the_publisher_pair() {
        let strategies = NodeStrategies::new(
            selection_params(LinkKind::Relay),
            acceptance_params(LinkKind::Relay),
            Some((
                selection_params(LinkKind::Publisher),
                acceptance_params(LinkKind::Publisher),
            )),
        )
        .expect("publisher pair builds");
        assert!(strategies.publisher_connection.is_some());
        assert!(strategies.publisher_acceptance.is_some());
    }

    // The relay selection's symmetric knob drives the handshake vocabulary.
    #[test]
    fn symmetric_knob_threads_into_symmetric_edges() {
        let mut relay_selection = selection_params(LinkKind::Relay);
        relay_selection.symmetric = true;
        let mut relay_acceptance = acceptance_params(LinkKind::Relay);
        relay_acceptance.symmetric = true;
        let strategies = NodeStrategies::new(relay_selection, relay_acceptance, None)
            .expect("symmetric plane point builds");
        assert!(strategies.symmetric_edges);
    }

    // The relay pair must agree on the symmetric switch — a mismatched pair
    // would dial symmetric while verifying directional (or vice versa),
    // silently; construction rejects it in both directions.
    #[test]
    fn mismatched_relay_symmetric_is_rejected() {
        let mut symmetric_dial = selection_params(LinkKind::Relay);
        symmetric_dial.symmetric = true;
        assert_eq!(
            NodeStrategies::new(symmetric_dial, acceptance_params(LinkKind::Relay), None).err(),
            Some(StrategyConfigError::SymmetricMismatch),
        );

        let mut symmetric_accept = acceptance_params(LinkKind::Relay);
        symmetric_accept.symmetric = true;
        assert_eq!(
            NodeStrategies::new(selection_params(LinkKind::Relay), symmetric_accept, None).err(),
            Some(StrategyConfigError::SymmetricMismatch),
        );
    }

    // ADR 0043: the ordered switch follows the same one-source doctrine —
    // a pair disagreeing on it is rejected, and ordered without symmetric
    // is rejected (the ordered predicate is a symmetric-gate variant).
    #[test]
    fn ordered_switch_is_validated_at_construction() {
        let mut ordered_dial = selection_params(LinkKind::Relay);
        ordered_dial.symmetric = true;
        ordered_dial.symmetric_ordered = true;
        let mut symmetric_accept = acceptance_params(LinkKind::Relay);
        symmetric_accept.symmetric = true;
        assert_eq!(
            NodeStrategies::new(ordered_dial, symmetric_accept, None).err(),
            Some(StrategyConfigError::OrderedMismatch),
        );

        let mut ordered_without_symmetric = selection_params(LinkKind::Relay);
        ordered_without_symmetric.symmetric_ordered = true;
        let mut ordered_accept = acceptance_params(LinkKind::Relay);
        ordered_accept.symmetric_ordered = true;
        assert_eq!(
            NodeStrategies::new(ordered_without_symmetric, ordered_accept, None).err(),
            Some(StrategyConfigError::OrderedRequiresSymmetric),
        );
    }

    // Publisher instances are never symmetric (params default false; no flag
    // exists) — construction enforces the recorded invariant on either side.
    #[test]
    fn symmetric_publisher_params_are_rejected() {
        let mut symmetric_dial = selection_params(LinkKind::Publisher);
        symmetric_dial.symmetric = true;
        assert_eq!(
            NodeStrategies::new(
                selection_params(LinkKind::Relay),
                acceptance_params(LinkKind::Relay),
                Some((symmetric_dial, acceptance_params(LinkKind::Publisher))),
            )
            .err(),
            Some(StrategyConfigError::SymmetricPublisher),
        );

        let mut symmetric_accept = acceptance_params(LinkKind::Publisher);
        symmetric_accept.symmetric = true;
        assert_eq!(
            NodeStrategies::new(
                selection_params(LinkKind::Relay),
                acceptance_params(LinkKind::Relay),
                Some((selection_params(LinkKind::Publisher), symmetric_accept)),
            )
            .err(),
            Some(StrategyConfigError::SymmetricPublisher),
        );
    }

    // Core-domain validation: a bucket count of 0 is rejected on either
    // side of either seam; 1 is legal (≡ ungated — the sweep config's
    // boundary axis point, rejected only by the operator CLI's own rule).
    #[test]
    fn zero_bucket_count_is_rejected_and_one_is_legal() {
        let mut gated_zero = selection_params(LinkKind::Relay);
        gated_zero.bucket_count = Some(0);
        assert!(matches!(
            NodeStrategies::new(gated_zero, acceptance_params(LinkKind::Relay), None),
            Err(StrategyConfigError::InvalidParameter { .. }),
        ));

        let mut accept_zero = acceptance_params(LinkKind::Publisher);
        accept_zero.bucket_count = Some(0);
        assert!(matches!(
            NodeStrategies::new(
                selection_params(LinkKind::Relay),
                acceptance_params(LinkKind::Relay),
                Some((selection_params(LinkKind::Publisher), accept_zero)),
            ),
            Err(StrategyConfigError::InvalidParameter { .. }),
        ));

        let mut gated_one = selection_params(LinkKind::Relay);
        gated_one.bucket_count = Some(1);
        assert!(
            NodeStrategies::new(gated_one, acceptance_params(LinkKind::Relay), None).is_ok(),
            "bucket count 1 is the ungated axis point — legal in core construction",
        );
    }
}

/// The strategy set of the CIP profile, through its two seams.
#[cfg(test)]
mod cip_strategies {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{CipStrategyParams, NodeStrategies, StrategyConfigError};
    use crate::cip;
    use crate::connection_state::LinkKind;
    use crate::strategies::acceptance::Admission;
    use crate::strategies::test_support::{
        cip_epoch, cip_key, cip_members, cip_peer, cip_profile, view_under,
        view_under_with_admitted,
    };
    use crate::topic::TopicId;

    const ETA: [u8; 32] = [0x5e; 32];
    const TOPIC: [u8; 32] = [0x70; 32];
    const SECRET: [u8; 32] = [0xa5; 32];

    fn params(node: u16, pick_count: usize, admission_budget: usize) -> CipStrategyParams {
        CipStrategyParams {
            self_id: cip_peer(node),
            pick_count,
            admission_budget,
            // Each node has its own secret.
            selection_secret: cip_key(node.wrapping_add(0x4000)),
        }
    }

    fn strategies(node: u16, pick_count: usize, admission_budget: usize) -> NodeStrategies {
        NodeStrategies::cip(params(node, pick_count, admission_budget)).expect("a pick count ≥ 1")
    }

    /// What `node` dials on a topic of nodes `0..members`, as the numbers of
    /// the dialled nodes.
    fn dialled(strategies: &NodeStrategies, node: u16, index: u64, members: u16) -> BTreeSet<u16> {
        let topic = TopicId::from_id(TOPIC);
        let subs = BTreeSet::from([topic.clone()]);
        let cands = cip_members(&topic, members);
        let self_id = cip_peer(node);
        let view = view_under(
            cip_profile(),
            cip_epoch(index, &ETA),
            &self_id,
            &subs,
            &cands,
        );
        let links = strategies.relay_connection.expected_links(&view);
        assert!(links.iter().all(|(_, t)| *t == topic));
        assert!(!links.contains(&(cip_peer(node), topic.clone())));
        (0..members)
            .filter(|n| links.contains(&(cip_peer(*n), topic.clone())))
            .collect()
    }

    /// What `node` answers a request from `emitter` on a topic of nodes
    /// `0..members`, with `admitted` admissions spent.
    fn answer(
        strategies: &NodeStrategies,
        node: u16,
        members: u16,
        admitted: usize,
        emitter: u16,
    ) -> Admission {
        let topic = TopicId::from_id(TOPIC);
        let subs = BTreeSet::from([topic.clone()]);
        let cands = cip_members(&topic, members);
        let spent = BTreeMap::from([((topic.clone(), LinkKind::Relay), admitted)]);
        let self_id = cip_peer(node);
        let view = view_under_with_admitted(
            cip_profile(),
            cip_epoch(3, &ETA),
            &self_id,
            &subs,
            &cands,
            &spent,
        );
        strategies
            .relay_acceptance
            .admit(&cip_peer(emitter), &topic, &view)
    }

    /// The nodes of `0..members` other than `node` that the CIP gate, at
    /// `buckets`, admits for the pair with `node`.
    fn survivors(node: u16, members: u16, buckets: u64) -> BTreeSet<u16> {
        (0..members)
            .filter(|n| *n != node)
            .filter(|n| cip::gate::holds(&ETA, &TOPIC, &cip_key(node), &cip_key(*n), buckets))
            .collect()
    }

    #[test]
    fn a_pick_count_of_zero_is_refused() {
        assert_eq!(
            NodeStrategies::cip(params(0, 0, 23)).err(),
            Some(StrategyConfigError::InvalidParameter {
                strategy: "selection",
                parameter: "the pick count",
                constraint: "at least 1",
            }),
        );
        assert!(NodeStrategies::cip(params(0, 1, 0)).is_ok());
    }

    // The CIP has one link role: the set speaks the symmetric handshake and
    // has no publisher seam.
    #[test]
    fn the_set_is_one_symmetric_role_with_no_publisher_seam() {
        let strategies = strategies(0, 10, 23);
        assert!(strategies.symmetric_edges);
        assert!(strategies.publisher_connection.is_none());
        assert!(strategies.publisher_acceptance.is_none());
    }

    // The secret is what keeps the picks private; the debug form of the
    // parameters shows the other fields and not it.
    #[test]
    fn the_debug_form_leaves_the_secret_out() {
        let shown = format!(
            "{:?}",
            CipStrategyParams {
                self_id: cip_peer(1),
                pick_count: 10,
                admission_budget: 23,
                selection_secret: SECRET,
            }
        );
        assert!(shown.contains("pick_count: 10"), "{shown}");
        assert!(shown.contains("admission_budget: 23"), "{shown}");
        assert!(
            shown.contains("selection_secret: \"[REDACTED]\""),
            "{shown}"
        );
        // 0xa5, as a derived form would print it and in hexadecimal.
        assert!(!shown.contains("165, 165"), "{shown}");
        assert!(!shown.to_lowercase().contains("a5a5"), "{shown}");
    }

    // A topic of at most eleven members is made complete: every node dials
    // every other one, whatever its pick count.
    #[test]
    fn a_topic_of_at_most_eleven_members_dials_every_peer() {
        for members in 1u16..=11 {
            for pick_count in [1usize, 3, 10, 20] {
                for node in [0, members - 1] {
                    let everyone: BTreeSet<u16> = (0..members).filter(|n| *n != node).collect();
                    assert_eq!(
                        dialled(&strategies(node, pick_count, 23), node, 3, members),
                        everyone,
                        "{members} members, pick count {pick_count}, node {node}",
                    );
                }
            }
        }
    }

    // From the twelfth member on the node picks its pick count, and up to
    // 40 members it picks among all its peers: the gate is off.
    #[test]
    fn from_twelve_members_the_node_picks_its_pick_count() {
        for members in [12u16, 25, 40] {
            let peers = usize::from(members) - 1;
            for pick_count in [1usize, 3, 10] {
                let picks = dialled(&strategies(0, pick_count, 23), 0, 3, members);
                assert_eq!(picks.len(), pick_count, "{members} members");
            }
            // A pick count above the number of peers dials all of them, so
            // none was refused by a gate.
            assert_eq!(
                dialled(&strategies(0, 1_000, 23), 0, 3, members).len(),
                peers,
                "{members} members",
            );
        }
    }

    // From 41 members on the node picks among the survivors of the gate, at
    // the bucket count of Table 2 for the population.
    #[test]
    fn above_forty_members_the_node_picks_among_the_survivors_of_the_table_gate() {
        // (members, the bucket count of Table 2)
        for (members, buckets) in [
            (41u16, 2u64),
            (80, 2),
            (81, 4),
            (160, 4),
            (161, 8),
            (400, 16),
        ] {
            let legal = survivors(0, members, buckets);
            assert!(
                !legal.is_empty() && legal.len() < usize::from(members) - 1,
                "fixture: {members} members",
            );
            assert_eq!(
                dialled(&strategies(0, 1_000, 23), 0, 3, members),
                legal,
                "{members} members",
            );
            let picks = dialled(&strategies(0, 3, 23), 0, 3, members);
            assert_eq!(picks.len(), legal.len().min(3), "{members} members");
            assert!(picks.is_subset(&legal), "{members} members");
        }
    }

    // The picks are the node's own: the same for one secret at every
    // heartbeat and after the set is built again, other picks for another
    // secret and in another epoch.
    #[test]
    fn the_pick_order_is_stable_for_one_secret_and_differs_between_secrets() {
        let with_secret = |selection_secret: [u8; 32]| {
            NodeStrategies::cip(CipStrategyParams {
                self_id: cip_peer(0),
                pick_count: 5,
                admission_budget: 23,
                selection_secret,
            })
            .expect("a pick count ≥ 1")
        };
        let node = with_secret(SECRET);
        let picks = dialled(&node, 0, 3, 30);
        assert_eq!(picks.len(), 5);
        assert_eq!(dialled(&node, 0, 3, 30), picks);
        assert_eq!(dialled(&with_secret(SECRET), 0, 3, 30), picks);
        assert_ne!(dialled(&with_secret([0xa6; 32]), 0, 3, 30), picks);
        assert_ne!(dialled(&node, 0, 4, 30), picks);
    }

    // What one node dials, the other end admits, and what it could not
    // legally dial is refused: both seams of the set read the same table
    // and evaluate the same gate for the pair. The budget is out of the
    // way here.
    #[test]
    fn a_dialled_peer_admits_the_dial_and_refuses_the_rest() {
        for members in [8u16, 30, 60, 200] {
            for dialer in [0u16, 1, members - 1] {
                let dials = dialled(&strategies(dialer, 1_000, 1_000), dialer, 3, members);
                for other in (0..members).filter(|n| *n != dialer) {
                    let admission =
                        answer(&strategies(other, 1_000, 1_000), other, members, 0, dialer);
                    let expected = if dials.contains(&other) {
                        Admission::Accept
                    } else {
                        Admission::RejectIllegitimate
                    };
                    assert_eq!(
                        admission, expected,
                        "{members} members, {dialer} dials {other}",
                    );
                }
            }
        }
    }

    // The acceptance side of the set applies the small-topic budget: at
    // most 40 members, every peer can be served beyond the configured
    // budget; from 41 on, the configured budget holds.
    #[test]
    fn the_admission_budget_is_raised_where_the_gate_is_off_and_holds_where_it_is_on() {
        let node = strategies(0, 10, 2);
        assert_eq!(answer(&node, 0, 40, 38, 1), Admission::Accept);
        assert_eq!(answer(&node, 0, 40, 39, 1), Admission::RejectOverCapacity);

        let inside = *survivors(0, 41, 2).first().expect("a legal peer");
        assert_eq!(answer(&node, 0, 41, 1, inside), Admission::Accept);
        assert_eq!(
            answer(&node, 0, 41, 2, inside),
            Admission::RejectOverCapacity
        );
    }
}
