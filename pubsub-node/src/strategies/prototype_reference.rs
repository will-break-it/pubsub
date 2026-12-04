//! Reference copies of the prototype profile's gate and pick-draw
//! derivations, taken from the code as it stood while the epoch was a bare
//! `u64` nonce on the state and on the view, together with the tests that
//! hold the production code to them.
//!
//! The experiments keep the epoch nonce at zero, so the experiments pin test
//! cannot see how the nonce's bytes enter either preimage. The comparisons
//! below, over non-zero nonces, are the only guard for those bytes.
//!
//! The copies share nothing with the code they check: they take raw bytes
//! (the topic name's UTF-8, the raw key bytes), write their own length
//! prefix and carry their own copies of the domain tags. They are a record of
//! the prototype's bytes and are never edited to follow the production code;
//! the literal values in [`tests::golden`] hold the copies themselves in
//! place.

use std::collections::BTreeSet;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

use crate::connection_state::LinkKind;
use crate::peer::PeerId;
use crate::strategies::acceptance::UnifiedAcceptance;
use crate::strategies::connection::Selection;
use crate::strategies::edge::{
    is_valid_edge, is_valid_edge_publisher, is_valid_edge_sym, is_valid_edge_sym_ordered,
    publisher_edge_at, relay_edge_at, sym_edge_at, sym_ordered_edge_at,
};
use crate::topic::TopicId;

/// The length prefix of the prototype encodings: four big-endian bytes.
fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field length fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The gate body: `SHA-256(LP(domain) ‖ nonce_le8 ‖ LP(topic) ‖ LP(requester)
/// ‖ LP(candidate))`, its first eight bytes read little-endian and reduced
/// modulo the bucket count.
fn edge_in(
    domain: &[u8],
    nonce: u64,
    topic: &[u8],
    requester: &[u8],
    candidate: &[u8],
    buckets: usize,
) -> bool {
    if buckets <= 1 {
        return true;
    }
    let mut preimage = Vec::new();
    push_len_prefixed(&mut preimage, domain);
    preimage.extend_from_slice(&nonce.to_le_bytes());
    push_len_prefixed(&mut preimage, topic);
    push_len_prefixed(&mut preimage, requester);
    push_len_prefixed(&mut preimage, candidate);
    let digest: [u8; 32] = Sha256::digest(&preimage).into();
    let value = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    value % (buckets as u64) == 0
}

/// The pick-draw seed: `SHA-256(LP(domain) ‖ LP(seed) ‖ LP(self key) ‖
/// nonce_le8 ‖ LP(topic))`.
fn pick_seed_in(
    domain: &[u8],
    seed: &[u8; 32],
    self_key: &[u8],
    nonce: u64,
    topic: &[u8],
) -> [u8; 32] {
    let mut preimage = Vec::new();
    push_len_prefixed(&mut preimage, domain);
    push_len_prefixed(&mut preimage, seed);
    push_len_prefixed(&mut preimage, self_key);
    preimage.extend_from_slice(&nonce.to_le_bytes());
    push_len_prefixed(&mut preimage, topic);
    Sha256::digest(&preimage).into()
}

/// The pick-draw seed of the seam that dials links of `kind`.
pub(crate) fn pick_seed(
    kind: LinkKind,
    seed: &[u8; 32],
    self_key: &[u8],
    nonce: u64,
    topic: &[u8],
) -> [u8; 32] {
    let domain: &[u8] = match kind {
        LinkKind::Relay => b"pubsub/uniform-selection/relay/v1",
        LinkKind::Publisher => b"pubsub/uniform-selection/publisher/v1",
    };
    pick_seed_in(domain, seed, self_key, nonce, topic)
}

/// The indices picked among `survivors` ordered gate survivors:
/// `min(pick_count, survivors)` of them, sampled without replacement from a
/// `ChaCha20` stream keyed by the pick-draw seed. None when there is no
/// survivor.
pub(crate) fn picked_indices(
    pick_seed: [u8; 32],
    survivors: usize,
    pick_count: usize,
) -> Vec<usize> {
    if survivors == 0 {
        return Vec::new();
    }
    let amount = pick_count.min(survivors);
    let mut rng = ChaCha20Rng::from_seed(pick_seed);
    rand::seq::index::sample(&mut rng, survivors, amount).into_vec()
}

/// The four prototype gates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Gate {
    /// The directional relay gate.
    Relay,
    /// The directional publisher gate.
    Publisher,
    /// The symmetric gate over the unordered pair.
    SymmetricPair,
    /// The ordered comparison arm of the symmetric handshake.
    SymmetricOrdered,
}

impl Gate {
    /// Every gate.
    pub(crate) const ALL: [Self; 4] = [
        Self::Relay,
        Self::Publisher,
        Self::SymmetricPair,
        Self::SymmetricOrdered,
    ];

    /// The reference verdict for `requester → candidate`.
    pub(crate) fn reference(
        self,
        nonce: u64,
        topic: &[u8],
        requester: &[u8],
        candidate: &[u8],
        buckets: usize,
    ) -> bool {
        match self {
            Self::Relay => edge_in(
                b"pubsub/bucketed-pull/relay-edge/v1",
                nonce,
                topic,
                requester,
                candidate,
                buckets,
            ),
            Self::Publisher => edge_in(
                b"pubsub/bucketed-pull/publisher-edge/v1",
                nonce,
                topic,
                requester,
                candidate,
                buckets,
            ),
            Self::SymmetricOrdered => edge_in(
                b"pubsub/bucketed-pull/edge-sym-ordered/v1",
                nonce,
                topic,
                requester,
                candidate,
                buckets,
            ),
            Self::SymmetricPair => {
                // The pair in the byte order of the raw keys.
                let (first, second) = if requester <= candidate {
                    (requester, candidate)
                } else {
                    (candidate, requester)
                };
                edge_in(
                    b"pubsub/bucketed-pull/edge-sym/v1",
                    nonce,
                    topic,
                    first,
                    second,
                    buckets,
                )
            }
        }
    }

    /// The reference verdict over the crate's own identifier types.
    pub(crate) fn reference_for(
        self,
        nonce: u64,
        topic_name: &str,
        requester: &PeerId,
        candidate: &PeerId,
        buckets: usize,
    ) -> bool {
        self.reference(
            nonce,
            topic_name.as_bytes(),
            requester.as_public_key().as_bytes(),
            candidate.as_public_key().as_bytes(),
            buckets,
        )
    }

    /// The crate's public predicate for this gate.
    pub(crate) fn public(
        self,
        nonce: u64,
        topic: &TopicId,
        requester: &PeerId,
        candidate: &PeerId,
        buckets: usize,
    ) -> bool {
        match self {
            Self::Relay => is_valid_edge(nonce, topic, requester, candidate, buckets),
            Self::Publisher => is_valid_edge_publisher(nonce, topic, requester, candidate, buckets),
            Self::SymmetricPair => is_valid_edge_sym(nonce, topic, requester, candidate, buckets),
            Self::SymmetricOrdered => {
                is_valid_edge_sym_ordered(nonce, topic, requester, candidate, buckets)
            }
        }
    }

    /// The crate's predicate for this gate over the bytes of an epoch's
    /// randomness, which is what the strategy seams call.
    pub(crate) fn at(
        self,
        randomness: &[u8],
        topic: &TopicId,
        requester: &PeerId,
        candidate: &PeerId,
        buckets: usize,
    ) -> bool {
        match self {
            Self::Relay => relay_edge_at(randomness, topic, requester, candidate, buckets),
            Self::Publisher => publisher_edge_at(randomness, topic, requester, candidate, buckets),
            Self::SymmetricPair => sym_edge_at(randomness, topic, requester, candidate, buckets),
            Self::SymmetricOrdered => {
                sym_ordered_edge_at(randomness, topic, requester, candidate, buckets)
            }
        }
    }

    /// The kind of link the gate's seam forms, which also selects the
    /// pick-draw domain.
    pub(crate) fn link_kind(self) -> LinkKind {
        match self {
            Self::Publisher => LinkKind::Publisher,
            Self::Relay | Self::SymmetricPair | Self::SymmetricOrdered => LinkKind::Relay,
        }
    }

    /// Whether the gate belongs to the symmetric handshake.
    pub(crate) fn is_symmetric(self) -> bool {
        matches!(self, Self::SymmetricPair | Self::SymmetricOrdered)
    }

    /// A dial-side selection drawing this gate (no bucket count, no pick
    /// count yet).
    pub(crate) fn selection(self, self_id: PeerId, seed: [u8; 32]) -> Selection {
        Selection::new(self_id, seed)
            .for_kind(self.link_kind())
            .with_symmetric(self.is_symmetric())
            .with_symmetric_ordered(self == Self::SymmetricOrdered)
    }

    /// An acceptance verifying this gate at `buckets`, without a cap.
    pub(crate) fn acceptance(self, self_id: PeerId, buckets: usize) -> UnifiedAcceptance {
        UnifiedAcceptance::new(self_id)
            .for_kind(self.link_kind())
            .with_symmetric(self.is_symmetric())
            .with_symmetric_ordered(self == Self::SymmetricOrdered)
            .with_gate(Some(buckets))
    }
}

/// What the reference says a selection dials: the members other than the
/// node, in their stored order, that pass the gate at `buckets` (all of
/// them without a bucket count); then, with a pick count, the reference
/// picks among them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reference_selection(
    gate: Gate,
    nonce: u64,
    seed: &[u8; 32],
    self_id: &PeerId,
    topic_name: &str,
    members: &BTreeSet<PeerId>,
    buckets: Option<usize>,
    pick_count: Option<usize>,
) -> BTreeSet<PeerId> {
    let survivors: Vec<&PeerId> = members
        .iter()
        .filter(|member| *member != self_id)
        .filter(|member| {
            buckets.map_or(true, |b| {
                gate.reference_for(nonce, topic_name, self_id, member, b)
            })
        })
        .collect();
    match pick_count {
        None => survivors.into_iter().cloned().collect(),
        Some(pick_count) => {
            let seed = pick_seed(
                gate.link_kind(),
                seed,
                self_id.as_public_key().as_bytes(),
                nonce,
                topic_name.as_bytes(),
            );
            picked_indices(seed, survivors.len(), pick_count)
                .into_iter()
                .map(|index| survivors[index].clone())
                .collect()
        }
    }
}

/// Lowercase hexadecimal, for the recorded values.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
        out
    })
}

/// Nonces every comparison runs over, besides the random ones: the
/// experiments' zero, values whose eight bytes are pairwise distinct (so a
/// permutation of the bytes changes the value), one value per byte position
/// with only that byte set, and the extremes.
pub(crate) const NONCES: [u64; 28] = [
    0,
    1,
    0x0102_0304_0506_0708,
    0x0807_0605_0403_0201,
    0xf1e2_d3c4_b5a6_9788,
    0x1032_5476_98ba_dcfe,
    0xdead_beef_0bad_f00d,
    0x0123_4567_89ab_cdef,
    0x0000_0000_0000_00a5,
    0x0000_0000_0000_a500,
    0x0000_0000_00a5_0000,
    0x0000_0000_a500_0000,
    0x0000_00a5_0000_0000,
    0x0000_a500_0000_0000,
    0x00a5_0000_0000_0000,
    0xa500_0000_0000_0000,
    0x0000_0000_0000_0100,
    0x0000_0000_0001_0000,
    0x0000_0000_0100_0000,
    0x0000_0001_0000_0000,
    0x0000_0100_0000_0000,
    0x0001_0000_0000_0000,
    0x0100_0000_0000_0000,
    0x8000_0000_0000_0000,
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    u64::MAX - 1,
    u64::MAX,
];

/// The bucket counts of the fixed comparisons. Small counts carry the most
/// information per verdict; the large ones cover the reduction.
pub(crate) const BUCKETS: [usize; 10] = [2, 3, 4, 5, 7, 8, 13, 16, 64, 1000];

/// The keys of the fixed comparisons: `count` alias-derived peers.
pub(crate) fn alias_peers(count: usize) -> Vec<PeerId> {
    (0..count)
        .map(|i| {
            format!("c{i:03}")
                .parse::<PeerId>()
                .expect("an alias is a valid peer id")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{alias_peers, reference_selection, Gate, BUCKETS, NONCES};
    use crate::crypto::PublicKey;
    use crate::epoch::EpochContext;
    use crate::peer::PeerId;
    use crate::strategies::acceptance::{Admission, ConnectionAcceptanceStrategy};
    use crate::strategies::connection::ConnectionStrategy;
    use crate::strategies::test_support::{no_links, peer, view_with_nonce};
    use crate::topic::TopicId;

    /// A nonce: any `u64`, with the fixed list mixed in so that every run
    /// also draws values with distinct bytes in every position.
    fn nonce() -> impl Strategy<Value = u64> {
        prop_oneof![
            3 => any::<u64>(),
            1 => proptest::sample::select(NONCES.to_vec()),
        ]
    }

    /// A topic name: non-empty, no NUL, otherwise arbitrary Unicode.
    fn topic_name() -> impl Strategy<Value = String> {
        "[^\\x00]{1,24}"
    }

    /// A peer: a raw key of arbitrary bytes, or an alias-derived mock key.
    fn any_peer() -> impl Strategy<Value = PeerId> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 1..48)
                .prop_map(|bytes| PeerId::new(PublicKey::new(bytes))),
            "[a-z0-9]{1,12}".prop_map(|alias| peer(&alias)),
        ]
    }

    /// A bucket count: mostly small (where a verdict carries information),
    /// sometimes anything.
    fn buckets() -> impl Strategy<Value = usize> {
        prop_oneof![
            6 => 0usize..=64,
            1 => any::<usize>(),
        ]
    }

    fn gate() -> impl Strategy<Value = Gate> {
        proptest::sample::select(Gate::ALL.to_vec())
    }

    fn topic(name: &str) -> TopicId {
        name.parse().expect("a generated name is a valid topic")
    }

    /// The reference verdicts of `gate` at `nonce` for `self → candidate`
    /// over the fixed keys and bucket counts, as one bit string.
    fn reference_table(gate: Gate, nonce: u64) -> Vec<bool> {
        let requester = peer("self");
        let mut table = Vec::new();
        for candidate in alias_peers(24) {
            for buckets in BUCKETS {
                table.push(gate.reference_for(nonce, "t0", &requester, &candidate, buckets));
            }
        }
        table
    }

    /// The same table computed by the crate's public predicates.
    fn public_table(gate: Gate, nonce: u64) -> Vec<bool> {
        let requester = peer("self");
        let t = topic("t0");
        let mut table = Vec::new();
        for candidate in alias_peers(24) {
            for buckets in BUCKETS {
                table.push(gate.public(nonce, &t, &requester, &candidate, buckets));
            }
        }
        table
    }

    /// The same table computed by the crate's predicates over the bytes of
    /// the prototype epoch context for `nonce`.
    fn context_table(gate: Gate, nonce: u64) -> Vec<bool> {
        let requester = peer("self");
        let t = topic("t0");
        let epoch = EpochContext::prototype(nonce);
        let mut table = Vec::new();
        for candidate in alias_peers(24) {
            for buckets in BUCKETS {
                table.push(gate.at(
                    epoch.randomness.as_bytes(),
                    &t,
                    &requester,
                    &candidate,
                    buckets,
                ));
            }
        }
        table
    }

    /// The membership of one topic as the view stores it.
    fn membership(
        topic_name: &str,
        members: &BTreeSet<PeerId>,
    ) -> BTreeMap<TopicId, Arc<BTreeSet<PeerId>>> {
        BTreeMap::from([(topic(topic_name), Arc::new(members.clone()))])
    }

    // The four public predicates, over every fixed nonce, 24 keys and ten
    // bucket counts.
    #[test]
    fn public_gates_equal_the_reference_at_the_fixed_nonces() {
        for gate in Gate::ALL {
            for nonce in NONCES {
                assert_eq!(
                    public_table(gate, nonce),
                    reference_table(gate, nonce),
                    "{gate:?} at nonce {nonce:#018x}",
                );
            }
        }
    }

    // The same predicates as the seams call them, over the randomness of the
    // prototype epoch context.
    #[test]
    fn gates_over_the_prototype_context_equal_the_reference_at_the_fixed_nonces() {
        for gate in Gate::ALL {
            for nonce in NONCES {
                assert_eq!(
                    context_table(gate, nonce),
                    reference_table(gate, nonce),
                    "{gate:?} at nonce {nonce:#018x}",
                );
            }
        }
    }

    // The fixed comparison can fail for the reason it exists: the table of
    // every gate changes when the nonce's bytes are reversed, and when any
    // one of its eight bytes is changed. An encoder that reorders the bytes
    // or drops one of them therefore cannot reproduce the tables.
    #[test]
    fn the_fixed_tables_see_every_byte_of_the_nonce_and_its_order() {
        for gate in Gate::ALL {
            for nonce in NONCES {
                let table = reference_table(gate, nonce);
                let reversed = nonce.swap_bytes();
                if reversed != nonce {
                    assert_ne!(
                        table,
                        reference_table(gate, reversed),
                        "{gate:?}: nonce {nonce:#018x} and its byte reversal",
                    );
                }
                for position in 0..8 {
                    let changed = nonce ^ (0x5a_u64 << (8 * position));
                    assert_ne!(
                        table,
                        reference_table(gate, changed),
                        "{gate:?}: nonce {nonce:#018x}, byte {position} changed",
                    );
                }
            }
        }
    }

    // What the dial side selects through the view, over every fixed nonce:
    // the gate survivors, and the picks among them.
    #[test]
    fn selections_equal_the_reference_at_the_fixed_nonces() {
        let self_id = peer("self");
        let seed = [7u8; 32];
        let members: BTreeSet<PeerId> = alias_peers(40).into_iter().collect();
        let cands = membership("t0", &members);
        let subs = BTreeSet::from([topic("t0")]);
        for gate in Gate::ALL {
            for nonce in NONCES {
                let view = view_with_nonce(&subs, &cands, no_links(), nonce);
                for (buckets, pick_count) in [
                    (Some(3), None),
                    (None, Some(5)),
                    (Some(2), Some(4)),
                    (Some(5), Some(3)),
                ] {
                    let selected: BTreeSet<PeerId> = gate
                        .selection(self_id.clone(), seed)
                        .with_bucket_count(buckets)
                        .with_pick_count(pick_count)
                        .expected_links(&view)
                        .into_iter()
                        .map(|(peer, _)| peer)
                        .collect();
                    assert_eq!(
                        selected,
                        reference_selection(
                            gate, nonce, &seed, &self_id, "t0", &members, buckets, pick_count,
                        ),
                        "{gate:?} at nonce {nonce:#018x}, buckets {buckets:?}, picks {pick_count:?}",
                    );
                }
            }
        }
    }

    // What the accepting side verifies through the view, over every fixed
    // nonce: a request is admitted exactly when the reference gate holds for
    // emitter → this node.
    #[test]
    fn acceptance_verdicts_equal_the_reference_at_the_fixed_nonces() {
        let self_id = peer("self");
        let emitters = alias_peers(24);
        let members: BTreeSet<PeerId> = emitters.iter().cloned().collect();
        let cands = membership("t0", &members);
        let subs = BTreeSet::from([topic("t0")]);
        let t = topic("t0");
        for gate in Gate::ALL {
            for nonce in NONCES {
                let view = view_with_nonce(&subs, &cands, no_links(), nonce);
                for buckets in [2, 3, 5, 8] {
                    let acceptance = gate.acceptance(self_id.clone(), buckets);
                    for emitter in &emitters {
                        let expected =
                            if gate.reference_for(nonce, "t0", emitter, &self_id, buckets) {
                                Admission::Accept
                            } else {
                                Admission::RejectIllegitimate
                            };
                        assert_eq!(
                            acceptance.admit(emitter, &t, &view),
                            expected,
                            "{gate:?} at nonce {nonce:#018x}, buckets {buckets}, emitter {emitter}",
                        );
                    }
                }
            }
        }
    }

    proptest! {
        // For any nonce, topic, pair of keys and bucket count, each public
        // predicate, and the same predicate over the randomness of the
        // prototype epoch context, equals its reference copy.
        #[test]
        fn public_gates_equal_the_reference(
            nonce in nonce(),
            name in topic_name(),
            requester in any_peer(),
            candidate in any_peer(),
            buckets in buckets(),
        ) {
            let t = topic(&name);
            let epoch = EpochContext::prototype(nonce);
            for gate in Gate::ALL {
                let reference = gate.reference_for(nonce, &name, &requester, &candidate, buckets);
                prop_assert_eq!(
                    gate.public(nonce, &t, &requester, &candidate, buckets),
                    reference,
                    "{:?}: the public predicate", gate,
                );
                prop_assert_eq!(
                    gate.at(epoch.randomness.as_bytes(), &t, &requester, &candidate, buckets),
                    reference,
                    "{:?}: over the prototype epoch context", gate,
                );
            }
        }

        // For any nonce, seed, topic, membership and knob setting, what a
        // selection dials through the view equals the reference survivors
        // and the reference picks among them.
        #[test]
        fn selections_equal_the_reference(
            gate in gate(),
            nonce in nonce(),
            seed in any::<[u8; 32]>(),
            name in topic_name(),
            members in proptest::collection::btree_set(any_peer(), 0..40),
            buckets in proptest::option::of(1usize..=6),
            pick_count in proptest::option::of(0usize..=8),
        ) {
            let self_id = peer("self");
            let cands = membership(&name, &members);
            let subs = BTreeSet::from([topic(&name)]);
            let view = view_with_nonce(&subs, &cands, no_links(), nonce);
            let selected: BTreeSet<PeerId> = gate
                .selection(self_id.clone(), seed)
                .with_bucket_count(buckets)
                .with_pick_count(pick_count)
                .expected_links(&view)
                .into_iter()
                .map(|(peer, _)| peer)
                .collect();
            prop_assert_eq!(
                selected,
                reference_selection(
                    gate, nonce, &seed, &self_id, &name, &members, buckets, pick_count,
                ),
            );
        }

        // For any nonce, topic, emitter and bucket count, the acceptance
        // admits a member's request exactly when the reference gate holds.
        #[test]
        fn acceptance_verdicts_equal_the_reference(
            gate in gate(),
            nonce in nonce(),
            name in topic_name(),
            emitter in any_peer(),
            buckets in 2usize..=8,
        ) {
            let self_id = peer("self");
            prop_assume!(emitter != self_id);
            let members = BTreeSet::from([emitter.clone()]);
            let cands = membership(&name, &members);
            let subs = BTreeSet::from([topic(&name)]);
            let view = view_with_nonce(&subs, &cands, no_links(), nonce);
            let expected = if gate.reference_for(nonce, &name, &emitter, &self_id, buckets) {
                Admission::Accept
            } else {
                Admission::RejectIllegitimate
            };
            prop_assert_eq!(
                gate.acceptance(self_id, buckets).admit(&emitter, &topic(&name), &view),
                expected,
            );
        }
    }

    /// Literal values computed by the code before the change, so that the
    /// reference copies above cannot drift together with the code they check.
    mod golden {
        use super::super::{alias_peers, hex, pick_seed, Gate};
        use crate::connection_state::LinkKind;
        use crate::peer::PeerId;
        use crate::strategies::test_support::peer;
        use crate::topic::TopicId;

        /// A nonce whose eight bytes are pairwise distinct.
        const NONCE: u64 = 0x0102_0304_0506_0708;

        /// The verdicts for `self → c000..c015` on topic `t0` at bucket
        /// counts 2, 3, 5 and 7, by `verdict`: bit `4 * i + j` is the verdict
        /// for candidate `i` at the `j`-th of those counts.
        fn verdict_bits(verdict: impl Fn(&PeerId, &PeerId, usize) -> bool) -> u64 {
            let requester = peer("self");
            let mut bits = 0u64;
            for (i, candidate) in alias_peers(16).iter().enumerate() {
                for (j, buckets) in [2usize, 3, 5, 7].into_iter().enumerate() {
                    if verdict(&requester, candidate, buckets) {
                        bits |= 1 << (4 * i + j);
                    }
                }
            }
            bits
        }

        // Both the reference copy and the public predicate give the recorded
        // verdicts.
        #[test]
        fn gate_verdicts_at_a_nonce_with_distinct_bytes() {
            let t0: TopicId = "t0".parse().expect("valid topic id");
            for (gate, recorded) in [
                (Gate::Relay, GOLDEN_RELAY),
                (Gate::Publisher, GOLDEN_PUBLISHER),
                (Gate::SymmetricPair, GOLDEN_SYMMETRIC_PAIR),
                (Gate::SymmetricOrdered, GOLDEN_SYMMETRIC_ORDERED),
            ] {
                let reference = verdict_bits(|requester, candidate, buckets| {
                    gate.reference_for(NONCE, "t0", requester, candidate, buckets)
                });
                let public = verdict_bits(|requester, candidate, buckets| {
                    gate.public(NONCE, &t0, requester, candidate, buckets)
                });
                assert_eq!(reference, recorded, "{gate:?}: the reference copy");
                assert_eq!(public, recorded, "{gate:?}: the public predicate");
            }
        }

        #[test]
        fn pick_seeds_at_a_nonce_with_distinct_bytes() {
            let self_key = peer("self");
            let self_key = self_key.as_public_key().as_bytes();
            assert_eq!(
                hex(&pick_seed(
                    LinkKind::Relay,
                    &[7u8; 32],
                    self_key,
                    NONCE,
                    b"t0"
                )),
                GOLDEN_RELAY_PICK_SEED,
            );
            assert_eq!(
                hex(&pick_seed(
                    LinkKind::Publisher,
                    &[7u8; 32],
                    self_key,
                    NONCE,
                    b"t0"
                )),
                GOLDEN_PUBLISHER_PICK_SEED,
            );
        }

        // Recorded from the code before the change, and reproduced by a
        // computation that shares no code with this crate.
        const GOLDEN_RELAY: u64 = 0x2c23_0032_1301_b012;
        const GOLDEN_PUBLISHER: u64 = 0x1202_3130_210c_5400;
        const GOLDEN_SYMMETRIC_PAIR: u64 = 0x4515_2140_0406_29b1;
        const GOLDEN_SYMMETRIC_ORDERED: u64 = 0x1120_0270_9724_ed01;
        const GOLDEN_RELAY_PICK_SEED: &str =
            "27b3e52ba457d818ab4c8565df188d9ce09b011a31bf2312e2b0b96c68ca8aaa";
        const GOLDEN_PUBLISHER_PICK_SEED: &str =
            "e0c118c558b7498c6903338924c8cb95b90a773e67e78c134b4c3e6dea5c557e";
    }
}
