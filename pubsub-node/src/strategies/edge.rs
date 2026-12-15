//! The shared **verifiable edge predicate** (bucketed-pull, ADR 0024/0025/0030).
//!
//! Both seams consult this one module — the dial side to *select* upstreams, the
//! accept side to *verify* an inbound request — so the two can never drift: an
//! edge is admissible iff [`is_valid_edge`] holds for the same tuple on both
//! ends. The bucket count `B` the predicate is evaluated at is **fed
//! configuration on both ends** — one per-seam value drives the dial gate and
//! the acceptor's verification, which is the agreement condition
//! verifiability rests on. (The pre-017 derive-from-membership arm and the
//! bucket/cap formulae are gone; the balanced-point and cap-headroom guidance
//! lives with the model recipes as parameter-choosing documentation.)
//!
//! The seams reach the predicate through one entry point, [`edge_holds`],
//! which selects by the node's profile: the prototype profile evaluates one
//! of the four predicates of this module (which of them is an [`EdgeDraw`]),
//! the CIP profile the CIP's relay gate, [`crate::cip::gate`].

use sha2::{Digest, Sha256};

use crate::cip;
use crate::connection_state::LinkKind;
use crate::epoch::EpochContext;
use crate::message::push_len_prefixed;
use crate::peer::PeerId;
use crate::profile::Profile;
use crate::topic::TopicId;

/// Domain-separation tag for the directional **relay** edge predicate —
/// exclusively the relay seams' draw (publisher and symmetric edges have
/// their own tags below), and never shared with any other SHA-256 use in the
/// crate (e.g. `MessageHash`). Renamed from `…/edge/v1` alongside the 015
/// link-kind split, before any experiment results existed to keep
/// reproducible; the version suffix is the predicate's version knob — the one
/// place a pre-image change is recorded once the protocol has released peers
/// to stay compatible with (pre-release iterations keep it at `v1`).
const RELAY_EDGE_DOMAIN: &[u8] = b"pubsub/bucketed-pull/relay-edge/v1";

/// Domain tag for **publisher-link** edges: an independent draw from the relay
/// domain, so a node's publisher targets are uncorrelated with its relay
/// upstreams over the same nonce/topic/pair (feature 015, M3).
const PUBLISHER_EDGE_DOMAIN: &[u8] = b"pubsub/bucketed-pull/publisher-edge/v1";

/// Domain tag for **symmetric** relay edges (feature 015, M4): its own domain,
/// so the symmetric draw is independent of the directional ones — a pair whose
/// directional preimage happens to already be in canonical order must not
/// correlate with the directional predicate.
const SYM_EDGE_DOMAIN: &[u8] = b"pubsub/bucketed-pull/edge-sym/v1";

/// The ordered symmetric comparison arm's domain (ADR 0043) — an
/// independent draw from both the directional relay domain and the
/// unordered symmetric domain.
const SYM_ORDERED_EDGE_DOMAIN: &[u8] = b"pubsub/bucketed-pull/edge-sym-ordered/v1";

/// The verifiable directional edge predicate: `requester → candidate` on `topic`
/// under the epoch `nonce` is valid iff `H(nonce, topic, requester, candidate)
/// mod buckets == 0` (ADR 0024/0031). Pure and public — both peers compute it,
/// so the acceptor verifies rather than trusts. The `nonce` is the epoch
/// randomness context (v1: the configured genesis; later: an externally
/// observable beacon such as a block hash).
///
/// `buckets == 1` (the small-topic floor) makes every edge valid (connect-to-all).
#[must_use]
pub fn is_valid_edge(
    nonce: u64,
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    relay_edge_at(&nonce.to_le_bytes(), topic, requester, candidate, buckets)
}

/// [`is_valid_edge`] over the bytes of an epoch's randomness, which is how
/// the strategy seams reach it, through [`edge_holds`]: they hold the epoch
/// as a context, not as a nonce. A prototype-profile epoch's randomness is
/// its nonce's eight little-endian bytes, so the two functions agree there.
#[must_use]
pub(crate) fn relay_edge_at(
    randomness: &[u8],
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    is_valid_edge_in(
        RELAY_EDGE_DOMAIN,
        randomness,
        topic,
        requester,
        candidate,
        buckets,
    )
}

/// The publisher-link twin of [`is_valid_edge`]: the same directional
/// predicate under the dedicated publisher domain — an independent draw, so
/// selecting a peer as a relay upstream says nothing about selecting it as a
/// publisher target (feature 015).
#[must_use]
pub fn is_valid_edge_publisher(
    nonce: u64,
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    publisher_edge_at(&nonce.to_le_bytes(), topic, requester, candidate, buckets)
}

/// [`is_valid_edge_publisher`] over the bytes of an epoch's randomness (see
/// [`relay_edge_at`]).
#[must_use]
pub(crate) fn publisher_edge_at(
    randomness: &[u8],
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    is_valid_edge_in(
        PUBLISHER_EDGE_DOMAIN,
        randomness,
        topic,
        requester,
        candidate,
        buckets,
    )
}

/// The **ordered** symmetric comparison predicate (ADR 0043): the
/// directional draw — `requester → candidate`, initiation-dependent —
/// under its own dedicated domain, on the symmetric handshake. An edge is
/// admissible if either direction's draw holds (≈ 2/B total pair
/// density); the two ends' survivor sets need not agree, and validity is
/// not a pure function of the pair — the costs N-039 records against this
/// construction for the protocol. Exists so the E18 §4 pricing of the
/// rejected alternative is measured rather than derived; selected by the
/// experiments configuration only, never an operator option.
///
/// The crate does not export this predicate, and the seams evaluate it
/// through [`sym_ordered_edge_at`], so the nonce form is compiled for the
/// tests alone, which state the predicate at a nonce.
#[cfg(test)]
#[must_use]
pub fn is_valid_edge_sym_ordered(
    nonce: u64,
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    sym_ordered_edge_at(&nonce.to_le_bytes(), topic, requester, candidate, buckets)
}

/// The symmetric ordered-pair predicate (`is_valid_edge_sym_ordered`, which
/// only the tests compile) over the bytes of an epoch's randomness (see
/// [`relay_edge_at`]).
#[must_use]
pub(crate) fn sym_ordered_edge_at(
    randomness: &[u8],
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    is_valid_edge_in(
        SYM_ORDERED_EDGE_DOMAIN,
        randomness,
        topic,
        requester,
        candidate,
        buckets,
    )
}

/// The **symmetric** edge predicate (feature 015, M4): valid for the
/// *unordered* pair — the two peers are fed to the hash in canonical byte
/// order, so both ends compute the identical draw and, when it holds, both
/// dial each other. Each such edge materialises as a reciprocal pair of
/// directed links on both sides; bidirectionality is emergent, not stored.
#[must_use]
pub fn is_valid_edge_sym(
    nonce: u64,
    topic: &TopicId,
    one: &PeerId,
    other: &PeerId,
    buckets: usize,
) -> bool {
    sym_edge_at(&nonce.to_le_bytes(), topic, one, other, buckets)
}

/// [`is_valid_edge_sym`] over the bytes of an epoch's randomness (see
/// [`relay_edge_at`]).
#[must_use]
pub(crate) fn sym_edge_at(
    randomness: &[u8],
    topic: &TopicId,
    one: &PeerId,
    other: &PeerId,
    buckets: usize,
) -> bool {
    // Canonical order: lexicographic on the raw public-key bytes (the same
    // bytes the preimage encodes), so the two ends cannot disagree.
    let (first, second) = if one.as_public_key().as_bytes() <= other.as_public_key().as_bytes() {
        (one, other)
    } else {
        (other, one)
    };
    is_valid_edge_in(SYM_EDGE_DOMAIN, randomness, topic, first, second, buckets)
}

/// Which of the gate's draws a seam evaluates for a pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EdgeDraw {
    /// The directional relay draw, `requester → candidate`.
    Relay,
    /// The directional publisher draw, independent of the relay one.
    Publisher,
    /// The draw of the unordered pair: both ends compute the same answer.
    /// The only draw the CIP profile has.
    SymmetricPair,
    /// The ordered comparison arm of the symmetric handshake (ADR 0043): the
    /// directional draw under its own domain.
    SymmetricOrdered,
}

impl EdgeDraw {
    /// The draw of a seam that forms links of `kind`: the symmetric switch
    /// selects the pair draw whatever the kind, and `ordered` its ordered
    /// comparison arm; without the switch the kind's own directional draw.
    pub(crate) const fn select(kind: LinkKind, symmetric: bool, ordered: bool) -> Self {
        if symmetric {
            if ordered {
                Self::SymmetricOrdered
            } else {
                Self::SymmetricPair
            }
        } else {
            match kind {
                LinkKind::Relay => Self::Relay,
                LinkKind::Publisher => Self::Publisher,
            }
        }
    }
}

/// Whether the gate admits the pair `requester`, `candidate` on `topic` in
/// `epoch` at `buckets` buckets: the one gate entry point of both seams, so
/// that the dial side and the accept side cannot evaluate different rules.
///
/// Prototype profile: the predicate of this module that `draw` names, over
/// the epoch's randomness.
///
/// CIP profile: the CIP's relay gate ([`cip::gate::holds`]), which is defined
/// for the unordered pair of two 32-byte keys on a 32-byte topic identifier
/// and for nothing else. A pair that has no such form — a draw other than
/// [`EdgeDraw::SymmetricPair`], a topic that is a name, a key that is not 32
/// bytes — is not admitted at any bucket count, one bucket included: no
/// legal link exists for it.
pub(crate) fn edge_holds(
    profile: Profile,
    draw: EdgeDraw,
    epoch: &EpochContext,
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    let randomness = epoch.randomness.as_bytes();
    match profile {
        Profile::Prototype => match draw {
            EdgeDraw::Relay => relay_edge_at(randomness, topic, requester, candidate, buckets),
            EdgeDraw::Publisher => {
                publisher_edge_at(randomness, topic, requester, candidate, buckets)
            }
            EdgeDraw::SymmetricPair => {
                sym_edge_at(randomness, topic, requester, candidate, buckets)
            }
            EdgeDraw::SymmetricOrdered => {
                sym_ordered_edge_at(randomness, topic, requester, candidate, buckets)
            }
        },
        Profile::Cip(_) => {
            if draw != EdgeDraw::SymmetricPair {
                return false;
            }
            let (Some(topic), Some(requester), Some(candidate)) = (
                topic.id(),
                requester.ed25519_bytes(),
                candidate.ed25519_bytes(),
            ) else {
                return false;
            };
            // A bucket count that does not fit 64 bits cannot arise where
            // `usize` is at most that wide; were it to, the largest count
            // admits the fewest pairs.
            let buckets = u64::try_from(buckets).unwrap_or(u64::MAX);
            cip::gate::holds(randomness, topic, requester, candidate, buckets)
        }
    }
}

/// The one predicate body, parameterised by hash domain. `randomness` is the
/// epoch's randomness; the public predicates pass a nonce's eight
/// little-endian bytes.
fn is_valid_edge_in(
    domain: &[u8],
    randomness: &[u8],
    topic: &TopicId,
    requester: &PeerId,
    candidate: &PeerId,
    buckets: usize,
) -> bool {
    if buckets <= 1 {
        return true;
    }

    // Build the canonical pre-image with the crate's one length-prefix primitive
    // (`message::push_len_prefixed`) so a future canonical-encoding change touches
    // a single place, then hash it. Variable-width components are length-prefixed
    // so distinct tuples cannot collide via concatenation. The randomness is
    // written as it is, without a prefix: in the prototype profile, the only
    // one that reaches this body, it is always a nonce's eight bytes, and
    // these are the bytes the prototype's recorded results were produced with.
    // Peers are fed by **raw key bytes** (`PeerId`'s `Display` is non-injective —
    // an alias, its hex, and the mock suffix can all collide); the topic by its
    // bytes: the exact string of a name, as UTF-8.
    let mut preimage = Vec::new();
    push_len_prefixed(&mut preimage, domain);
    preimage.extend_from_slice(randomness);
    push_len_prefixed(&mut preimage, topic.as_bytes());
    push_len_prefixed(&mut preimage, requester.as_public_key().as_bytes());
    push_len_prefixed(&mut preimage, candidate.as_public_key().as_bytes());
    let digest: [u8; 32] = Sha256::digest(&preimage).into();

    // Reduce the leading 8 bytes modulo the bucket count.
    let value = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    value % (buckets as u64) == 0
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::is_valid_edge;
    use crate::peer::PeerId;
    use crate::strategies::test_support::{peer, topic};
    use crate::topic::TopicId;

    /// The prototype length prefix, written here: four big-endian bytes.
    fn lp(bytes: &[u8]) -> Vec<u8> {
        let len = u32::try_from(bytes.len()).expect("fits in u32");
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    /// The gate verdict for `a → b` at four buckets, from a preimage written
    /// out here over the topic's raw bytes: `SHA-256(LP(domain) ‖ nonce_le8 ‖
    /// LP(topic) ‖ LP(key of a) ‖ LP(key of b))`, its first eight bytes
    /// little-endian, modulo the bucket count.
    fn written_out_verdict(domain: &[u8], nonce: u64, topic_bytes: &[u8]) -> bool {
        let mut preimage = lp(domain);
        preimage.extend_from_slice(&nonce.to_le_bytes());
        preimage.extend(lp(topic_bytes));
        preimage.extend(lp(peer("a").as_public_key().as_bytes()));
        preimage.extend(lp(peer("b").as_public_key().as_bytes()));
        let digest: [u8; 32] = Sha256::digest(&preimage).into();
        u64::from_le_bytes(digest[..8].try_into().expect("8 bytes")) % 4 == 0
    }

    // A topic given by its identifier enters the gate preimage as its 32
    // bytes, length-prefixed like a name, under all four domains: not as the
    // 64 characters it prints as. The verdicts over a sweep of nonces equal
    // those of the preimage written out over the 32 bytes, and that sweep is
    // one on which the 64 characters would give other verdicts.
    #[test]
    fn an_identifier_topic_is_gated_on_its_32_bytes() {
        use super::{is_valid_edge_publisher, is_valid_edge_sym, is_valid_edge_sym_ordered};

        type Predicate = fn(u64, &TopicId, &PeerId, &PeerId, usize) -> bool;
        // "a" sorts before "b" in key bytes, so the unordered pair is fed in
        // the order (a, b) too.
        let gates: [(&[u8], Predicate); 4] = [
            (b"pubsub/bucketed-pull/relay-edge/v1", is_valid_edge),
            (
                b"pubsub/bucketed-pull/publisher-edge/v1",
                is_valid_edge_publisher,
            ),
            (b"pubsub/bucketed-pull/edge-sym/v1", is_valid_edge_sym),
            (
                b"pubsub/bucketed-pull/edge-sym-ordered/v1",
                is_valid_edge_sym_ordered,
            ),
        ];

        let mut id = [0u8; TopicId::ID_LEN];
        for (byte, value) in id.iter_mut().zip(0x40u8..) {
            *byte = value;
        }
        let by_id = TopicId::from_id(id);
        let printed = by_id.to_string();
        assert_eq!(printed.len(), 64);

        for (domain, predicate) in gates {
            let name = String::from_utf8_lossy(domain).into_owned();
            let verdicts: Vec<bool> = (0..256u64)
                .map(|nonce| predicate(nonce, &by_id, &peer("a"), &peer("b"), 4))
                .collect();
            let over_the_bytes: Vec<bool> = (0..256u64)
                .map(|nonce| written_out_verdict(domain, nonce, &id))
                .collect();
            let over_the_text: Vec<bool> = (0..256u64)
                .map(|nonce| written_out_verdict(domain, nonce, printed.as_bytes()))
                .collect();
            assert_eq!(verdicts, over_the_bytes, "{name}");
            assert_ne!(
                over_the_bytes, over_the_text,
                "{name}: the sweep must tell the bytes from the text",
            );
            // The name spelled as those 64 characters is another topic and
            // is gated on its own bytes.
            let by_name: Vec<bool> = (0..256u64)
                .map(|nonce| predicate(nonce, &topic(&printed), &peer("a"), &peer("b"), 4))
                .collect();
            assert_eq!(by_name, over_the_text, "{name}");
        }
    }

    #[test]
    fn buckets_one_admits_every_edge() {
        // The connect-to-all fallback: buckets == 1 -> always valid.
        assert!(is_valid_edge(0, &topic("t1"), &peer("a"), &peer("b"), 1));
    }

    #[test]
    fn predicate_is_deterministic_and_directional() {
        let nonce = 7;
        let t = topic("t1");
        let ab = is_valid_edge(nonce, &t, &peer("a"), &peer("b"), 4);
        // Deterministic: same inputs, same result.
        assert_eq!(ab, is_valid_edge(nonce, &t, &peer("a"), &peer("b"), 4));
        // Directional: (a->b) and (b->a) are independent draws (not required to
        // differ, but computed over distinct tuples).
        let _ba = is_valid_edge(nonce, &t, &peer("b"), &peer("a"), 4);
    }

    // 015 M4: the symmetric predicate is order-independent — both ends compute
    // the identical draw for the unordered pair.
    #[test]
    fn symmetric_predicate_is_order_independent() {
        use super::is_valid_edge_sym;
        let t = topic("t1");
        for nonce in 0..64u64 {
            assert_eq!(
                is_valid_edge_sym(nonce, &t, &peer("a"), &peer("b"), 4),
                is_valid_edge_sym(nonce, &t, &peer("b"), &peer("a"), 4),
                "nonce {nonce}: the two ends must agree",
            );
        }
    }

    // 015 M4: the symmetric domain is independent of the directional one — for
    // an already-canonically-ordered pair the two draws must still diverge
    // somewhere over a nonce sweep (same preimage layout, different domain).
    #[test]
    fn symmetric_domain_is_an_independent_draw() {
        use super::is_valid_edge_sym;
        let t = topic("t1");
        // "a" < "b" in key-byte order, so the directional (a→b) preimage equals
        // the symmetric pair's ordering — only the domain tag differs.
        let diverges = (0..256u64).any(|nonce| {
            is_valid_edge(nonce, &t, &peer("a"), &peer("b"), 4)
                != is_valid_edge_sym(nonce, &t, &peer("a"), &peer("b"), 4)
        });
        assert!(
            diverges,
            "the symmetric domain must not mirror the directional one"
        );
    }

    // ADR 0043: the ordered comparison domain is an independent draw from
    // BOTH the directional relay domain and the unordered symmetric domain.
    #[test]
    fn sym_ordered_domain_is_an_independent_draw() {
        use super::{is_valid_edge_sym, is_valid_edge_sym_ordered};
        let t = topic("t1");
        // Same preimage layout as the directional (a→b) draw and, with
        // "a" < "b", the same peer order as the symmetric pair — only the
        // domain tag differs in each comparison.
        let diverges_from_relay = (0..256u64).any(|nonce| {
            is_valid_edge(nonce, &t, &peer("a"), &peer("b"), 4)
                != is_valid_edge_sym_ordered(nonce, &t, &peer("a"), &peer("b"), 4)
        });
        let diverges_from_pair = (0..256u64).any(|nonce| {
            is_valid_edge_sym(nonce, &t, &peer("a"), &peer("b"), 4)
                != is_valid_edge_sym_ordered(nonce, &t, &peer("a"), &peer("b"), 4)
        });
        assert!(diverges_from_relay, "must not mirror the relay domain");
        assert!(diverges_from_pair, "must not mirror the pair domain");
    }

    // ADR 0043: the ordered draw is initiation-dependent — the two
    // directions of some pair must disagree (the property the unordered
    // pair deliberately lacks, `symmetric_predicate_is_order_independent`).
    #[test]
    fn sym_ordered_predicate_is_direction_dependent() {
        use super::is_valid_edge_sym_ordered;
        let t = topic("t1");
        let diverges = (0..256u64).any(|nonce| {
            is_valid_edge_sym_ordered(nonce, &t, &peer("a"), &peer("b"), 4)
                != is_valid_edge_sym_ordered(nonce, &t, &peer("b"), &peer("a"), 4)
        });
        assert!(diverges, "the ordered draw must depend on direction");
    }

    // Over a sweep of nonces the symmetric density also approximates 1/B.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn symmetric_density_approximates_one_over_buckets() {
        use super::is_valid_edge_sym;
        let buckets = 8usize;
        let sweeps = 4000u64;
        let hits = (0..sweeps)
            .filter(|nonce| {
                is_valid_edge_sym(*nonce, &topic("t1"), &peer("a"), &peer("b"), buckets)
            })
            .count();
        let frac = hits as f64 / sweeps as f64;
        assert!(
            (frac - 1.0 / buckets as f64).abs() < 0.03,
            "symmetric density {frac:.3} deviates from 1/B",
        );
    }

    // 015: the publisher domain is an independent draw — over a nonce sweep the
    // relay and publisher predicates must disagree somewhere (same tuple).
    #[test]
    fn publisher_domain_is_an_independent_draw() {
        use super::is_valid_edge_publisher;
        let t = topic("t1");
        let diverges = (0..256u64).any(|nonce| {
            is_valid_edge(nonce, &t, &peer("a"), &peer("b"), 4)
                != is_valid_edge_publisher(nonce, &t, &peer("a"), &peer("b"), 4)
        });
        assert!(diverges, "the two domains must not be correlated");
    }

    // Over a sweep of epoch nonces the accepted fraction approximates 1/B.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn edge_density_approximates_one_over_buckets() {
        let buckets = 8usize;
        let sweeps = 4000u64;
        let hits = (0..sweeps)
            .filter(|nonce| is_valid_edge(*nonce, &topic("t1"), &peer("a"), &peer("b"), buckets))
            .count();
        let frac = hits as f64 / sweeps as f64;
        let expected = 1.0 / buckets as f64;
        assert!(
            (frac - expected).abs() < 0.03,
            "edge density {frac:.3} deviates from 1/B = {expected:.3}",
        );
    }
}

/// [`edge_holds`]: in the prototype profile it is the four predicates of this
/// module and nothing else; in the CIP profile it is the CIP's relay gate.
#[cfg(test)]
mod entry_point {
    use proptest::prelude::*;

    use super::{edge_holds, EdgeDraw};
    use crate::cip;
    use crate::connection_state::LinkKind;
    use crate::crypto::PublicKey;
    use crate::epoch::{EpochContext, EpochIndex, EpochRandomness};
    use crate::peer::PeerId;
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::strategies::prototype_reference::{Gate, NONCES};
    use crate::strategies::test_support::{peer, topic};
    use crate::topic::TopicId;

    /// Each draw with the prototype gate it names.
    const DRAWS: [(EdgeDraw, Gate); 4] = [
        (EdgeDraw::Relay, Gate::Relay),
        (EdgeDraw::Publisher, Gate::Publisher),
        (EdgeDraw::SymmetricPair, Gate::SymmetricPair),
        (EdgeDraw::SymmetricOrdered, Gate::SymmetricOrdered),
    ];

    /// Every bucket count of the CIP's Table 2.
    const TABLE_BUCKETS: [usize; 10] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512];

    fn cip(fill: u8) -> Profile {
        Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([fill; DeploymentId::LEN]),
        })
    }

    fn key(bytes: [u8; 32]) -> PeerId {
        PeerId::new(PublicKey::new(bytes.to_vec()))
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text)
            .expect("test vector is hex")
            .try_into()
            .expect("test vector has its length")
    }

    /// `first`, `first + 1`, … for `N` bytes.
    fn counting<const N: usize>(first: u8) -> [u8; N] {
        let mut out = [0; N];
        for (byte, value) in out.iter_mut().zip(first..) {
            *byte = value;
        }
        out
    }

    fn epoch_of(index: u64, randomness: &[u8]) -> EpochContext {
        EpochContext {
            index: EpochIndex::new(index),
            randomness: EpochRandomness::from_bytes(randomness).expect("1 to 64 bytes"),
        }
    }

    // ---- which draw a seam evaluates ----

    #[test]
    fn the_draw_follows_the_kind_and_the_two_switches() {
        use LinkKind::{Publisher, Relay};
        let table = [
            (Relay, false, false, EdgeDraw::Relay),
            (Publisher, false, false, EdgeDraw::Publisher),
            (Relay, true, false, EdgeDraw::SymmetricPair),
            (Relay, true, true, EdgeDraw::SymmetricOrdered),
            // The ordered switch is a variant of the symmetric gate: alone
            // it selects nothing.
            (Relay, false, true, EdgeDraw::Relay),
            (Publisher, false, true, EdgeDraw::Publisher),
            // The symmetric switch decides before the kind does.
            (Publisher, true, false, EdgeDraw::SymmetricPair),
            (Publisher, true, true, EdgeDraw::SymmetricOrdered),
        ];
        for (kind, symmetric, ordered, expected) in table {
            assert_eq!(
                EdgeDraw::select(kind, symmetric, ordered),
                expected,
                "{kind:?}, symmetric {symmetric}, ordered {ordered}",
            );
        }
    }

    // ---- the prototype profile ----

    // At the fixed nonces, which include values with eight pairwise distinct
    // bytes, the entry point is the public predicate and the reference copy
    // of it, for every draw and both directions of a pair.
    #[test]
    fn the_prototype_arm_is_the_public_predicate_at_the_fixed_nonces() {
        let t = topic("t1");
        for (draw, gate) in DRAWS {
            for nonce in NONCES {
                for buckets in [1usize, 2, 3, 4, 7] {
                    for (requester, candidate) in [("a", "b"), ("b", "a"), ("self", "c017")] {
                        let (requester, candidate) = (peer(requester), peer(candidate));
                        let got = edge_holds(
                            Profile::Prototype,
                            draw,
                            &EpochContext::prototype(nonce),
                            &t,
                            &requester,
                            &candidate,
                            buckets,
                        );
                        let label = format!("{draw:?} at {nonce:#018x}, {buckets} buckets");
                        assert_eq!(
                            got,
                            gate.public(nonce, &t, &requester, &candidate, buckets),
                            "{label}: the public predicate",
                        );
                        assert_eq!(
                            got,
                            gate.reference_for(nonce, "t1", &requester, &candidate, buckets),
                            "{label}: the reference copy",
                        );
                    }
                }
            }
        }
    }

    // The four draws are four different gates: over a sweep of nonces each
    // pair of draws disagrees somewhere, so the entry point cannot have
    // mapped two draws to one predicate.
    #[test]
    fn the_four_prototype_draws_are_pairwise_different_gates() {
        let t = topic("t1");
        let verdicts = |draw: EdgeDraw| -> Vec<bool> {
            (0..256u64)
                .map(|nonce| {
                    edge_holds(
                        Profile::Prototype,
                        draw,
                        &EpochContext::prototype(nonce),
                        &t,
                        &peer("b"),
                        &peer("a"),
                        4,
                    )
                })
                .collect()
        };
        for (i, (one, _)) in DRAWS.iter().enumerate() {
            for (other, _) in &DRAWS[i + 1..] {
                assert_ne!(verdicts(*one), verdicts(*other), "{one:?} and {other:?}");
            }
        }
    }

    // ---- the CIP profile ----

    /// RFC 8032 test 1's public key.
    const KEY_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    /// RFC 8032 test 2's public key.
    const KEY_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    // The design's first gate vector (digest `675ba3a2…`): the pair passes
    // at one and two buckets only, in either order of the keys.
    #[test]
    fn the_cip_arm_reproduces_the_first_gate_vector() {
        let epoch = epoch_of(5, &counting::<32>(0xa0));
        let t = TopicId::from_id(counting(0x00));
        let (a, b) = (key(array(KEY_1)), key(array(KEY_2)));
        for buckets in TABLE_BUCKETS {
            for (requester, candidate) in [(&a, &b), (&b, &a)] {
                assert_eq!(
                    edge_holds(
                        cip(7),
                        EdgeDraw::SymmetricPair,
                        &epoch,
                        &t,
                        requester,
                        candidate,
                        buckets
                    ),
                    buckets <= 2,
                    "{buckets} buckets",
                );
            }
        }
    }

    // The second vector (digest `a57b5c23…`, draw `…b600`): the pair passes
    // at every bucket count of the table and fails at 1024.
    #[test]
    fn the_cip_arm_reproduces_the_second_gate_vector() {
        let mut eta = [0u8; 32];
        eta[31] = 0x36;
        let epoch = epoch_of(0, &eta);
        let t = TopicId::from_id(counting(0x00));
        let (a, b) = (key(array(KEY_1)), key(array(KEY_2)));
        for buckets in TABLE_BUCKETS {
            assert!(
                edge_holds(cip(7), EdgeDraw::SymmetricPair, &epoch, &t, &a, &b, buckets),
                "{buckets} buckets",
            );
        }
        assert!(!edge_holds(
            cip(7),
            EdgeDraw::SymmetricPair,
            &epoch,
            &t,
            &a,
            &b,
            1024
        ));
    }

    // The CIP has one draw. Asked for another, the entry point admits
    // nothing, at one bucket too.
    #[test]
    fn the_cip_arm_has_the_pair_draw_only() {
        let epoch = epoch_of(0, &[7; 32]);
        let t = TopicId::from_id([1; 32]);
        let (a, b) = (key([2; 32]), key([3; 32]));
        for draw in [
            EdgeDraw::Relay,
            EdgeDraw::Publisher,
            EdgeDraw::SymmetricOrdered,
        ] {
            for buckets in [0usize, 1, 2, 512] {
                assert!(
                    !edge_holds(cip(7), draw, &epoch, &t, &a, &b, buckets),
                    "{draw:?} at {buckets} buckets",
                );
            }
        }
        assert!(edge_holds(
            cip(7),
            EdgeDraw::SymmetricPair,
            &epoch,
            &t,
            &a,
            &b,
            1
        ));
    }

    // A pair with no CIP form is not admitted at any bucket count: a named
    // topic, a name of exactly 32 bytes among them, and a key that is not 32
    // bytes on either side.
    #[test]
    fn the_cip_arm_admits_nothing_without_a_cip_form() {
        let epoch = epoch_of(0, &[7; 32]);
        let by_id = TopicId::from_id(*b"abcdefghijklmnopqrstuvwxyz012345");
        let by_name = topic("abcdefghijklmnopqrstuvwxyz012345");
        assert_eq!(by_name.as_bytes(), by_id.as_bytes());
        let (a, b) = (key([2; 32]), key([3; 32]));
        let mock = peer("alice");
        let short = PeerId::new(PublicKey::new(vec![2; 31]));
        let long = PeerId::new(PublicKey::new(vec![2; 33]));

        for buckets in [0usize, 1, 2, 512] {
            let holds = |t: &TopicId, requester: &PeerId, candidate: &PeerId| {
                edge_holds(
                    cip(7),
                    EdgeDraw::SymmetricPair,
                    &epoch,
                    t,
                    requester,
                    candidate,
                    buckets,
                )
            };
            assert!(!holds(&by_name, &a, &b), "a name, {buckets} buckets");
            assert!(!holds(&topic("t1"), &a, &b), "a name, {buckets} buckets");
            for other in [&mock, &short, &long] {
                assert!(!holds(&by_id, other, &b), "requester, {buckets} buckets");
                assert!(!holds(&by_id, &a, other), "candidate, {buckets} buckets");
            }
        }
        // The same pair on the identifier is admitted where the gate is off.
        assert!(edge_holds(
            cip(7),
            EdgeDraw::SymmetricPair,
            &epoch,
            &by_id,
            &a,
            &b,
            1
        ));
    }

    fn any_randomness() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 1..=64),
            proptest::collection::vec(any::<u8>(), 32..=32),
        ]
    }

    fn any_buckets() -> impl Strategy<Value = usize> {
        prop_oneof![
            proptest::sample::select(TABLE_BUCKETS.to_vec()),
            0usize..=64,
            any::<usize>(),
        ]
    }

    proptest! {
        // Prototype equivalence: for any nonce, topic name, pair of
        // identities and bucket count, the entry point under the prototype
        // profile is the public predicate its draw names and the reference
        // copy of it. The epoch's index plays no part.
        #[test]
        fn the_prototype_arm_is_the_public_predicate(
            (draw, gate) in proptest::sample::select(DRAWS.to_vec()),
            nonce in prop_oneof![
                3 => any::<u64>(),
                1 => proptest::sample::select(NONCES.to_vec()),
            ],
            index in any::<u64>(),
            name in "[^\\x00]{1,24}",
            requester in "[a-z0-9]{1,12}",
            candidate in "[a-z0-9]{1,12}",
            buckets in 0usize..=64,
        ) {
            let t = topic(&name);
            let (requester, candidate) = (peer(&requester), peer(&candidate));
            let epoch = EpochContext {
                index: EpochIndex::new(index),
                ..EpochContext::prototype(nonce)
            };
            let got = edge_holds(
                Profile::Prototype, draw, &epoch, &t, &requester, &candidate, buckets,
            );
            prop_assert_eq!(got, gate.public(nonce, &t, &requester, &candidate, buckets));
            prop_assert_eq!(
                got,
                gate.reference_for(nonce, &name, &requester, &candidate, buckets),
            );
        }

        // The same for a topic given by its identifier and keys of any
        // length, against the reference copy over the raw bytes.
        #[test]
        fn the_prototype_arm_is_the_reference_over_raw_bytes(
            (draw, gate) in proptest::sample::select(DRAWS.to_vec()),
            nonce in any::<u64>(),
            id in any::<[u8; 32]>(),
            requester in proptest::collection::vec(any::<u8>(), 1..48),
            candidate in proptest::collection::vec(any::<u8>(), 1..48),
            buckets in 0usize..=64,
        ) {
            let got = edge_holds(
                Profile::Prototype,
                draw,
                &EpochContext::prototype(nonce),
                &TopicId::from_id(id),
                &PeerId::new(PublicKey::new(requester.clone())),
                &PeerId::new(PublicKey::new(candidate.clone())),
                buckets,
            );
            prop_assert_eq!(got, gate.reference(nonce, &id, &requester, &candidate, buckets));
        }

        // Under the CIP profile the entry point is `cip::gate::holds` over
        // the randomness, the identifier and the two raw keys, whatever the
        // deployment and the epoch's index, and it is symmetric in the pair.
        #[test]
        fn the_cip_arm_is_the_cip_gate_and_is_symmetric(
            randomness in any_randomness(),
            index in any::<u64>(),
            deployment in any::<u8>(),
            id in any::<[u8; 32]>(),
            a in any::<[u8; 32]>(),
            b in any::<[u8; 32]>(),
            buckets in any_buckets(),
        ) {
            let epoch = epoch_of(index, &randomness);
            let t = TopicId::from_id(id);
            let forward = edge_holds(
                cip(deployment), EdgeDraw::SymmetricPair, &epoch, &t, &key(a), &key(b), buckets,
            );
            let backward = edge_holds(
                cip(deployment), EdgeDraw::SymmetricPair, &epoch, &t, &key(b), &key(a), buckets,
            );
            let wide = u64::try_from(buckets).expect("usize fits in u64 here");
            prop_assert_eq!(forward, cip::gate::holds(&randomness, &id, &a, &b, wide));
            prop_assert_eq!(forward, backward);
        }

        // The two profiles are two gates: over a sweep of topics they
        // disagree somewhere for the same pair and randomness.
        #[test]
        fn the_two_profiles_gate_differently(
            nonce in any::<u64>(),
            a in any::<[u8; 32]>(),
            b in any::<[u8; 32]>(),
        ) {
            prop_assume!(a != b);
            let epoch = EpochContext::prototype(nonce);
            let verdicts = |profile: Profile| -> Vec<bool> {
                (0..=255u8)
                    .map(|byte| {
                        edge_holds(
                            profile,
                            EdgeDraw::SymmetricPair,
                            &epoch,
                            &TopicId::from_id([byte; 32]),
                            &key(a),
                            &key(b),
                            2,
                        )
                    })
                    .collect()
            };
            prop_assert_ne!(verdicts(Profile::Prototype), verdicts(cip(1)));
        }
    }
}
