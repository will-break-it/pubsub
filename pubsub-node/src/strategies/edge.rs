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

use sha2::{Digest, Sha256};

use crate::message::push_len_prefixed;
use crate::peer::PeerId;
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
/// the strategy seams call it: they hold the epoch as a context, not as a
/// nonce. A prototype-profile epoch's randomness is its nonce's eight
/// little-endian bytes, so the two functions agree there.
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
