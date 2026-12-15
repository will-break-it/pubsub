//! The parent-hash chain of a stream, checked edge by edge.
//!
//! A message names the hash of the message before it in its stream, and
//! the first message of a stream names none (CIP, "Messages"). An *edge*
//! is a pair of consecutive sequence numbers of one stream. The CIP has
//! the parent checked "against the preceding sequence number, not the most
//! recently delivered message", and only where the node holds both ends:
//! "missing boundary messages leave that chain check incomplete; they do
//! not make a valid publisher signature invalid".
//!
//! So whenever a message is accepted, [`check_edges`] looks at the edge
//! below it and the edge above it:
//!
//! - **Below.** The message at sequence number zero must name no parent.
//!   Any other must name the hash of a content the store's slot records
//!   at the sequence number before it, either of the two if there are
//!   two. With nothing recorded there the edge is unchecked.
//! - **Above.** Each body held at the next sequence number must name the
//!   hash of a content recorded at this one. With no body held there the
//!   edge is unchecked, and it is not looked at for a message the store
//!   did not record: the node does not hold this end of it.
//!
//! A failed check is a [`Conflict`], reported once per message that names
//! the wrong parent. It never refuses a message: the signature is valid,
//! and the message is delivered, stored and forwarded like any other.
//!
//! The same function serves every source of a message. The boundaries of
//! a recovered range are the edges at its ends.

use super::store::MessageStore;
use super::types::{ChainCheck, StreamKey};
use crate::crypto::MessageHash;
use crate::message::SignedMessage;

/// A message that names a parent the node does not hold at the sequence
/// number before it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Conflict {
    /// The sequence number of the message.
    pub(crate) sequence: u64,
    /// Its hash.
    pub(crate) message: MessageHash,
    /// The parent it names; `None` is the zero parent of a first message.
    pub(crate) parent_claimed: Option<MessageHash>,
    /// The hashes recorded at the sequence number before it; none for a
    /// message at sequence number zero that names a parent.
    pub(crate) predecessors: Vec<MessageHash>,
}

/// What the checks of the two edges of a message found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct EdgeReport {
    /// The conflicts to report: those found that were not reported
    /// before.
    pub(crate) conflicts: Vec<Conflict>,
    /// The state of the two edges: [`ChainCheck::Conflict`] if either
    /// failed, reported before or not; [`ChainCheck::Verified`] if both
    /// were checked and hold; [`ChainCheck::Incomplete`] otherwise.
    pub(crate) check: ChainCheck,
}

/// Check the edges below and above `message`, whose hash is `hash`, after
/// it was accepted and offered to `store`.
///
/// A conflict of `message` itself is always among those returned: a
/// message is accepted once. It is noted in the store, where the store
/// records the message, so that it is not reported again when a neighbour
/// arrives. A conflict of a message held at the next sequence number is
/// returned unless it was reported before.
pub(crate) fn check_edges(
    store: &mut MessageStore,
    message: &SignedMessage,
    hash: &MessageHash,
) -> EdgeReport {
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;
    let parent = message.plain.parent_hash.as_ref();
    let mut conflicts = Vec::new();
    let mut failed = false;

    let predecessors = sequence
        .checked_sub(1)
        .map(|before| store.slot_hashes(&stream, before));
    let below_checked = predecessors.as_ref().is_none_or(|held| !held.is_empty());
    let below_holds = match &predecessors {
        // The first message of a stream names no parent.
        None => parent.is_none(),
        Some(held) => held.is_empty() || parent.is_some_and(|named| held.contains(named)),
    };
    if !below_holds {
        failed = true;
        store.mark_conflict_reported(&stream, sequence, hash);
        conflicts.push(Conflict {
            sequence,
            message: hash.clone(),
            parent_claimed: parent.cloned(),
            predecessors: predecessors.unwrap_or_default(),
        });
    }

    // The last sequence number has no edge above it.
    let mut above_checked = sequence == u64::MAX;
    let here = store.slot_hashes(&stream, sequence);
    if let Some(after) = sequence.checked_add(1).filter(|_| here.contains(hash)) {
        let children: Vec<(MessageHash, Option<MessageHash>)> = store
            .slot_bodies(&stream, after)
            .into_iter()
            .map(|(child, body)| (child.clone(), body.plain.parent_hash.clone()))
            .collect();
        above_checked = !children.is_empty();
        for (child, named) in children {
            if named.as_ref().is_some_and(|named| here.contains(named)) {
                continue;
            }
            failed = true;
            if store.mark_conflict_reported(&stream, after, &child) {
                conflicts.push(Conflict {
                    sequence: after,
                    message: child,
                    parent_claimed: named,
                    predecessors: here.clone(),
                });
            }
        }
    }

    let check = if failed {
        ChainCheck::Conflict
    } else if below_checked && above_checked {
        ChainCheck::Verified
    } else {
        ChainCheck::Incomplete
    };
    EdgeReport { conflicts, check }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{check_edges, Conflict, EdgeReport};
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::recovery::store::MessageStore;
    use crate::recovery::types::ChainCheck;
    use crate::recovery::STORED_OVERHEAD_BYTES;
    use crate::topic::TopicId;

    /// The topic of the chain vectors of the design: the bytes 00 to 1f.
    fn topic() -> TopicId {
        let mut id = [0_u8; 32];
        for (byte, value) in id.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        TopicId::from_id(id)
    }

    /// The publisher of the vectors: the first test key of RFC 8032.
    fn publisher() -> PublisherId {
        let key = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .expect("hex");
        PublisherId::new(PublicKey::new(key))
    }

    /// The hash of a message under the CIP profile. It does not depend on
    /// the deployment.
    fn hash_of(plain: &PlainMessage) -> MessageHash {
        Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([0xd1; DeploymentId::LEN]),
        })
        .message_hash(plain)
        .expect("the message has a CIP form")
    }

    /// A message of the vectors' stream at `sequence`, with the timestamp
    /// the vectors give that sequence number. The signature is filler: a
    /// chain check reads none.
    fn message(
        sequence: u64,
        parent: Option<&MessageHash>,
        payload: &[u8],
    ) -> (MessageHash, SignedMessage) {
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: topic(),
            publisher_id: publisher(),
            parent_hash: parent.cloned(),
            sequence,
            timestamp: Timestamp::from_millis(1_700_000_000_000_u64.wrapping_add(sequence)),
            payload: MessagePayload::Opaque(payload.into()),
        };
        let hash = hash_of(&plain);
        let signed = SignedMessage {
            plain,
            signature: Signature::new(vec![0xaa; 64]),
        };
        (hash, signed)
    }

    /// The four-message chain of the design's vectors and its fork.
    struct Vectors {
        m0: (MessageHash, SignedMessage),
        m1: (MessageHash, SignedMessage),
        m2: (MessageHash, SignedMessage),
        m3: (MessageHash, SignedMessage),
        m1x: (MessageHash, SignedMessage),
        m2x: (MessageHash, SignedMessage),
    }

    fn vectors() -> Vectors {
        let m0 = message(0, None, b"m0");
        let m1 = message(1, Some(&m0.0), b"m1");
        let m2 = message(2, Some(&m1.0), b"m2");
        let m3 = message(3, Some(&m2.0), b"m3");
        let m1x = message(1, Some(&m0.0), b"m1x");
        let m2x = message(2, Some(&m1x.0), b"m2");
        Vectors {
            m0,
            m1,
            m2,
            m3,
            m1x,
            m2x,
        }
    }

    /// A store large enough that no byte bound is reached.
    fn roomy() -> MessageStore {
        MessageStore::new(1 << 40, 1 << 40)
    }

    /// Store a message and check its edges, as the acceptance point does.
    fn take(
        store: &mut MessageStore,
        (hash, message): &(MessageHash, SignedMessage),
    ) -> EdgeReport {
        store.insert(hash.clone(), message.clone(), EpochIndex::new(7), 2);
        check_edges(store, message, hash)
    }

    fn clean(check: ChainCheck) -> EdgeReport {
        EdgeReport {
            conflicts: Vec::new(),
            check,
        }
    }

    // ---- the vectors -------------------------------------------------------

    #[test]
    fn the_chain_vectors_have_their_hashes() {
        let v = vectors();
        let hex_of = |(hash, _): &(MessageHash, SignedMessage)| hex::encode(hash.as_bytes());
        assert_eq!(
            [&v.m0, &v.m1, &v.m2, &v.m3, &v.m1x, &v.m2x].map(hex_of),
            [
                "7b775a03568377bcf60d20f68bac9168a9db0b568e74f7c921bd601394bfae1a",
                "a14cd0e690bbfe1cf8729b4b0dfaa862544723747116be5a5bebe307f1172a4c",
                "c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e",
                "23b1406be2c596b1ab6c64e06cb74d232536ebc6e10bffb191a470cd16695643",
                "f2b8dd0b03dc42f9ad2560f8a0ec5f89b571069caa178824d31ef3f12e8a6983",
                "d6fed38e9de32a47d27b619f92eaf147561a2326b199cc3d0642d19cc30e3134",
            ]
        );
    }

    // The chain in order: every edge below is checked as its message
    // arrives, and holds. The edge above the newest message has no other
    // end yet.
    #[test]
    fn a_chain_taken_in_order_has_no_conflict() {
        let v = vectors();
        let mut store = roomy();
        for m in [&v.m0, &v.m1, &v.m2, &v.m3] {
            assert_eq!(take(&mut store, m), clean(ChainCheck::Incomplete));
        }
    }

    // A message that arrives between two held neighbours has both of its
    // edges checked.
    #[test]
    fn a_message_between_two_held_neighbours_is_verified() {
        let v = vectors();
        let mut store = roomy();
        assert_eq!(take(&mut store, &v.m0), clean(ChainCheck::Incomplete));
        // Neither neighbour of sequence number 2 is held.
        assert_eq!(take(&mut store, &v.m2), clean(ChainCheck::Incomplete));
        assert_eq!(take(&mut store, &v.m1), clean(ChainCheck::Verified));
        // The first message has no edge below to wait for.
        let mut store = roomy();
        take(&mut store, &v.m1);
        assert_eq!(take(&mut store, &v.m0), clean(ChainCheck::Verified));
    }

    // Appendix D 5.2: `m2x` after `m0` and `m1` names a parent the node
    // does not hold at sequence number 1. Adding `m1x` brings no second
    // conflict for `m2x`, and none for `m1x`, whose parent is `m0`.
    #[test]
    fn the_fork_of_the_vectors_is_one_conflict() {
        let v = vectors();
        let mut store = roomy();
        take(&mut store, &v.m0);
        take(&mut store, &v.m1);

        assert_eq!(
            take(&mut store, &v.m2x),
            EdgeReport {
                conflicts: vec![Conflict {
                    sequence: 2,
                    message: v.m2x.0.clone(),
                    parent_claimed: Some(v.m1x.0.clone()),
                    predecessors: vec![v.m1.0.clone()],
                }],
                check: ChainCheck::Conflict,
            }
        );
        assert_eq!(take(&mut store, &v.m1x), clean(ChainCheck::Verified));
        // The honest branch beside it holds as well.
        assert_eq!(take(&mut store, &v.m2), clean(ChainCheck::Incomplete));
        assert_eq!(take(&mut store, &v.m3), clean(ChainCheck::Incomplete));
    }

    // ---- the edge below ----------------------------------------------------

    #[test]
    fn a_first_message_that_names_a_parent_is_a_conflict() {
        let v = vectors();
        let rooted = message(0, Some(&v.m3.0), b"rooted");
        let mut store = roomy();
        assert_eq!(
            take(&mut store, &rooted),
            EdgeReport {
                conflicts: vec![Conflict {
                    sequence: 0,
                    message: rooted.0.clone(),
                    parent_claimed: Some(v.m3.0.clone()),
                    predecessors: Vec::new(),
                }],
                check: ChainCheck::Conflict,
            }
        );
    }

    #[test]
    fn a_later_message_that_names_no_parent_conflicts_with_a_held_predecessor() {
        let v = vectors();
        let orphan = message(1, None, b"orphan");
        let mut store = roomy();
        // Nothing is held before it: unchecked, and no conflict.
        assert_eq!(take(&mut store, &orphan), clean(ChainCheck::Incomplete));

        let mut store = roomy();
        take(&mut store, &v.m0);
        assert_eq!(
            take(&mut store, &orphan).conflicts,
            [Conflict {
                sequence: 1,
                message: orphan.0.clone(),
                parent_claimed: None,
                predecessors: vec![v.m0.0.clone()],
            }]
        );
    }

    // Either of two conflicting predecessors is a parent a message may
    // name.
    #[test]
    fn a_message_may_name_either_of_two_contents_before_it() {
        let v = vectors();
        for child in [&v.m2, &v.m2x] {
            let mut store = roomy();
            take(&mut store, &v.m1);
            take(&mut store, &v.m1x);
            assert_eq!(take(&mut store, child), clean(ChainCheck::Incomplete));
        }
        // A third parent is none of them, and both are shown.
        let stray = message(2, Some(&v.m0.0), b"stray");
        let mut store = roomy();
        take(&mut store, &v.m1);
        take(&mut store, &v.m1x);
        assert_eq!(
            take(&mut store, &stray).conflicts,
            [Conflict {
                sequence: 2,
                message: stray.0.clone(),
                parent_claimed: Some(v.m0.0.clone()),
                predecessors: vec![v.m1.0.clone(), v.m1x.0.clone()],
            }]
        );
    }

    // ---- the edge above ----------------------------------------------------

    // The message arrives after the one that names its place: the
    // conflict is the later message's, found now.
    #[test]
    fn a_predecessor_that_arrives_late_is_checked_against_the_message_above_it() {
        let v = vectors();
        let mut store = roomy();
        take(&mut store, &v.m0);
        assert_eq!(take(&mut store, &v.m2), clean(ChainCheck::Incomplete));
        assert_eq!(
            take(&mut store, &v.m1x),
            EdgeReport {
                conflicts: vec![Conflict {
                    sequence: 2,
                    message: v.m2.0.clone(),
                    parent_claimed: Some(v.m1.0.clone()),
                    predecessors: vec![v.m1x.0.clone()],
                }],
                check: ChainCheck::Conflict,
            }
        );
        // The parent it names arrives after all: nothing more to report,
        // and the edges of this message hold.
        assert_eq!(take(&mut store, &v.m1), clean(ChainCheck::Verified));
    }

    // Two bodies at the next sequence number are each checked.
    #[test]
    fn each_of_two_contents_above_is_checked() {
        let v = vectors();
        let mut store = roomy();
        take(&mut store, &v.m2);
        take(&mut store, &v.m2x);
        let report = take(&mut store, &v.m1);
        assert_eq!(report.check, ChainCheck::Conflict);
        assert_eq!(
            report.conflicts,
            [Conflict {
                sequence: 2,
                message: v.m2x.0.clone(),
                parent_claimed: Some(v.m1x.0.clone()),
                predecessors: vec![v.m1.0.clone()],
            }]
        );
    }

    // ---- reported once -----------------------------------------------------

    // A conflict is reported once per message that names the wrong
    // parent. Found again when another content arrives before it, it
    // still marks the check, so that a range is not reported as cleanly
    // repaired.
    #[test]
    fn a_conflict_is_reported_once_and_found_every_time() {
        let v = vectors();
        let other = message(1, Some(&v.m0.0), b"other");
        let mut store = roomy();
        take(&mut store, &v.m0);
        take(&mut store, &v.m1);
        assert_eq!(take(&mut store, &v.m2x).conflicts.len(), 1);

        assert_eq!(
            take(&mut store, &other),
            EdgeReport {
                conflicts: Vec::new(),
                check: ChainCheck::Conflict,
            }
        );
    }

    #[test]
    fn a_conflict_found_from_below_is_not_reported_again_from_above() {
        let v = vectors();
        let other = message(1, Some(&v.m0.0), b"other");
        let mut store = roomy();
        // Found from above, when the predecessor arrives.
        take(&mut store, &v.m2);
        assert_eq!(take(&mut store, &v.m1x).conflicts.len(), 1);
        assert!(take(&mut store, &other).conflicts.is_empty());
    }

    // ---- what the store does not hold --------------------------------------

    // A message the store could not keep is checked against what is held
    // before it, and reported: it is accepted once. The edge above it is
    // not looked at, the node holding nothing at this end.
    #[test]
    fn a_message_the_store_did_not_keep_is_checked_below_and_not_above() {
        let v = vectors();
        let room = 3 * (2 + STORED_OVERHEAD_BYTES);
        let mut store = MessageStore::new(room, room);
        take(&mut store, &v.m0);
        take(&mut store, &v.m2);
        let large = message(1, Some(&v.m3.0), &[0x6c; 4096]);
        store.insert(large.0.clone(), large.1.clone(), EpochIndex::new(7), 2);
        assert!(!store.contains(&large.0));

        assert_eq!(
            check_edges(&mut store, &large.1, &large.0),
            EdgeReport {
                conflicts: vec![Conflict {
                    sequence: 1,
                    message: large.0.clone(),
                    parent_claimed: Some(v.m3.0.clone()),
                    predecessors: vec![v.m0.0.clone()],
                }],
                check: ChainCheck::Conflict,
            }
        );
        // One whose parent holds: the edge above stays unchecked, and
        // `m2`, which names another parent, is not reported.
        let fitting = message(1, Some(&v.m0.0), &[0x6d; 4096]);
        store.insert(fitting.0.clone(), fitting.1.clone(), EpochIndex::new(7), 2);
        assert_eq!(
            check_edges(&mut store, &fitting.1, &fitting.0),
            clean(ChainCheck::Incomplete)
        );
    }

    #[test]
    fn the_edges_of_another_stream_are_not_looked_at() {
        let v = vectors();
        let mut store = roomy();
        take(&mut store, &v.m0);
        let mut elsewhere = v.m1.1.clone();
        elsewhere.plain.topic = TopicId::from_id([9; 32]);
        elsewhere.plain.parent_hash = None;
        let hash = hash_of(&elsewhere.plain);
        assert_eq!(
            take(&mut store, &(hash, elsewhere)),
            clean(ChainCheck::Incomplete)
        );
    }

    // ---- the end of the sequence space -------------------------------------

    #[test]
    fn the_last_sequence_number_has_no_edge_above() {
        let before = message(u64::MAX - 1, None, b"before");
        let last = message(u64::MAX, Some(&before.0), b"last");
        let mut store = roomy();
        take(&mut store, &before);
        assert_eq!(take(&mut store, &last), clean(ChainCheck::Verified));

        let mut store = roomy();
        assert_eq!(take(&mut store, &last), clean(ChainCheck::Incomplete));
    }

    // ---- any order ---------------------------------------------------------

    /// A chain of `len` messages. With `broken_at`, the message at that
    /// sequence number names a parent that is not the message before it,
    /// and the messages after it chain from it as it is.
    fn chain(len: u64, broken_at: Option<u64>) -> Vec<(MessageHash, SignedMessage)> {
        let stray = MessageHash::new([0x5a; 32]);
        let mut messages: Vec<(MessageHash, SignedMessage)> = Vec::new();
        for sequence in 0..len {
            let parent = if broken_at == Some(sequence) {
                Some(stray.clone())
            } else {
                messages.last().map(|(hash, _)| hash.clone())
            };
            messages.push(message(sequence, parent.as_ref(), b"link"));
        }
        messages
    }

    /// A chain length, an order to take some of its messages in, and a
    /// sequence number above zero in it.
    fn chain_and_order() -> impl Strategy<Value = (u64, Vec<usize>, u64)> {
        (2_u64..12).prop_flat_map(|len| {
            let all: Vec<usize> = (0..usize::try_from(len).expect("small")).collect();
            (
                Just(len),
                proptest::sample::subsequence(all.clone(), 0..=all.len()).prop_shuffle(),
                1..len,
            )
        })
    }

    proptest! {
        // A correctly chained stream, taken in any order and in any part,
        // has no conflict.
        #[test]
        fn a_correct_chain_has_no_conflict_in_any_order((len, order, _) in chain_and_order()) {
            let messages = chain(len, None);
            let mut store = roomy();
            for index in order {
                let report = take(&mut store, &messages[index]);
                prop_assert!(report.conflicts.is_empty());
                prop_assert_ne!(report.check, ChainCheck::Conflict);
            }
        }

        // One message with a wrong parent is exactly one conflict, for
        // that message, once both ends of its edge are held, in whichever
        // order they arrive; and none while either end is missing.
        #[test]
        fn one_wrong_parent_is_one_conflict_once_both_ends_are_held(
            (len, order, broken) in chain_and_order(),
        ) {
            let messages = chain(len, Some(broken));
            let child = usize::try_from(broken).expect("small");
            let both = order.contains(&child) && order.contains(&(child - 1));
            let mut store = roomy();
            let mut conflicts = Vec::new();
            for index in order {
                conflicts.extend(take(&mut store, &messages[index]).conflicts);
            }
            if both {
                prop_assert_eq!(conflicts, vec![Conflict {
                    sequence: broken,
                    message: messages[child].0.clone(),
                    parent_claimed: Some(MessageHash::new([0x5a; 32])),
                    predecessors: vec![messages[child - 1].0.clone()],
                }]);
            } else {
                prop_assert!(conflicts.is_empty());
            }
        }
    }
}
