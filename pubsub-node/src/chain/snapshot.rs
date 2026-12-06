//! The digest of a registry snapshot, and the accumulation of an epoch's
//! narrowings.
//!
//! Every node of an epoch has to derive it from the same snapshot. The
//! digest is 32 bytes that two nodes, or two readers of the same chain, can
//! compare to see that they did: a hash over everything the snapshot
//! holds, in one fixed layout. It is shown in a node's status and compared
//! in tests. It is not sent between nodes.
//!
//! The layout, with every integer big-endian and nothing between the parts:
//!
//! ```text
//! LP("pubsub/snapshot/v1")
//! deployment                                   28 bytes
//! cutoff                                       u64
//! t_epoch, anchor_epoch, anchor_slot           u64 each
//! 0x00                                         no pending change
//! 0x01 ‖ pending.t_epoch ‖ pending.effective_from       (u64 each) otherwise
//! u32 count of nodes, then per node in ascending key order:
//!     key (32) ‖ 0x00 active / 0x01 withdrawing ‖ u32 count of topics ‖ topic ids ascending (32 each)
//! u32 count of topics, then per topic in ascending id order:
//!     id (32) ‖ 0x00 open / (0x01 ‖ u32 count ‖ publisher keys ascending (32 each)) ‖ retention u64
//!     ‖ 0x00 live / (0x01 ‖ ends_at u64)
//! ```
//!
//! Every list is preceded by its count and every alternative by a byte that
//! says which it is, and all else has a fixed length, so two snapshots that
//! differ anywhere differ in these bytes.
//!
//! The second half of the file is the [`NarrowingAccumulator`]: the fold of
//! the policy states the chain confirms after an epoch's registration
//! cutoff into that epoch's [`Narrowings`].

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::cip::lp::lp;
use crate::cip::tags::SNAPSHOT_V1;
use crate::epoch::inputs::{Narrowings, RegistrySnapshot};
use crate::topic::TopicId;
use crate::topic_registry::PublicationPolicy;

/// The byte that stands for the first of two alternatives: no pending
/// change, an active entry, an open topic, a topic with no end.
const FIRST: u8 = 0x00;

/// The byte that stands for the second of two alternatives: a pending
/// change, a withdrawing entry, a restricted topic, a topic with an end.
const SECOND: u8 = 0x01;

/// The digest of `snapshot`: SHA-256 over the layout at the head of this
/// file. The snapshot's own `digest` field is not read.
///
/// `None` when the snapshot has no such layout: a node key or a publisher
/// key is not 32 bytes long, a topic is identified by a name and not by a
/// 32-byte identifier, or a list has more elements than 32 bits can count.
/// A snapshot the chain reader builds never has any of these.
#[must_use]
pub fn snapshot_digest(snapshot: &RegistrySnapshot) -> Option<[u8; 32]> {
    let mut hash = Sha256::new();
    write_layout(snapshot, &mut hash)?;
    Some(hash.finalize().into())
}

/// Where the bytes of the layout go: into the hash, and in the tests into a
/// vector. The digest is over a snapshot's whole content, and a copy of that
/// content in memory is not needed to hash it.
trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

impl Sink for Sha256 {
    fn put(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// Writes the layout of `snapshot` to `out`. `None`, with `out` left
/// holding a part of the layout, when the snapshot has none.
fn write_layout(snapshot: &RegistrySnapshot, out: &mut impl Sink) -> Option<()> {
    out.put(&lp(SNAPSHOT_V1));
    out.put(snapshot.deployment.as_bytes());
    out.put(&snapshot.cutoff.0.to_be_bytes());

    let schedule = &snapshot.schedule;
    out.put(&schedule.t_epoch().to_be_bytes());
    out.put(&schedule.anchor_epoch().to_be_bytes());
    out.put(&schedule.anchor_slot().0.to_be_bytes());
    match schedule.pending() {
        None => out.put(&[FIRST]),
        Some(change) => {
            out.put(&[SECOND]);
            out.put(&change.t_epoch.to_be_bytes());
            out.put(&change.effective_from.to_be_bytes());
        }
    }

    // A map's order is that of its keys, and keys of one length order as
    // their bytes do, so each list below is written ascending. A key of
    // another length, or a topic that is a name, ends the layout.
    out.put(&count(snapshot.nodes.len())?);
    for (key, record) in &snapshot.nodes {
        out.put(key.ed25519_bytes()?);
        out.put(&[if record.active { FIRST } else { SECOND }]);
        out.put(&count(record.topics.len())?);
        for topic in &record.topics {
            out.put(topic.id()?);
        }
    }

    out.put(&count(snapshot.topics.len())?);
    for (topic, record) in &snapshot.topics {
        out.put(topic.id()?);
        match &record.policy {
            PublicationPolicy::Open => out.put(&[FIRST]),
            PublicationPolicy::Restricted(publishers) => {
                out.put(&[SECOND]);
                out.put(&count(publishers.len())?);
                for publisher in publishers {
                    out.put(publisher.ed25519_bytes()?);
                }
            }
        }
        out.put(&record.retention.to_be_bytes());
        match record.ends_at {
            None => out.put(&[FIRST]),
            Some(end) => {
                out.put(&[SECOND]);
                out.put(&end.to_be_bytes());
            }
        }
    }
    Some(())
}

/// The number of elements of a list as the layout writes it, or `None` if
/// 32 bits cannot hold it.
fn count(elements: usize) -> Option<[u8; 4]> {
    u32::try_from(elements).ok().map(u32::to_be_bytes)
}

/// The narrowings of one epoch, built up from the policy states the chain
/// confirms after the epoch's registration cutoff.
///
/// The reader keeps one accumulator for each epoch it has prepared and
/// [observes](Self::observe) every such state in it. The narrowings depend
/// only on which states were observed for which topic: not on their order,
/// and not on how they were divided among the reader's polls of the chain.
#[derive(Clone, Debug, Default)]
pub struct NarrowingAccumulator {
    narrowings: Arc<Narrowings>,
}

impl NarrowingAccumulator {
    /// An accumulator that has observed nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes into account that the chain has confirmed `policy` as the
    /// publication policy of `topic`: a transaction after the epoch's
    /// cutoff created the topic entry that counts, with this policy.
    pub fn observe(&mut self, topic: &TopicId, policy: &PublicationPolicy) {
        // A map handed out by `current` and still held elsewhere is left as
        // it was: the change is made to a copy.
        Arc::make_mut(&mut self.narrowings)
            .entry(topic.clone())
            .or_default()
            .observe(policy);
    }

    /// The narrowings of everything observed so far. A later observation
    /// does not change a map this has returned.
    #[must_use]
    pub fn current(&self) -> Arc<Narrowings> {
        Arc::clone(&self.narrowings)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::str::FromStr;
    use std::sync::Arc;

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{count, snapshot_digest, write_layout, NarrowingAccumulator, Sink};
    use crate::chain::{PendingChange, Slot};
    use crate::crypto::PublicKey;
    use crate::epoch::inputs::{
        Narrowings, NodeRecord, RegistrySnapshot, TipNarrowing, TopicRecord,
    };
    use crate::epoch::{EpochIndex, EpochSchedule};
    use crate::profile::DeploymentId;
    use crate::topic::TopicId;
    use crate::topic_registry::{OpenRule, PublicationPolicy};

    impl Sink for Vec<u8> {
        fn put(&mut self, bytes: &[u8]) {
            self.extend_from_slice(bytes);
        }
    }

    /// The bytes the digest of `snapshot` is taken over.
    fn preimage(snapshot: &RegistrySnapshot) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        write_layout(snapshot, &mut out)?;
        Some(out)
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn unhex(hex: &str) -> Vec<u8> {
        hex::decode(hex).expect("the vector is hexadecimal")
    }

    // ---- builders -----------------------------------------------------------

    fn key(bytes: [u8; 32]) -> PublicKey {
        PublicKey::new(bytes.to_vec())
    }

    fn topic(bytes: [u8; 32]) -> TopicId {
        TopicId::from_id(bytes)
    }

    fn schedule(
        t_epoch: u64,
        anchor_epoch: u64,
        anchor_slot: u64,
        pending: Option<(u64, u64)>,
    ) -> EpochSchedule {
        EpochSchedule::new(
            EpochIndex::new(anchor_epoch),
            Slot(anchor_slot),
            t_epoch,
            pending.map(|(t_epoch, effective_from)| PendingChange {
                t_epoch,
                effective_from: EpochIndex::new(effective_from),
            }),
        )
        .expect("a schedule the rules allow")
    }

    fn node(active: bool, topics: &[[u8; 32]]) -> NodeRecord {
        NodeRecord {
            active,
            topics: topics.iter().copied().map(topic).collect(),
        }
    }

    fn restricted(publishers: &[[u8; 32]]) -> PublicationPolicy {
        PublicationPolicy::Restricted(publishers.iter().copied().map(key).collect())
    }

    fn topic_record(
        policy: PublicationPolicy,
        retention: u64,
        ends_at: Option<u64>,
    ) -> TopicRecord {
        TopicRecord {
            policy,
            retention,
            ends_at: ends_at.map(EpochIndex::new),
        }
    }

    /// The bytes `start`, `start + step`, `start + 2 × step`, …, each modulo
    /// 256.
    fn seq<const N: usize>(start: u8, step: u8) -> [u8; N] {
        std::array::from_fn(|i| {
            let i = u8::try_from(i).expect("an index below 256");
            start.wrapping_add(step.wrapping_mul(i))
        })
    }

    // ---- vectors ------------------------------------------------------------
    //
    // The preimages and their digests were computed outside the crate, by a
    // script of a dozen lines over the layout as the design states it: the
    // first three before the function existed, the fourth when a change to
    // the function showed that the others have as many nodes as topics. The
    // first is the design's vector.

    const DESIGN_PREIMAGE: &str = concat!(
        "000000127075627375622f736e617073686f742f7631", // LP("pubsub/snapshot/v1")
        "22222222222222222222222222222222222222222222222222222222", // deployment
        "0000000000001388",                             // cutoff 5000
        "0000000000000e10",                             // t_epoch 3600
        "0000000000000000",                             // anchor_epoch 0
        "00000000000003e8",                             // anchor_slot 1000
        "010000000000001c200000000000000005",           // pending: 7200 slots from epoch 5
        "00000002",                                     // two nodes
        "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", // node a1
        "00",                                           // active
        "00000002",                                     // two topics
        "0101010101010101010101010101010101010101010101010101010101010101",
        "0202020202020202020202020202020202020202020202020202020202020202",
        "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2", // node a2
        "01",                                                               // withdrawing
        "00000001",                                                         // one topic
        "0101010101010101010101010101010101010101010101010101010101010101",
        "00000002",                                                         // two topics
        "0101010101010101010101010101010101010101010101010101010101010101", // topic 01
        "0100000001",                                                       // restricted to one key
        "0909090909090909090909090909090909090909090909090909090909090909",
        "0000000000000002",   // retention 2
        "010000000000000009", // ends at epoch 9
        "0202020202020202020202020202020202020202020202020202020202020202", // topic 02
        "00",                 // open
        "0000000000000001",   // retention 1
        "00",                 // no end
    );
    const DESIGN_DIGEST: &str = "b03787af423896b28735490924e8d89548d6eb214b861ef014f15867596170f2";

    /// The snapshot of the design's vector, built with the later entry of
    /// each list first.
    fn design_snapshot() -> RegistrySnapshot {
        let mut nodes = BTreeMap::new();
        nodes.insert(key([0xa2; 32]), node(false, &[[1; 32]]));
        nodes.insert(key([0xa1; 32]), node(true, &[[2; 32], [1; 32]]));
        let mut topics = BTreeMap::new();
        topics.insert(
            topic([2; 32]),
            topic_record(PublicationPolicy::Open, 1, None),
        );
        topics.insert(
            topic([1; 32]),
            topic_record(restricted(&[[9; 32]]), 2, Some(9)),
        );
        RegistrySnapshot {
            deployment: DeploymentId::from_script_hash([0x22; 28]),
            cutoff: Slot(5000),
            schedule: schedule(3600, 0, 1000, Some((7200, 5))),
            nodes,
            topics,
            digest: [0; 32],
        }
    }

    #[test]
    fn the_design_vector() {
        let expected = unhex(DESIGN_PREIMAGE);
        assert_eq!(expected.len(), 405);
        // The vector is consistent in itself, whatever the code does.
        assert_eq!(sha256(&expected), unhex(DESIGN_DIGEST)[..]);

        let snapshot = design_snapshot();
        assert_eq!(preimage(&snapshot), Some(expected));
        assert_eq!(
            snapshot_digest(&snapshot).map(|digest| digest.to_vec()),
            Some(unhex(DESIGN_DIGEST))
        );
    }

    /// A second vector: no byte of a field repeats, no pending change, a
    /// node with no topic, a restricted topic that lists nobody, and the
    /// first and the last epoch as ends.
    const SECOND_PREIMAGE: &str = concat!(
        "000000127075627375622f736e617073686f742f7631", // LP("pubsub/snapshot/v1")
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b", // deployment
        "0102030405060708",                             // cutoff
        "1112131415161718",                             // t_epoch
        "2122232425262728",                             // anchor_epoch
        "3132333435363738",                             // anchor_slot
        "00",                                           // no pending change
        "00000003",                                     // three nodes
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f", // node 40..
        "00",                                           // active
        "00000000",                                     // no topic
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", // node 80..
        "01",                                           // withdrawing
        "00000002",                                     // two topics, ascending
        "000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d",
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0",
        "c0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0afaeadacabaaa9a8a7a6a5a4a3a2a1", // node c0..
        "00",                                                               // active
        "00000001",                                                         // one topic
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "00000003",                                                         // three topics
        "000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d", // topic 00..
        "00",                                                               // open
        "4142434445464748",                                                 // retention
        "00",                                                               // no end
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f", // topic 10..
        "0100000002", // restricted to two keys, ascending
        "050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de",
        "e0dddad7d4d1cecbc8c5c2bfbcb9b6b3b0adaaa7a4a19e9b9895928f8c898683",
        "ffffffffffffffff",   // retention
        "01ffffffffffffffff", // ends at the last epoch
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0", // topic ff..
        "0100000000",         // restricted to nobody
        "0000000000000001",   // retention 1
        "010000000000000000", // ends at epoch 0
    );
    const SECOND_DIGEST: &str = "3e522ed438e4ee14981b8c78d006b45b8439060f7a175f4fc9fc84a42f5656d4";

    #[test]
    fn a_vector_in_which_no_byte_of_a_field_repeats() {
        let expected = unhex(SECOND_PREIMAGE);
        assert_eq!(expected.len(), 512);
        assert_eq!(sha256(&expected), unhex(SECOND_DIGEST)[..]);

        let (k1, k2, k3) = (seq(0x40, 1), seq(0x80, 1), seq(0xc0, 0xff));
        let (t1, t2, t3) = (seq(0x00, 3), seq(0xff, 0xff), seq(0x10, 1));
        let (p1, p2) = (seq(0x05, 7), seq(0xe0, 0xfd));
        let mut nodes = BTreeMap::new();
        nodes.insert(key(k3), node(true, &[t3]));
        nodes.insert(key(k1), node(true, &[]));
        nodes.insert(key(k2), node(false, &[t2, t1]));
        let mut topics = BTreeMap::new();
        topics.insert(topic(t2), topic_record(restricted(&[]), 1, Some(0)));
        topics.insert(
            topic(t3),
            topic_record(restricted(&[p2, p1]), u64::MAX, Some(u64::MAX)),
        );
        topics.insert(
            topic(t1),
            topic_record(PublicationPolicy::Open, 0x4142_4344_4546_4748, None),
        );
        let snapshot = RegistrySnapshot {
            deployment: DeploymentId::from_script_hash(seq(0, 1)),
            cutoff: Slot(0x0102_0304_0506_0708),
            schedule: schedule(
                0x1112_1314_1516_1718,
                0x2122_2324_2526_2728,
                0x3132_3334_3536_3738,
                None,
            ),
            nodes,
            topics,
            digest: [0; 32],
        };
        assert_eq!(preimage(&snapshot), Some(expected));
        assert_eq!(
            snapshot_digest(&snapshot).map(|digest| digest.to_vec()),
            Some(unhex(SECOND_DIGEST))
        );
    }

    const EMPTY_PREIMAGE: &str = concat!(
        "000000127075627375622f736e617073686f742f7631", // LP("pubsub/snapshot/v1")
        "22222222222222222222222222222222222222222222222222222222", // deployment
        "0000000000000000",                             // cutoff 0
        "0000000000000001",                             // t_epoch 1
        "0000000000000000",                             // anchor_epoch 0
        "0000000000000000",                             // anchor_slot 0
        "00",                                           // no pending change
        "00000000",                                     // no node
        "00000000",                                     // no topic
    );
    const EMPTY_DIGEST: &str = "0c008406f35cedd4ccf597e14705125f23a245a4bbb2939983332da9480f12f0";

    fn empty_snapshot() -> RegistrySnapshot {
        RegistrySnapshot {
            deployment: DeploymentId::from_script_hash([0x22; 28]),
            cutoff: Slot(0),
            schedule: schedule(1, 0, 0, None),
            nodes: BTreeMap::new(),
            topics: BTreeMap::new(),
            digest: [0; 32],
        }
    }

    #[test]
    fn a_snapshot_with_no_node_and_no_topic_has_a_digest() {
        let expected = unhex(EMPTY_PREIMAGE);
        assert_eq!(expected.len(), 91);
        assert_eq!(sha256(&expected), unhex(EMPTY_DIGEST)[..]);

        let snapshot = empty_snapshot();
        assert_eq!(preimage(&snapshot), Some(expected));
        assert_eq!(
            snapshot_digest(&snapshot).map(|digest| digest.to_vec()),
            Some(unhex(EMPTY_DIGEST))
        );
    }

    /// One node that lists one topic, and no topic entry: the two counts of
    /// the layout differ.
    const ONE_NODE_PREIMAGE: &str = concat!(
        "000000127075627375622f736e617073686f742f7631", // LP("pubsub/snapshot/v1")
        "22222222222222222222222222222222222222222222222222222222", // deployment
        "0000000000000000",                             // cutoff 0
        "0000000000000001",                             // t_epoch 1
        "0000000000000000",                             // anchor_epoch 0
        "0000000000000000",                             // anchor_slot 0
        "00",                                           // no pending change
        "00000001",                                     // one node
        "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", // node a1
        "00",                                           // active
        "00000001",                                     // one topic
        "0101010101010101010101010101010101010101010101010101010101010101",
        "00000000", // no topic entry
    );
    const ONE_NODE_DIGEST: &str =
        "b2afbd449d5444203100f2c2b5b224328f4432120343e1bb0b26a8d9a137a902";

    #[test]
    fn a_snapshot_with_a_node_and_no_topic_entry() {
        let expected = unhex(ONE_NODE_PREIMAGE);
        assert_eq!(expected.len(), 160);
        assert_eq!(sha256(&expected), unhex(ONE_NODE_DIGEST)[..]);

        let mut snapshot = empty_snapshot();
        snapshot
            .nodes
            .insert(key([0xa1; 32]), node(true, &[[1; 32]]));
        assert_eq!(preimage(&snapshot), Some(expected));
        assert_eq!(
            snapshot_digest(&snapshot).map(|digest| digest.to_vec()),
            Some(unhex(ONE_NODE_DIGEST))
        );
    }

    #[test]
    fn the_digest_does_not_read_the_digest_field() {
        let mut snapshot = design_snapshot();
        let digest = snapshot_digest(&snapshot).expect("a digest");
        snapshot.digest = digest;
        assert_eq!(snapshot_digest(&snapshot), Some(digest));
        snapshot.digest = [0xff; 32];
        assert_eq!(snapshot_digest(&snapshot), Some(digest));
    }

    // ---- a snapshot with no layout ------------------------------------------

    #[test]
    fn a_node_key_that_is_not_32_bytes_leaves_no_digest() {
        for len in [0, 1, 31, 33, 64] {
            let mut snapshot = design_snapshot();
            snapshot
                .nodes
                .insert(PublicKey::new(vec![0xa3; len]), node(true, &[]));
            assert_eq!(snapshot_digest(&snapshot), None, "{len}");
            assert_eq!(preimage(&snapshot), None, "{len}");
        }
        // With 32 bytes the same entry has one.
        let mut snapshot = design_snapshot();
        snapshot.nodes.insert(key([0xa3; 32]), node(true, &[]));
        assert!(snapshot_digest(&snapshot).is_some());
    }

    #[test]
    fn a_publisher_key_that_is_not_32_bytes_leaves_no_digest() {
        for len in [0, 31, 33] {
            let mut snapshot = design_snapshot();
            let listed = [PublicKey::new(vec![9; len]), key([8; 32])];
            snapshot.topics.insert(
                topic([3; 32]),
                topic_record(
                    PublicationPolicy::Restricted(listed.into_iter().collect()),
                    1,
                    None,
                ),
            );
            assert_eq!(snapshot_digest(&snapshot), None, "{len}");
        }
        // With 32 bytes the same entry has one.
        let mut snapshot = design_snapshot();
        snapshot.topics.insert(
            topic([3; 32]),
            topic_record(restricted(&[[9; 32], [8; 32]]), 1, None),
        );
        assert!(snapshot_digest(&snapshot).is_some());
    }

    /// A name of exactly 32 bytes has the bytes of an identifier and is not
    /// one.
    fn names() -> [TopicId; 2] {
        [
            TopicId::from_str("governance").expect("a name"),
            TopicId::from_str(&"t".repeat(32)).expect("a name"),
        ]
    }

    #[test]
    fn a_topic_entry_under_a_name_leaves_no_digest() {
        for name in names() {
            let mut snapshot = design_snapshot();
            snapshot
                .topics
                .insert(name.clone(), topic_record(PublicationPolicy::Open, 1, None));
            assert_eq!(snapshot_digest(&snapshot), None, "{name}");
        }
        // Under the identifier with the bytes of the second name it has one.
        let mut snapshot = design_snapshot();
        snapshot.topics.insert(
            topic([b't'; 32]),
            topic_record(PublicationPolicy::Open, 1, None),
        );
        assert!(snapshot_digest(&snapshot).is_some());
    }

    #[test]
    fn a_node_that_lists_a_name_leaves_no_digest() {
        let listing = |listed: TopicId| {
            let mut snapshot = design_snapshot();
            snapshot
                .nodes
                .get_mut(&key([0xa1; 32]))
                .expect("the entry")
                .topics
                .insert(listed);
            snapshot_digest(&snapshot)
        };
        for name in names() {
            assert_eq!(listing(name.clone()), None, "{name}");
        }
        assert!(listing(topic([b't'; 32])).is_some());
    }

    #[test]
    fn a_count_is_four_bytes_and_stops_at_32_bits() {
        assert_eq!(count(0), Some([0, 0, 0, 0]));
        assert_eq!(count(1), Some([0, 0, 0, 1]));
        assert_eq!(count(0x0102_0304), Some([1, 2, 3, 4]));
        let last = usize::try_from(u32::MAX).expect("a pointer of at least 32 bits");
        assert_eq!(count(last), Some([0xff; 4]));
        if let Some(beyond) = last.checked_add(1) {
            assert_eq!(count(beyond), None);
        }
        assert_eq!(count(usize::MAX).is_some(), usize::MAX == last);
    }

    // ---- a snapshot as raw bytes, and the layout written a second time ------

    /// A snapshot's content as plain bytes and numbers, each list in the
    /// order in which it is to be inserted. Keys and identifiers are
    /// distinct within a list.
    #[derive(Clone, Debug)]
    struct Raw {
        deployment: [u8; 28],
        cutoff: u64,
        t_epoch: u64,
        anchor_epoch: u64,
        anchor_slot: u64,
        pending: Option<(u64, u64)>,
        nodes: Vec<RawNode>,
        topics: Vec<RawTopic>,
    }

    /// A node entry: its key, whether it is active, the topics it lists.
    type RawNode = ([u8; 32], bool, Vec<[u8; 32]>);

    /// A topic entry: its identifier, the publishers it lists if it is
    /// restricted, its retention, its end.
    type RawTopic = ([u8; 32], Option<Vec<[u8; 32]>>, u64, Option<u64>);

    impl Raw {
        /// The snapshot, with every list inserted in the order it has here.
        fn snapshot(&self) -> RegistrySnapshot {
            let mut nodes = BTreeMap::new();
            for (id, active, listed) in &self.nodes {
                let mut topics = BTreeSet::new();
                for id in listed {
                    topics.insert(topic(*id));
                }
                nodes.insert(
                    key(*id),
                    NodeRecord {
                        active: *active,
                        topics,
                    },
                );
            }
            let mut topics = BTreeMap::new();
            for (id, publishers, retention, ends_at) in &self.topics {
                let policy = match publishers {
                    None => PublicationPolicy::Open,
                    Some(listed) => {
                        let mut keys = BTreeSet::new();
                        for id in listed {
                            keys.insert(key(*id));
                        }
                        PublicationPolicy::Restricted(keys)
                    }
                };
                topics.insert(topic(*id), topic_record(policy, *retention, *ends_at));
            }
            RegistrySnapshot {
                deployment: DeploymentId::from_script_hash(self.deployment),
                cutoff: Slot(self.cutoff),
                schedule: schedule(
                    self.t_epoch,
                    self.anchor_epoch,
                    self.anchor_slot,
                    self.pending,
                ),
                nodes,
                topics,
                digest: [0; 32],
            }
        }

        /// The layout, written here a second time from the raw bytes, with
        /// every list sorted by this function and by nothing else.
        fn layout(&self) -> Vec<u8> {
            fn sorted(ids: &[[u8; 32]]) -> Vec<[u8; 32]> {
                let mut ids = ids.to_vec();
                ids.sort_unstable();
                ids
            }
            fn u32_of(len: usize) -> [u8; 4] {
                u32::try_from(len).expect("a short list").to_be_bytes()
            }

            let mut out = Vec::new();
            out.extend_from_slice(&[0, 0, 0, 18]);
            out.extend_from_slice(b"pubsub/snapshot/v1");
            out.extend_from_slice(&self.deployment);
            for number in [
                self.cutoff,
                self.t_epoch,
                self.anchor_epoch,
                self.anchor_slot,
            ] {
                out.extend_from_slice(&number.to_be_bytes());
            }
            match self.pending {
                None => out.push(0),
                Some((t_epoch, effective_from)) => {
                    out.push(1);
                    out.extend_from_slice(&t_epoch.to_be_bytes());
                    out.extend_from_slice(&effective_from.to_be_bytes());
                }
            }

            let mut nodes = self.nodes.clone();
            nodes.sort_unstable_by_key(|(id, _, _)| *id);
            out.extend_from_slice(&u32_of(nodes.len()));
            for (id, active, listed) in &nodes {
                out.extend_from_slice(id);
                out.push(u8::from(!*active));
                out.extend_from_slice(&u32_of(listed.len()));
                for id in sorted(listed) {
                    out.extend_from_slice(&id);
                }
            }

            let mut topics = self.topics.clone();
            topics.sort_unstable_by_key(|(id, _, _, _)| *id);
            out.extend_from_slice(&u32_of(topics.len()));
            for (id, publishers, retention, ends_at) in &topics {
                out.extend_from_slice(id);
                match publishers {
                    None => out.push(0),
                    Some(listed) => {
                        out.push(1);
                        out.extend_from_slice(&u32_of(listed.len()));
                        for id in sorted(listed) {
                            out.extend_from_slice(&id);
                        }
                    }
                }
                out.extend_from_slice(&retention.to_be_bytes());
                match ends_at {
                    None => out.push(0),
                    Some(end) => {
                        out.push(1);
                        out.extend_from_slice(&end.to_be_bytes());
                    }
                }
            }
            out
        }

        /// The same content with every list in another order: reversed,
        /// then turned by `by` places.
        fn reordered(&self, by: usize) -> Self {
            fn turn<T: Clone>(list: &[T], by: usize) -> Vec<T> {
                let mut list: Vec<T> = list.iter().rev().cloned().collect();
                if !list.is_empty() {
                    let by = by % list.len();
                    list.rotate_left(by);
                }
                list
            }
            Self {
                nodes: turn(&self.nodes, by)
                    .into_iter()
                    .map(|(id, active, listed)| (id, active, turn(&listed, by)))
                    .collect(),
                topics: turn(&self.topics, by)
                    .into_iter()
                    .map(|(id, publishers, retention, ends_at)| {
                        (
                            id,
                            publishers.map(|listed| turn(&listed, by)),
                            retention,
                            ends_at,
                        )
                    })
                    .collect(),
                ..self.clone()
            }
        }
    }

    /// A key or an identifier. Some share all but their first or their
    /// last byte, so that their order is decided there.
    fn any_id() -> impl Strategy<Value = [u8; 32]> {
        prop_oneof![
            any::<[u8; 32]>(),
            (0_u8..3, 0_u8..3).prop_map(|(most, last)| {
                let mut id = [most; 32];
                id[31] = last;
                id
            }),
            (0_u8..3).prop_map(|first| {
                let mut id = [0xff; 32];
                id[0] = first;
                id
            }),
        ]
    }

    /// Up to `max` distinct identifiers, in any order.
    fn any_ids(max: usize) -> impl Strategy<Value = Vec<[u8; 32]>> {
        prop::collection::btree_set(any_id(), 0..=max)
            .prop_map(|ids| ids.into_iter().collect::<Vec<_>>())
            .prop_shuffle()
    }

    fn any_nodes() -> impl Strategy<Value = Vec<RawNode>> {
        prop::collection::btree_map(any_id(), (any::<bool>(), any_ids(4)), 0..6)
            .prop_map(|nodes| {
                nodes
                    .into_iter()
                    .map(|(id, (active, listed))| (id, active, listed))
                    .collect::<Vec<_>>()
            })
            .prop_shuffle()
    }

    fn any_topics() -> impl Strategy<Value = Vec<RawTopic>> {
        prop::collection::btree_map(
            any_id(),
            (
                prop::option::of(any_ids(4)),
                any::<u64>(),
                prop::option::of(any::<u64>()),
            ),
            0..6,
        )
        .prop_map(|topics| {
            topics
                .into_iter()
                .map(|(id, (publishers, retention, ends_at))| (id, publishers, retention, ends_at))
                .collect::<Vec<_>>()
        })
        .prop_shuffle()
    }

    /// An anchor epoch and an announced change that takes effect after it,
    /// or none.
    fn any_anchor_and_pending() -> impl Strategy<Value = (u64, Option<(u64, u64)>)> {
        (any::<u64>(), prop::option::of((1..=u64::MAX, any::<u64>()))).prop_map(
            |(anchor_epoch, pending)| {
                let pending = pending.and_then(|(t_epoch, distance)| {
                    let room = u64::MAX - anchor_epoch;
                    (room > 0).then(|| (t_epoch, anchor_epoch + 1 + distance % room))
                });
                (anchor_epoch, pending)
            },
        )
    }

    fn any_raw() -> impl Strategy<Value = Raw> {
        (
            any::<[u8; 28]>(),
            any::<u64>(),
            1..=u64::MAX,
            any_anchor_and_pending(),
            any::<u64>(),
            any_nodes(),
            any_topics(),
        )
            .prop_map(
                |(
                    deployment,
                    cutoff,
                    t_epoch,
                    (anchor_epoch, pending),
                    anchor_slot,
                    nodes,
                    topics,
                )| {
                    Raw {
                        deployment,
                        cutoff,
                        t_epoch,
                        anchor_epoch,
                        anchor_slot,
                        pending,
                        nodes,
                        topics,
                    }
                },
            )
    }

    // ---- one change at a time -----------------------------------------------

    /// One change to one field of a snapshot.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Change {
        Deployment,
        Cutoff,
        EpochLength,
        AnchorEpoch,
        AnchorSlot,
        PendingPresence,
        PendingLength,
        PendingEffectiveFrom,
        NodeAdded,
        NodeRemoved,
        NodeKey,
        NodeState,
        NodeTopicAdded,
        NodeTopicRemoved,
        TopicAdded,
        TopicRemoved,
        TopicIdentifier,
        PolicyKind,
        PublisherAdded,
        PublisherRemoved,
        Retention,
        EndPresence,
        EndEpoch,
    }

    const CHANGES: [Change; 23] = [
        Change::Deployment,
        Change::Cutoff,
        Change::EpochLength,
        Change::AnchorEpoch,
        Change::AnchorSlot,
        Change::PendingPresence,
        Change::PendingLength,
        Change::PendingEffectiveFrom,
        Change::NodeAdded,
        Change::NodeRemoved,
        Change::NodeKey,
        Change::NodeState,
        Change::NodeTopicAdded,
        Change::NodeTopicRemoved,
        Change::TopicAdded,
        Change::TopicRemoved,
        Change::TopicIdentifier,
        Change::PolicyKind,
        Change::PublisherAdded,
        Change::PublisherRemoved,
        Change::Retention,
        Change::EndPresence,
        Change::EndEpoch,
    ];

    /// What a change is made with: where in a list, which bit of a number,
    /// and a key or identifier the snapshot does not hold yet.
    #[derive(Clone, Copy, Debug)]
    struct With {
        place: usize,
        bit: u32,
        fresh: [u8; 32],
    }

    impl With {
        /// `number` with one bit changed.
        fn other(self, number: u64) -> u64 {
            number ^ (1 << (self.bit % 64))
        }

        /// One of `candidates`, or `None` if there is none.
        fn one_of<T: Clone>(self, candidates: &[T]) -> Option<T> {
            if candidates.is_empty() {
                None
            } else {
                Some(candidates[self.place % candidates.len()].clone())
            }
        }
    }

    impl Change {
        /// `snapshot` with this one change made. `None` if the snapshot
        /// has no place for the change (no node to remove, no restricted
        /// topic to list a publisher on) or the changed schedule is not
        /// one the rules allow.
        #[allow(clippy::too_many_lines)] // one arm for each of 23 changes
        fn apply(self, snapshot: &RegistrySnapshot, with: With) -> Option<RegistrySnapshot> {
            let mut changed = snapshot.clone();
            let old = &snapshot.schedule;
            let reschedule = |t_epoch: u64,
                              anchor_epoch: u64,
                              anchor_slot: u64,
                              pending: Option<PendingChange>| {
                EpochSchedule::new(
                    EpochIndex::new(anchor_epoch),
                    Slot(anchor_slot),
                    t_epoch,
                    pending,
                )
                .ok()
            };
            let node_keys: Vec<PublicKey> = snapshot.nodes.keys().cloned().collect();
            let topic_ids: Vec<TopicId> = snapshot.topics.keys().cloned().collect();
            match self {
                Self::Deployment => {
                    let mut bytes = *snapshot.deployment.as_bytes();
                    bytes[with.place % bytes.len()] ^= 1 << (with.bit % 8);
                    changed.deployment = DeploymentId::from_script_hash(bytes);
                }
                Self::Cutoff => changed.cutoff = Slot(with.other(snapshot.cutoff.0)),
                Self::EpochLength => {
                    changed.schedule = reschedule(
                        with.other(old.t_epoch()),
                        old.anchor_epoch().get(),
                        old.anchor_slot().0,
                        old.pending(),
                    )?;
                }
                Self::AnchorEpoch => {
                    changed.schedule = reschedule(
                        old.t_epoch(),
                        with.other(old.anchor_epoch().get()),
                        old.anchor_slot().0,
                        old.pending(),
                    )?;
                }
                Self::AnchorSlot => {
                    changed.schedule = reschedule(
                        old.t_epoch(),
                        old.anchor_epoch().get(),
                        with.other(old.anchor_slot().0),
                        old.pending(),
                    )?;
                }
                Self::PendingPresence => {
                    let pending = match old.pending() {
                        Some(_) => None,
                        None => Some(PendingChange {
                            t_epoch: u64::from(with.bit) + 1,
                            effective_from: old.anchor_epoch().checked_next()?,
                        }),
                    };
                    changed.schedule = reschedule(
                        old.t_epoch(),
                        old.anchor_epoch().get(),
                        old.anchor_slot().0,
                        pending,
                    )?;
                }
                Self::PendingLength => {
                    let pending = old.pending()?;
                    changed.schedule = reschedule(
                        old.t_epoch(),
                        old.anchor_epoch().get(),
                        old.anchor_slot().0,
                        Some(PendingChange {
                            t_epoch: with.other(pending.t_epoch),
                            ..pending
                        }),
                    )?;
                }
                Self::PendingEffectiveFrom => {
                    let pending = old.pending()?;
                    changed.schedule = reschedule(
                        old.t_epoch(),
                        old.anchor_epoch().get(),
                        old.anchor_slot().0,
                        Some(PendingChange {
                            effective_from: EpochIndex::new(
                                with.other(pending.effective_from.get()),
                            ),
                            ..pending
                        }),
                    )?;
                }
                Self::NodeAdded => {
                    let fresh = key(with.fresh);
                    if snapshot.nodes.contains_key(&fresh) {
                        return None;
                    }
                    changed.nodes.insert(fresh, node(with.bit % 2 == 0, &[]));
                }
                Self::NodeRemoved => {
                    changed.nodes.remove(&with.one_of(&node_keys)?);
                }
                Self::NodeKey => {
                    let fresh = key(with.fresh);
                    if snapshot.nodes.contains_key(&fresh) {
                        return None;
                    }
                    let record = changed.nodes.remove(&with.one_of(&node_keys)?)?;
                    changed.nodes.insert(fresh, record);
                }
                Self::NodeState => {
                    let record = changed.nodes.get_mut(&with.one_of(&node_keys)?)?;
                    record.active = !record.active;
                }
                Self::NodeTopicAdded => {
                    let record = changed.nodes.get_mut(&with.one_of(&node_keys)?)?;
                    if !record.topics.insert(topic(with.fresh)) {
                        return None;
                    }
                }
                Self::NodeTopicRemoved => {
                    let listing: Vec<(PublicKey, TopicId)> = snapshot
                        .nodes
                        .iter()
                        .flat_map(|(key, record)| {
                            record
                                .topics
                                .iter()
                                .map(|topic| (key.clone(), topic.clone()))
                        })
                        .collect();
                    let (node_key, listed) = with.one_of(&listing)?;
                    changed.nodes.get_mut(&node_key)?.topics.remove(&listed);
                }
                Self::TopicAdded => {
                    let fresh = topic(with.fresh);
                    if snapshot.topics.contains_key(&fresh) {
                        return None;
                    }
                    changed
                        .topics
                        .insert(fresh, topic_record(PublicationPolicy::Open, 1, None));
                }
                Self::TopicRemoved => {
                    changed.topics.remove(&with.one_of(&topic_ids)?);
                }
                Self::TopicIdentifier => {
                    let fresh = topic(with.fresh);
                    if snapshot.topics.contains_key(&fresh) {
                        return None;
                    }
                    let record = changed.topics.remove(&with.one_of(&topic_ids)?)?;
                    changed.topics.insert(fresh, record);
                }
                Self::PolicyKind => {
                    let record = changed.topics.get_mut(&with.one_of(&topic_ids)?)?;
                    record.policy = match &record.policy {
                        PublicationPolicy::Open => PublicationPolicy::Restricted(BTreeSet::new()),
                        PublicationPolicy::Restricted(_) => PublicationPolicy::Open,
                    };
                }
                Self::PublisherAdded => {
                    let restricted: Vec<TopicId> = snapshot
                        .topics
                        .iter()
                        .filter(|(_, record)| record.policy != PublicationPolicy::Open)
                        .map(|(id, _)| id.clone())
                        .collect();
                    let record = changed.topics.get_mut(&with.one_of(&restricted)?)?;
                    let PublicationPolicy::Restricted(publishers) = &mut record.policy else {
                        return None;
                    };
                    if !publishers.insert(key(with.fresh)) {
                        return None;
                    }
                }
                Self::PublisherRemoved => {
                    let listing: Vec<(TopicId, PublicKey)> = snapshot
                        .topics
                        .iter()
                        .flat_map(|(id, record)| {
                            let publishers = match &record.policy {
                                PublicationPolicy::Open => None,
                                PublicationPolicy::Restricted(publishers) => Some(publishers),
                            };
                            publishers
                                .into_iter()
                                .flatten()
                                .map(|publisher| (id.clone(), publisher.clone()))
                        })
                        .collect();
                    let (id, publisher) = with.one_of(&listing)?;
                    let PublicationPolicy::Restricted(publishers) =
                        &mut changed.topics.get_mut(&id)?.policy
                    else {
                        return None;
                    };
                    publishers.remove(&publisher);
                }
                Self::Retention => {
                    let record = changed.topics.get_mut(&with.one_of(&topic_ids)?)?;
                    record.retention = with.other(record.retention);
                }
                Self::EndPresence => {
                    let record = changed.topics.get_mut(&with.one_of(&topic_ids)?)?;
                    record.ends_at = match record.ends_at {
                        Some(_) => None,
                        None => Some(EpochIndex::new(u64::from(with.bit))),
                    };
                }
                Self::EndEpoch => {
                    let ending: Vec<TopicId> = snapshot
                        .topics
                        .iter()
                        .filter(|(_, record)| record.ends_at.is_some())
                        .map(|(id, _)| id.clone())
                        .collect();
                    let record = changed.topics.get_mut(&with.one_of(&ending)?)?;
                    record.ends_at = Some(EpochIndex::new(with.other(record.ends_at?.get())));
                }
            }
            Some(changed)
        }
    }

    #[test]
    fn every_single_change_to_the_design_vector_changes_its_digest() {
        let snapshot = design_snapshot();
        let original = snapshot_digest(&snapshot).expect("a digest");
        let mut seen = BTreeSet::from([original]);
        for change in CHANGES {
            for (place, bit) in [(0, 0), (1, 1), (5, 2)] {
                let with = With {
                    place,
                    bit,
                    fresh: [0x77; 32],
                };
                // Every kind of change has a place in the design's vector.
                let changed = change
                    .apply(&snapshot, with)
                    .unwrap_or_else(|| panic!("{change:?} at {with:?} has no place"));
                assert_ne!(changed, snapshot, "{change:?} at {with:?} changed nothing");
                let digest = snapshot_digest(&changed).expect("a digest");
                assert_ne!(digest, original, "{change:?} at {with:?}");
                seen.insert(digest);
            }
        }
        // The changes are not all different from each other (removing the
        // one publisher is the same at every place), yet most are.
        assert!(seen.len() > CHANGES.len(), "{}", seen.len());
    }

    #[test]
    fn a_withdrawing_entry_and_an_active_one_have_different_digests() {
        let snapshot = design_snapshot();
        let mut retired = snapshot.clone();
        retired
            .nodes
            .get_mut(&key([0xa1; 32]))
            .expect("the entry")
            .active = false;
        assert_ne!(snapshot_digest(&snapshot), snapshot_digest(&retired));
    }

    #[test]
    fn a_topic_moved_from_one_node_to_the_next_changes_the_digest() {
        // The same identifiers in the same order, with the boundary between
        // two nodes' lists one place further on: only the counts differ.
        let build = |first: &[[u8; 32]], second: &[[u8; 32]]| {
            let mut snapshot = empty_snapshot();
            snapshot.nodes.insert(key([1; 32]), node(true, first));
            snapshot.nodes.insert(key([2; 32]), node(true, second));
            snapshot
        };
        let one = build(&[[5; 32]], &[[6; 32], [7; 32]]);
        let other = build(&[[5; 32], [6; 32]], &[[7; 32]]);
        assert_ne!(snapshot_digest(&one), snapshot_digest(&other));
        assert!(snapshot_digest(&one).is_some());
    }

    #[test]
    fn an_open_topic_and_one_restricted_to_nobody_have_different_digests() {
        let build = |policy: PublicationPolicy| {
            let mut snapshot = empty_snapshot();
            snapshot
                .topics
                .insert(topic([1; 32]), topic_record(policy, 1, None));
            snapshot
        };
        let open = build(PublicationPolicy::Open);
        let nobody = build(restricted(&[]));
        assert_ne!(snapshot_digest(&open), snapshot_digest(&nobody));
        assert!(snapshot_digest(&open).is_some());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// The digest is SHA-256 over the layout, as this file's tests
        /// write it a second time from raw bytes with their own sorting.
        #[test]
        fn the_digest_is_sha256_over_the_layout(raw in any_raw()) {
            let snapshot = raw.snapshot();
            let layout = raw.layout();
            prop_assert_eq!(snapshot_digest(&snapshot), Some(sha256(&layout)));
            prop_assert_eq!(preimage(&snapshot), Some(layout));
        }

        /// The order in which the entries, the topics of a node and the
        /// publishers of a topic are inserted does not change the digest: a
        /// snapshot filled in another order has the digest of the layout
        /// written from the first order.
        ///
        /// A snapshot's maps and sets keep no insertion order, so the two
        /// snapshots are equal values and any function gives them one
        /// digest. What can go wrong is the order the lists are written
        /// in, and so the comparison is with the layout as the tests write
        /// it and not with the digest of the other snapshot.
        #[test]
        fn insertion_order_does_not_change_the_digest(raw in any_raw(), by in 0_usize..8) {
            let reordered = raw.reordered(by);
            prop_assert_eq!(
                snapshot_digest(&reordered.snapshot()),
                Some(sha256(&raw.layout()))
            );
        }

        /// Changing any one field changes the digest: each of the 23 kinds
        /// of change, wherever the snapshot has a place for it.
        #[test]
        fn changing_any_one_field_changes_the_digest(
            raw in any_raw(),
            place in any::<usize>(),
            bit in 0_u32..64,
            fresh in any::<[u8; 32]>(),
        ) {
            let snapshot = raw.snapshot();
            let original = snapshot_digest(&snapshot);
            prop_assert!(original.is_some());
            let with = With { place, bit, fresh };
            let mut made = 0;
            for change in CHANGES {
                let Some(changed) = change.apply(&snapshot, with) else {
                    continue;
                };
                prop_assert_ne!(&changed, &snapshot, "{:?} changed nothing", change);
                let digest = snapshot_digest(&changed);
                prop_assert!(digest.is_some());
                prop_assert_ne!(digest, original, "{:?}", change);
                made += 1;
            }
            // The deployment, the cutoff and the anchor slot can always be
            // changed, and a node and a topic can always be added.
            prop_assert!(made >= 5, "{}", made);
        }
    }

    /// The property above asserts on every change the generated snapshot
    /// has a place for. This holds how often that is: over a fixed run of
    /// generated snapshots every kind of change is made many times.
    #[test]
    fn the_generated_snapshots_have_a_place_for_every_kind_of_change() {
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::deterministic();
        let strategy = (any_raw(), any::<usize>(), 0_u32..64, any::<[u8; 32]>());
        let mut made = [0_u32; CHANGES.len()];
        for _ in 0..512 {
            let (raw, place, bit, fresh) = strategy
                .new_tree(&mut runner)
                .expect("a generated case")
                .current();
            let snapshot = raw.snapshot();
            for (count, change) in made.iter_mut().zip(CHANGES) {
                if change
                    .apply(&snapshot, With { place, bit, fresh })
                    .is_some()
                {
                    *count += 1;
                }
            }
        }
        for (count, change) in made.iter().zip(CHANGES) {
            assert!(*count >= 64, "{change:?} was made {count} times in 512");
        }
    }

    // ---- NarrowingAccumulator -----------------------------------------------

    fn small_key(byte: u8) -> PublicKey {
        key([byte; 32])
    }

    fn small_topic(byte: u8) -> TopicId {
        topic([byte; 32])
    }

    fn listing(bytes: &[u8]) -> PublicationPolicy {
        PublicationPolicy::Restricted(bytes.iter().copied().map(small_key).collect())
    }

    #[test]
    fn an_accumulator_that_has_observed_nothing_has_no_narrowings() {
        assert!(NarrowingAccumulator::new().current().is_empty());
        assert!(NarrowingAccumulator::default().current().is_empty());
    }

    #[test]
    fn observations_are_kept_by_topic() {
        let mut accumulator = NarrowingAccumulator::new();
        accumulator.observe(&small_topic(1), &listing(&[1, 2]));
        accumulator.observe(&small_topic(2), &PublicationPolicy::Open);
        accumulator.observe(&small_topic(1), &listing(&[2, 3]));

        let mut expected = Narrowings::new();
        expected.insert(
            small_topic(1),
            TipNarrowing {
                node_keys_only: false,
                listed_only: Some([small_key(2)].into_iter().collect()),
            },
        );
        expected.insert(
            small_topic(2),
            TipNarrowing {
                node_keys_only: true,
                listed_only: None,
            },
        );
        assert_eq!(*accumulator.current(), expected);
    }

    #[test]
    fn a_publisher_removed_and_listed_again_stays_removed() {
        let node_keys: BTreeSet<PublicKey> = [small_key(1), small_key(2)].into_iter().collect();
        let permits = |accumulator: &NarrowingAccumulator, byte: u8| {
            accumulator
                .current()
                .get(&small_topic(1))
                .is_none_or(|narrowing| narrowing.permits(&small_key(byte), &node_keys))
        };
        let mut accumulator = NarrowingAccumulator::new();
        assert!(permits(&accumulator, 2));
        accumulator.observe(&small_topic(1), &listing(&[1]));
        assert!(permits(&accumulator, 1));
        assert!(!permits(&accumulator, 2));
        accumulator.observe(&small_topic(1), &listing(&[1, 2]));
        assert!(permits(&accumulator, 1));
        assert!(!permits(&accumulator, 2));
        // A change of another topic's policy touches neither.
        accumulator.observe(&small_topic(2), &listing(&[]));
        assert!(permits(&accumulator, 1));
        assert!(!permits(&accumulator, 2));
    }

    #[test]
    fn a_map_handed_out_is_not_changed_by_a_later_observation() {
        let mut accumulator = NarrowingAccumulator::new();
        let empty = accumulator.current();
        accumulator.observe(&small_topic(1), &PublicationPolicy::Open);
        let one = accumulator.current();
        accumulator.observe(&small_topic(1), &listing(&[]));
        accumulator.observe(&small_topic(2), &PublicationPolicy::Open);
        let two = accumulator.current();

        assert!(empty.is_empty());
        assert_eq!(one.len(), 1);
        assert_eq!(
            one.get(&small_topic(1)),
            Some(&TipNarrowing {
                node_keys_only: true,
                listed_only: None,
            })
        );
        // The latest map has everything observed, before and after the
        // earlier ones were handed out.
        assert_eq!(two.len(), 2);
        assert_eq!(
            two.get(&small_topic(1)),
            Some(&TipNarrowing {
                node_keys_only: true,
                listed_only: Some(BTreeSet::new()),
            })
        );
    }

    #[test]
    fn two_calls_with_nothing_between_give_the_same_map() {
        let mut accumulator = NarrowingAccumulator::new();
        accumulator.observe(&small_topic(1), &PublicationPolicy::Open);
        assert!(Arc::ptr_eq(&accumulator.current(), &accumulator.current()));
    }

    fn any_observation() -> impl Strategy<Value = (u8, PublicationPolicy)> {
        (
            0_u8..3,
            prop_oneof![
                Just(PublicationPolicy::Open),
                prop::collection::btree_set(0_u8..5, 0..=5).prop_map(|bytes| {
                    PublicationPolicy::Restricted(bytes.into_iter().map(small_key).collect())
                }),
            ],
        )
    }

    /// The narrowings of `observations`, each topic's folded on its own:
    /// what an accumulator has to hold, written without one.
    fn folded(observations: &[(u8, PublicationPolicy)]) -> Narrowings {
        let mut narrowings = Narrowings::new();
        for topic in 0_u8..3 {
            let mut narrowing = TipNarrowing::default();
            let mut observed = false;
            for (_, policy) in observations.iter().filter(|(of, _)| *of == topic) {
                narrowing.observe(policy);
                observed = true;
            }
            if observed {
                narrowings.insert(small_topic(topic), narrowing);
            }
        }
        narrowings
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// However the sequence of observations is split into polls, with
        /// the narrowings taken after each, the accumulated result is that
        /// of the whole sequence, every map taken on the way is that of
        /// the sequence up to there, and none of them changes afterwards.
        #[test]
        fn the_result_does_not_depend_on_how_the_sequence_is_split(
            observations in prop::collection::vec(any_observation(), 0..16),
            cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..6),
        ) {
            let mut ends: Vec<usize> = cuts
                .iter()
                .map(|cut| cut.index(observations.len() + 1))
                .collect();
            ends.push(observations.len());
            ends.sort_unstable();

            let mut accumulator = NarrowingAccumulator::new();
            let mut taken = Vec::new();
            let mut done = 0;
            for end in ends {
                for (topic, policy) in &observations[done..end] {
                    accumulator.observe(&small_topic(*topic), policy);
                }
                done = end;
                taken.push((end, accumulator.current()));
            }

            let mut at_once = NarrowingAccumulator::new();
            for (topic, policy) in &observations {
                at_once.observe(&small_topic(*topic), policy);
            }
            prop_assert_eq!(&*accumulator.current(), &*at_once.current());
            prop_assert_eq!(&*at_once.current(), &folded(&observations));
            for (end, narrowings) in &taken {
                prop_assert_eq!(&**narrowings, &folded(&observations[..*end]), "after {}", end);
            }
        }

        /// Along any sequence of observations, a key the narrowings of a
        /// topic refuse is refused by every later map, and a key the policy
        /// just observed leaves out is refused at once.
        #[test]
        fn a_key_the_narrowings_refuse_is_never_permitted_again(
            observations in prop::collection::vec(any_observation(), 0..16),
            node_bytes in prop::collection::btree_set(0_u8..6, 0..=6),
        ) {
            let node_keys: BTreeSet<PublicKey> = node_bytes.into_iter().map(small_key).collect();
            let mut accumulator = NarrowingAccumulator::new();
            let mut refused = BTreeSet::new();
            for (observed, policy) in &observations {
                accumulator.observe(&small_topic(*observed), policy);
                let narrowings = accumulator.current();
                for topic in 0_u8..3 {
                    for byte in 0_u8..6 {
                        let permitted = narrowings
                            .get(&small_topic(topic))
                            .is_none_or(|n| n.permits(&small_key(byte), &node_keys));
                        if refused.contains(&(topic, byte)) {
                            prop_assert!(!permitted, "key {} on topic {} again", byte, topic);
                        }
                        let left_out = topic == *observed
                            && !policy.authorises(
                                &small_key(byte),
                                OpenRule::RegisteredNodes(&node_keys),
                            );
                        if left_out {
                            prop_assert!(!permitted, "key {} on topic {}", byte, topic);
                        }
                        if !permitted {
                            refused.insert((topic, byte));
                        }
                    }
                }
            }
        }
    }
}
