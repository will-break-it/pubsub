//! Tests of the recovery persistence: the byte forms and their pinned
//! vectors, what loading cuts, sets aside and refuses, and the round trip
//! of a track through a snapshot.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use proptest::prelude::*;

use super::*;
use crate::crypto::{Signature, Timestamp};
use crate::message::{MessagePayload, PlainMessage};
use crate::profile::{CipProfile, Profile};
use crate::recovery::tracker::{SlotClass, StreamTrack, TrackLimits};

// ---- the vectors of appendix D -----------------------------------------------------------

/// The topic of the chain vectors: the bytes 00 to 1f.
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

fn deployment(byte: u8) -> DeploymentId {
    DeploymentId::from_script_hash([byte; DeploymentId::LEN])
}

/// A message of the vectors' stream at `sequence` after `parent`, with
/// the vectors' timestamp and a filler signature of 64 bytes `aa`.
fn message(
    sequence: u64,
    parent: Option<&MessageHash>,
    payload: &[u8],
) -> (MessageHash, SignedMessage) {
    message_of(&topic(), sequence, parent, payload)
}

fn message_of(
    topic: &TopicId,
    sequence: u64,
    parent: Option<&MessageHash>,
    payload: &[u8],
) -> (MessageHash, SignedMessage) {
    let plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic: topic.clone(),
        publisher_id: publisher(),
        parent_hash: parent.cloned(),
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000_u64.wrapping_add(sequence)),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    };
    let hash = Profile::Cip(CipProfile {
        deployment: deployment(0xd1),
    })
    .message_hash(&plain)
    .expect("the message has a CIP form");
    let signed = SignedMessage {
        plain,
        signature: Signature::new(vec![0xaa; 64]),
    };
    (hash, signed)
}

fn stream() -> StreamKey {
    StreamKey {
        topic: topic(),
        publisher: publisher(),
    }
}

// The cursor of appendix D 2.10: next sequence number 3 after `m2`. Its
// file there is of the first layout, `"PSC1"`, which has no own run: it
// is read as a run up to the last publication.
#[test]
fn the_cursor_file_of_the_vectors_reads_as_a_run_to_its_last() {
    let (h0, _) = message(0, None, b"m0");
    let (h1, _) = message(1, Some(&h0), b"m1");
    let (h2, _) = message(2, Some(&h1), b"m2");
    assert_eq!(
        hex::encode(h2.as_bytes()),
        "c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e"
    );
    let v1 = hex::decode(
        "505343310000000000000003c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e8a846f5f",
    )
    .expect("hex");
    assert_eq!(
        decode_cursor(&v1),
        Some(PublisherCursor {
            sequence: 2,
            hash: h2,
            published_through: Some(2),
        })
    );
}

// The same cursor in the layout written now, `"PSC2"`: its 57 bytes, with
// the run up to position 2.
#[test]
fn the_cursor_file_of_the_vectors_has_its_57_bytes() {
    let (h0, _) = message(0, None, b"m0");
    let (h1, _) = message(1, Some(&h0), b"m1");
    let (h2, _) = message(2, Some(&h1), b"m2");
    let cursor = PublisherCursor {
        sequence: 2,
        hash: h2,
        published_through: Some(2),
    };
    let bytes = encode_cursor(&cursor);
    assert_eq!(
        hex::encode(bytes),
        "505343320000000000000003c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e0100000000000000023dff078a"
    );
    assert_eq!(decode_cursor(&bytes), Some(cursor));
}

// A run that ends below the last publication, and no run at all, read
// back as they were written.
#[test]
fn a_cursor_reads_back_its_own_run() {
    for published_through in [None, Some(0), Some(5), Some(6)] {
        let cursor = PublisherCursor {
            sequence: 6,
            hash: MessageHash::new([7; 32]),
            published_through,
        };
        let bytes = encode_cursor(&cursor);
        assert_eq!(bytes[44], u8::from(published_through.is_some()));
        assert_eq!(decode_cursor(&bytes), Some(cursor));
    }
}

// The last sequence number there is has a cursor too: its next is
// written as 0, beside a hash, which no stream without a publication has.
#[test]
fn a_cursor_at_the_last_sequence_number_reads_back() {
    let cursor = PublisherCursor {
        sequence: u64::MAX,
        hash: MessageHash::new([7; 32]),
        published_through: Some(u64::MAX),
    };
    let bytes = encode_cursor(&cursor);
    assert_eq!(&bytes[4..12], &[0; 8]);
    assert_eq!(decode_cursor(&bytes), Some(cursor));
}

/// `bytes` with its check made to hold again.
fn sealed(mut bytes: [u8; CURSOR_FILE_LEN]) -> [u8; CURSOR_FILE_LEN] {
    let sum = check(&bytes[..CURSOR_FILE_LEN - 4]);
    bytes[CURSOR_FILE_LEN - 4..].copy_from_slice(&sum);
    bytes
}

// A cursor file that is short, long, of another kind, with a check that
// does not hold, that names no hash, or whose own run is not one the node
// could have written is not a cursor.
#[test]
fn a_cursor_file_that_is_not_sound_is_none() {
    let bytes = encode_cursor(&PublisherCursor {
        sequence: 9,
        hash: MessageHash::new([7; 32]),
        published_through: Some(4),
    });
    assert_eq!(decode_cursor(&bytes[..CURSOR_FILE_LEN - 1]), None);
    assert_eq!(decode_cursor(&bytes[..47]), None);
    assert_eq!(decode_cursor(&[bytes.as_slice(), &[0]].concat()), None);
    for at in 0..CURSOR_FILE_LEN {
        let mut flipped = bytes;
        flipped[at] ^= 0x01;
        assert_eq!(decode_cursor(&flipped), None, "byte {at}");
    }
    let mut none = [0_u8; CURSOR_FILE_LEN];
    none[..4].copy_from_slice(b"PSC2");
    assert_eq!(decode_cursor(&sealed(none)), None);

    // A flag that is neither 0 nor 1, a run beside the flag 0, and a run
    // above the last publication.
    let mut flag = bytes;
    flag[44] = 2;
    assert_eq!(decode_cursor(&sealed(flag)), None);
    let mut stray = encode_cursor(&PublisherCursor {
        sequence: 9,
        hash: MessageHash::new([7; 32]),
        published_through: None,
    });
    stray[52] = 1;
    assert_eq!(decode_cursor(&sealed(stray)), None);
    let mut above = bytes;
    above[45..53].copy_from_slice(&10_u64.to_be_bytes());
    assert_eq!(decode_cursor(&sealed(above)), None);

    // The first layout: a check that does not hold, and no hash.
    let mut v1 = [0_u8; 48];
    v1[..4].copy_from_slice(b"PSC1");
    v1[4..12].copy_from_slice(&10_u64.to_be_bytes());
    v1[12..44].copy_from_slice(&[7; 32]);
    let sum = check(&v1[..44]);
    v1[44..].copy_from_slice(&sum);
    assert!(decode_cursor(&v1).is_some());
    for at in 0..v1.len() {
        let mut flipped = v1;
        flipped[at] ^= 0x01;
        assert_eq!(decode_cursor(&flipped), None, "byte {at}");
    }
    let mut no_hash = v1;
    no_hash[12..44].copy_from_slice(&[0; 32]);
    let sum = check(&no_hash[..44]);
    no_hash[44..].copy_from_slice(&sum);
    assert_eq!(decode_cursor(&no_hash), None);
}

// Appendix D 5.2: the record of `m1` in a body segment holds its 182-byte
// encoding, with check bytes cccb7aa6.
#[test]
fn the_body_record_of_m1_has_its_bytes() {
    let (h0, _) = message(0, None, b"m0");
    let (_, m1) = message(1, Some(&h0), b"m1");
    let encoding = published_bytes(&m1).expect("a CIP message");
    assert_eq!(encoding.len(), 182);
    let record = record(&encoding);
    assert_eq!(record.len(), 4 + 182 + 4);
    assert_eq!(&record[..4], &182_u32.to_be_bytes());
    assert_eq!(hex::encode(&record[186..]), "cccb7aa6");
    let (messages, len) = read_segment(&record);
    assert_eq!((messages, len), (vec![m1], record.len()));
}

// ---- the files --------------------------------------------------------------------------

fn open(dir: &Path) -> (FilePersistence, RestoredRecovery) {
    FilePersistence::open(dir, deployment(1), Durability::NoSync).expect("opens")
}

fn chain(count: u64) -> Vec<(MessageHash, SignedMessage)> {
    let mut chain: Vec<(MessageHash, SignedMessage)> = Vec::new();
    for sequence in 0..count {
        let parent = chain.last().map(|(hash, _)| hash.clone());
        chain.push(message(
            sequence,
            parent.as_ref(),
            format!("m{sequence}").as_bytes(),
        ));
    }
    chain
}

fn snapshot_with(streams: Vec<StreamSnapshot>) -> TrackerSnapshot {
    TrackerSnapshot {
        deployment: deployment(1),
        epoch: EpochIndex::new(12),
        streams,
    }
}

fn a_stream_snapshot() -> StreamSnapshot {
    StreamSnapshot {
        stream: stream(),
        floor: 2,
        head: 40,
        missing: vec![
            SeqRange::new(5, 7).expect("a range"),
            SeqRange::new(9, 9).expect("a range"),
        ],
        epoch_heads: vec![(EpochIndex::new(10), 30), (EpochIndex::new(11), 38)],
        abandoned: vec![SeqRange::new(0, 1).expect("a range")],
        contents: vec![ContentsSnapshot {
            sequence: 12,
            first: MessageHash::new([1; 32]),
            second: Some(MessageHash::new([2; 32])),
            expires_at: EpochIndex::new(15),
        }],
        held_until: EpochIndex::new(15),
    }
}

// What was written is read back: the snapshot, the cursors and the
// bodies, oldest segment first and each in the order it was written.
#[test]
fn what_is_written_is_read_back() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut store, restored) = open(dir.path());
    assert_eq!(restored, RestoredRecovery::default());

    let chain = chain(4);
    let cursor = PublisherCursor {
        sequence: 3,
        hash: chain[3].0.clone(),
        published_through: Some(1),
    };
    for (epoch, (_, message)) in [
        (5, &chain[2]),
        (5, &chain[3]),
        (4, &chain[0]),
        (4, &chain[1]),
    ] {
        store
            .apply(PersistOp::Body {
                first_epoch: EpochIndex::new(epoch),
                message: message.clone(),
            })
            .expect("appended");
    }
    let snapshot = snapshot_with(vec![a_stream_snapshot()]);
    store
        .apply(PersistOp::Tracker(Box::new(snapshot.clone())))
        .expect("written");
    store
        .apply(PersistOp::PublisherCursor {
            stream: stream(),
            cursor: cursor.clone(),
        })
        .expect("written");
    drop(store);

    let (_, restored) = open(dir.path());
    assert_eq!(restored.tracker, Some(snapshot));
    assert_eq!(restored.cursors, vec![(stream(), cursor)]);
    let bodies: Vec<(u64, u64)> = restored
        .bodies
        .iter()
        .map(|(epoch, message)| (epoch.get(), message.plain.sequence))
        .collect();
    assert_eq!(bodies, [(4, 0), (4, 1), (5, 2), (5, 3)]);
    assert_eq!(restored.bodies[3].1, chain[3].1);
}

// A version 2 body is written and read back as itself, the largest one
// there is included: the bound of a record is the longest message of
// either version.
#[test]
fn a_version_2_body_is_read_back() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut store, _) = open(dir.path());
    let slh = crate::SignatureScheme::SlhDsaSha2_128s;
    let as_v2 = |(_, mut message): (MessageHash, SignedMessage)| {
        message.plain.scheme = slh;
        message.plain.sequence = u64::MAX - message.plain.sequence;
        message.plain.timestamp = Timestamp::from_millis(u64::MAX);
        message.signature = Signature::new(vec![0xbb; slh.signature_len()]);
        message
    };
    let small = as_v2(message(0, None, b"v2"));
    let largest = as_v2(message(
        1,
        None,
        &vec![0x5a; crate::cip::message::MAX_PAYLOAD_LEN],
    ));
    assert_eq!(
        crate::recovery::wire::embedded_size(&largest),
        crate::cip::message::MAX_ENCODED_LEN_V2 as u64
    );
    for message in [&small, &largest] {
        store
            .apply(PersistOp::Body {
                first_epoch: EpochIndex::new(4),
                message: message.clone(),
            })
            .expect("appended");
    }
    drop(store);

    let (_, restored) = open(dir.path());
    let bodies: Vec<SignedMessage> = restored
        .bodies
        .into_iter()
        .map(|(_, message)| message)
        .collect();
    assert_eq!(bodies, [small, largest]);
}

// A segment cut at any byte reads back as the records before the cut,
// and the file is cut back to them, so that what is appended next
// follows a whole record (P16).
#[test]
fn a_segment_cut_anywhere_reads_back_its_whole_records_and_is_cut_there() {
    let source = tempfile::tempdir().expect("a directory");
    let (mut store, _) = open(source.path());
    let chain = chain(3);
    for (_, message) in &chain {
        store
            .apply(PersistOp::Body {
                first_epoch: EpochIndex::new(1),
                message: message.clone(),
            })
            .expect("appended");
    }
    drop(store);
    let name = segment_name(EpochIndex::new(1));
    let whole = fs::read(source.path().join(BODIES_DIR).join(&name)).expect("the segment");
    let ends: Vec<usize> = chain
        .iter()
        .scan(0, |end, (_, message)| {
            *end += record(&published_bytes(message).expect("CIP")).len();
            Some(*end)
        })
        .collect();
    assert_eq!(ends.last(), Some(&whole.len()));

    for cut in 0..=whole.len() {
        let dir = tempfile::tempdir().expect("a directory");
        drop(open(dir.path()));
        let path = dir.path().join(BODIES_DIR).join(&name);
        fs::write(&path, &whole[..cut]).expect("written");
        let (_, restored) = open(dir.path());
        let kept = ends.iter().filter(|end| **end <= cut).count();
        let expected: Vec<SignedMessage> = chain
            .iter()
            .take(kept)
            .map(|(_, message)| message.clone())
            .collect();
        let read: Vec<SignedMessage> = restored
            .bodies
            .into_iter()
            .map(|(_, message)| message)
            .collect();
        assert_eq!(read, expected, "cut at {cut}");
        let left = fs::metadata(&path).expect("the segment").len();
        let good = if kept == 0 { 0 } else { ends[kept - 1] };
        assert_eq!(left, good as u64, "cut at {cut}");
    }
}

// A record whose check does not hold ends the segment where it starts,
// and so does one that is whole but holds no message the node reads.
#[test]
fn a_record_that_is_not_sound_ends_the_segment() {
    let chain = chain(3);
    let records: Vec<Vec<u8>> = chain
        .iter()
        .map(|(_, message)| record(&published_bytes(message).expect("CIP")))
        .collect();
    let mut bytes = records.concat();
    let second = records[0].len();
    bytes[second + 10] ^= 0x40;
    let (messages, len) = read_segment(&bytes);
    assert_eq!((messages, len), (vec![chain[0].1.clone()], second));

    let mut bytes = records[0].clone();
    bytes.extend_from_slice(&record(b"not a message"));
    bytes.extend_from_slice(&records[1]);
    let (messages, len) = read_segment(&bytes);
    assert_eq!((messages, len), (vec![chain[0].1.clone()], second));
}

// A snapshot that is not sound is set aside and the node starts without
// one; a cursor file that is not sound is refused, by its name.
#[test]
fn a_corrupt_snapshot_is_set_aside_and_a_corrupt_cursor_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut store, _) = open(dir.path());
    store
        .apply(PersistOp::Tracker(Box::new(snapshot_with(vec![
            a_stream_snapshot(),
        ]))))
        .expect("written");
    drop(store);
    let path = dir.path().join(TRACKER_FILE);
    let mut bytes = fs::read(&path).expect("the snapshot");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&path, &bytes).expect("written");

    let (mut store, restored) = open(dir.path());
    assert_eq!(restored.tracker, None);
    assert!(!path.exists());
    assert_eq!(
        fs::read(dir.path().join(TRACKER_CORRUPT)).expect("set aside"),
        bytes
    );

    store
        .apply(PersistOp::PublisherCursor {
            stream: stream(),
            cursor: PublisherCursor {
                sequence: 4,
                hash: MessageHash::new([3; 32]),
                published_through: Some(4),
            },
        })
        .expect("written");
    drop(store);
    let name = format!(
        "{}.{}.cursor",
        hex::encode(topic().id().expect("an identifier")),
        hex::encode(publisher().as_public_key().as_bytes())
    );
    let cursor = dir.path().join(PUBLISHER_DIR).join(&name);
    let mut bytes = fs::read(&cursor).expect("the cursor");
    bytes[5] ^= 0x01;
    fs::write(&cursor, &bytes).expect("written");
    let refused = FilePersistence::open(dir.path(), deployment(1), Durability::NoSync)
        .expect_err("a cursor that is not sound");
    let PersistError::Corrupt { file } = refused else {
        panic!("refused for {refused:?}");
    };
    assert_eq!(file, format!("publisher/{name}"));
}

// The directory belongs to the deployment that first opened it: another
// is refused, by the `deployment` file and, without it, by the snapshot.
#[test]
fn another_deployments_state_is_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut store, _) = open(dir.path());
    store
        .apply(PersistOp::Tracker(Box::new(snapshot_with(Vec::new()))))
        .expect("written");
    drop(store);
    let other = FilePersistence::open(dir.path(), deployment(2), Durability::NoSync);
    assert!(matches!(other, Err(PersistError::WrongDeployment)));

    fs::remove_file(dir.path().join(DEPLOYMENT_FILE)).expect("removed");
    let other = FilePersistence::open(dir.path(), deployment(2), Durability::NoSync);
    assert!(matches!(other, Err(PersistError::WrongDeployment)));

    // A `deployment` file that is not sound is not guessed at.
    fs::write(dir.path().join(DEPLOYMENT_FILE), b"PSD1").expect("written");
    let refused = FilePersistence::open(dir.path(), deployment(1), Durability::NoSync);
    assert!(
        matches!(refused, Err(PersistError::Corrupt { ref file }) if file == "deployment"),
        "{refused:?}"
    );
}

// The segments of the epochs before the one named go, the open one
// among them; the others stay.
#[test]
fn drop_bodies_before_removes_the_older_segments() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut store, _) = open(dir.path());
    let chain = chain(3);
    for (epoch, (_, message)) in [3_u64, 4, 5].into_iter().zip(&chain) {
        store
            .apply(PersistOp::Body {
                first_epoch: EpochIndex::new(epoch),
                message: message.clone(),
            })
            .expect("appended");
    }
    store
        .apply(PersistOp::DropBodiesBefore {
            first_epoch: EpochIndex::new(5),
        })
        .expect("dropped");
    let mut names = file_names(&dir.path().join(BODIES_DIR)).expect("listed");
    names.sort();
    assert_eq!(names, [segment_name(EpochIndex::new(5))]);
    // The open segment goes too, and a body of its epoch begins it anew.
    store
        .apply(PersistOp::DropBodiesBefore {
            first_epoch: EpochIndex::new(6),
        })
        .expect("dropped");
    store
        .apply(PersistOp::Body {
            first_epoch: EpochIndex::new(6),
            message: chain[0].1.clone(),
        })
        .expect("appended");
    drop(store);
    let (_, restored) = open(dir.path());
    assert_eq!(
        restored.bodies,
        vec![(EpochIndex::new(6), chain[0].1.clone())]
    );
}

/// The records of an evidence log.
fn evidence_records(bytes: &[u8]) -> Vec<(u64, SignedMessage, SignedMessage)> {
    let mut records = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (body, after) = read_record(rest).expect("a whole record");
        let mut d = Decoder::new(body);
        assert_eq!(d.array().expect("an array"), Some(3));
        let epoch = d.u64().expect("the epoch");
        let first = published_from_bytes(d.bytes().expect("bytes")).expect("a message");
        let second = published_from_bytes(d.bytes().expect("bytes")).expect("a message");
        assert_eq!(d.position(), body.len());
        records.push((epoch, first, second));
        rest = after;
    }
    records
}

// The evidence log holds records of two contents; one that would take it
// beyond 16 MiB starts a new log, the old one set aside as `.1`.
#[test]
fn the_evidence_log_is_set_aside_at_its_cap() {
    let dir = tempfile::tempdir().expect("a directory");
    let (mut store, _) = open(dir.path());
    let large = vec![0x5a; 60_000];
    let mut written = 0_u64;
    let mut count = 0_u64;
    let pair = |sequence: u64| {
        let (_, first) = message(sequence, None, &large);
        let (_, second) = message(sequence, None, &[large.as_slice(), b"x"].concat());
        (first, second)
    };
    let length = |epoch: u64, first: &SignedMessage, second: &SignedMessage| {
        let mut e = Encoder::new(Vec::new());
        e.array(3)
            .and_then(|e| e.u64(epoch))
            .and_then(|e| e.bytes(&published_bytes(first).expect("CIP")))
            .and_then(|e| e.bytes(&published_bytes(second).expect("CIP")))
            .expect("into a Vec");
        record(&e.into_writer()).len() as u64
    };
    loop {
        let (first, second) = pair(count);
        let one = length(count, &first, &second);
        if written + one > EVIDENCE_LOG_CAP {
            break;
        }
        store
            .apply(PersistOp::Equivocation {
                epoch: EpochIndex::new(count),
                first,
                second,
            })
            .expect("appended");
        written += one;
        count += 1;
    }
    assert!(!dir.path().join(EVIDENCE_ROTATED).exists());
    let (first, second) = pair(count);
    store
        .apply(PersistOp::Equivocation {
            epoch: EpochIndex::new(count),
            first: first.clone(),
            second: second.clone(),
        })
        .expect("appended");
    drop(store);

    let old = fs::read(dir.path().join(EVIDENCE_ROTATED)).expect("set aside");
    assert_eq!(old.len() as u64, written);
    let old = evidence_records(&old);
    assert_eq!(old.len() as u64, count);
    assert_eq!(old[0].0, 0);
    let new = evidence_records(&fs::read(dir.path().join(EVIDENCE_FILE)).expect("the log"));
    assert_eq!(new, vec![(count, first, second)]);
}

// A record of the evidence log that a crash tore is cut at the next
// open: what is appended after it reads back after the whole ones.
#[test]
fn a_torn_evidence_record_is_cut_at_the_next_open() {
    let dir = tempfile::tempdir().expect("a directory");
    let pair = |sequence: u64| {
        let (_, first) = message(sequence, None, b"one");
        let (_, second) = message(sequence, None, b"two");
        (first, second)
    };
    let evidence = |epoch: u64| {
        let (first, second) = pair(epoch);
        PersistOp::Equivocation {
            epoch: EpochIndex::new(epoch),
            first,
            second,
        }
    };
    let (mut store, _) = open(dir.path());
    store.apply(evidence(1)).expect("appended");
    drop(store);
    let path = dir.path().join(EVIDENCE_FILE);
    let whole = fs::read(&path).expect("the log");
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[..whole.len() / 2]);
    fs::write(&path, &torn).expect("a torn log");

    let (mut store, _) = open(dir.path());
    assert_eq!(fs::read(&path).expect("the log"), whole);
    store.apply(evidence(2)).expect("appended");
    drop(store);
    let records = evidence_records(&fs::read(&path).expect("the log"));
    assert_eq!(
        records
            .iter()
            .map(|(epoch, _, _)| *epoch)
            .collect::<Vec<_>>(),
        [1, 2]
    );
}

// ---- the snapshot ---------------------------------------------------------------------------

/// Walks the CBOR of a snapshot file as any CBOR reader would, item by
/// item and without this module's decoder: the snapshot is an array of 4
/// items, each stream in it one of 9, and the CBOR ends where the file's
/// length says. Returns the number of streams.
fn walk_snapshot_cbor(file: &[u8]) -> usize {
    let len = usize::try_from(u32::from_be_bytes(file[4..8].try_into().expect("4 bytes")))
        .expect("a length");
    let cbor = &file[8..8 + len];
    let mut d = Decoder::new(cbor);
    assert_eq!(d.array().expect("the snapshot"), Some(4));
    for _ in 0..3 {
        d.skip().expect("an item");
    }
    let streams = d.array().expect("the streams").expect("a definite length");
    for _ in 0..streams {
        assert_eq!(d.array().expect("a stream"), Some(9));
        for _ in 0..9 {
            d.skip().expect("an item");
        }
    }
    assert_eq!(d.position(), cbor.len());
    usize::try_from(streams).expect("a count")
}

prop_compose! {
    fn arb_stream()(
        topic in any::<[u8; 32]>(),
        publisher in any::<[u8; 32]>(),
        floor in any::<u64>(),
        head in any::<u64>(),
        missing in proptest::collection::vec((any::<u64>(), any::<u64>()), 0..4),
        epoch_heads in proptest::collection::vec((any::<u64>(), any::<u64>()), 0..4),
        abandoned in proptest::collection::vec((any::<u64>(), any::<u64>()), 0..4),
        contents in proptest::collection::vec(
            (any::<u64>(), any::<[u8; 32]>(), proptest::option::of(any::<[u8; 32]>()), any::<u64>()),
            0..4,
        ),
        held_until in any::<u64>(),
    ) -> StreamSnapshot {
        let range = |(a, b): (u64, u64)| SeqRange::new(a.min(b), a.max(b)).expect("ordered");
        StreamSnapshot {
            stream: StreamKey {
                topic: TopicId::from_id(topic),
                publisher: PublisherId::new(PublicKey::new(publisher.to_vec())),
            },
            floor,
            head,
            missing: missing.into_iter().map(range).collect(),
            epoch_heads: epoch_heads
                .into_iter()
                .map(|(epoch, head)| (EpochIndex::new(epoch), head))
                .collect(),
            abandoned: abandoned.into_iter().map(range).collect(),
            contents: contents
                .into_iter()
                .map(|(sequence, first, second, expires)| ContentsSnapshot {
                    sequence,
                    first: MessageHash::new(first),
                    second: second.map(MessageHash::new),
                    expires_at: EpochIndex::new(expires),
                })
                .collect(),
            held_until: EpochIndex::new(held_until),
        }
    }
}

proptest! {
    // Any snapshot reads back as written, and no change of one byte of
    // its file reads back as a snapshot.
    #[test]
    fn a_snapshot_file_reads_back_and_no_flipped_byte_does(
        epoch in any::<u64>(),
        streams in proptest::collection::vec(arb_stream(), 0..4),
        at in any::<prop::sample::Index>(),
        flip in 1_u8..,
    ) {
        let snapshot = TrackerSnapshot {
            deployment: deployment(9),
            epoch: EpochIndex::new(epoch),
            streams,
        };
        let mut file = encode_tracker_file(&snapshot);
        prop_assert_eq!(decode_tracker_file(&file), Some(snapshot.clone()));
        prop_assert_eq!(walk_snapshot_cbor(&file), snapshot.streams.len());
        let at = at.index(file.len());
        file[at] ^= flip;
        prop_assert_eq!(decode_tracker_file(&file), None);
    }
}

/// What a track was told: a message at a sequence number, or an install.
#[derive(Clone, Debug)]
enum Step {
    Message(u64),
    Install,
}

fn arb_steps() -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec(
        prop_oneof![
            8 => (0_u64..300).prop_map(Step::Message),
            1 => Just(Step::Install),
        ],
        1..60,
    )
}

proptest! {
    // A track taken through a snapshot and restored classifies every
    // position as it did and writes the same snapshot again, all of
    // what it knows of the stream but how the node stood with its peers
    // (P16).
    #[test]
    fn a_track_restored_from_its_snapshot_is_the_same_track(steps in arb_steps()) {
        // With a grace before a gap is declared: what the track had not
        // declared yet, the restored one declares.
        let limits = TrackLimits {
            backfill_window: 200,
            max_gaps: 4,
            gap_grace_ticks: 5,
        };
        let mut epoch = 10_u64;
        let mut track: Option<StreamTrack> = None;
        for step in steps {
            match (step, track.as_mut()) {
                (Step::Message(sequence), None) => {
                    track = Some(StreamTrack::begin(sequence, 0, false, &limits).0);
                }
                (Step::Message(sequence), Some(track)) => {
                    match StreamTrack::classify(Some(track), sequence) {
                        SlotClass::Ahead => {
                            track.advance(sequence, 0, false, &limits);
                        }
                        SlotClass::Missing { .. } => {
                            track.fill(sequence, &limits);
                        }
                        SlotClass::Abandoned => {
                            track.take_abandoned(sequence, &limits);
                        }
                        _ => {}
                    }
                    track.remember(sequence, MessageHash::new([sequence.to_le_bytes()[0]; 32]), None, EpochIndex::new(epoch + 3));
                    track.accepted_until(EpochIndex::new(epoch + 3));
                }
                (Step::Install, Some(track)) => {
                    epoch += 1;
                    track.on_epoch(EpochIndex::new(epoch), 2, &limits);
                }
                (Step::Install, None) => epoch += 1,
            }
        }
        let Some(track) = track else {
            return Ok(());
        };
        let snapshot = track.snapshot(&stream());
        let restored = StreamTrack::restore(&snapshot, 0, &limits).expect("a sound snapshot");
        prop_assert_eq!(restored.snapshot(&stream()), snapshot);
        // Declared or not, a missing position is missing.
        let class = |track: &StreamTrack, sequence| match StreamTrack::classify(Some(track), sequence) {
            SlotClass::Missing { .. } => SlotClass::Missing { declared: true },
            other => other,
        };
        for sequence in 0..320 {
            prop_assert_eq!(class(&restored, sequence), class(&track, sequence));
        }
        prop_assert_eq!(restored.report().iter().filter(|gap| !gap.declared).count(), 0);
    }
}

// A snapshot no track could have written is no track: ranges out of
// order, overlapping or outside the floor and the head.
#[test]
fn a_snapshot_no_track_wrote_restores_nothing() {
    let limits = TrackLimits {
        backfill_window: 1024,
        max_gaps: 8,
        gap_grace_ticks: 0,
    };
    let sound = a_stream_snapshot();
    assert!(StreamTrack::restore(&sound, 0, &limits).is_some());
    let range = |first, last| SeqRange::new(first, last).expect("a range");
    let unsound: Vec<StreamSnapshot> = vec![
        StreamSnapshot {
            floor: 42,
            ..sound.clone()
        },
        StreamSnapshot {
            missing: vec![range(9, 9), range(5, 7)],
            ..sound.clone()
        },
        StreamSnapshot {
            missing: vec![range(5, 7), range(8, 9)],
            ..sound.clone()
        },
        StreamSnapshot {
            missing: vec![range(1, 3)],
            ..sound.clone()
        },
        StreamSnapshot {
            missing: vec![range(30, 40)],
            ..sound.clone()
        },
        StreamSnapshot {
            abandoned: vec![range(0, 2)],
            ..sound.clone()
        },
        StreamSnapshot {
            abandoned: vec![range(0, 1), range(1, 1)],
            ..sound.clone()
        },
        StreamSnapshot {
            epoch_heads: vec![(EpochIndex::new(11), 3), (EpochIndex::new(11), 4)],
            ..sound.clone()
        },
        StreamSnapshot {
            contents: vec![ContentsSnapshot {
                sequence: 1,
                ..sound.contents[0].clone()
            }],
            ..sound.clone()
        },
    ];
    for snapshot in unsound {
        assert!(
            StreamTrack::restore(&snapshot, 0, &limits).is_none(),
            "{snapshot:?}"
        );
    }
}

// Narrower settings than the snapshot was written under apply at once:
// the window and the count of ranges give positions up, untold.
#[test]
fn a_restored_track_is_held_to_the_settings_of_the_node() {
    let limits = TrackLimits {
        backfill_window: 32,
        max_gaps: 1,
        gap_grace_ticks: 0,
    };
    let track = StreamTrack::restore(&a_stream_snapshot(), 0, &limits).expect("sound");
    let snapshot = track.snapshot(&stream());
    // The head is 40: the window leaves the floor at 8, which gives up 5
    // to 7; of the ranges one is kept.
    assert_eq!(snapshot.floor, 8);
    assert_eq!(
        snapshot.missing,
        vec![SeqRange::new(9, 9).expect("a range")]
    );
}
