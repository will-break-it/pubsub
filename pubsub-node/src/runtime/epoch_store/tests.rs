//! The epoch store: what it keeps, what it takes back, and what it passes
//! over.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::*;
use crate::chain::snapshot_digest;
use crate::epoch::inputs::{NodeRecord, RegistrySnapshot, TopicRecord};
use crate::epoch::EpochSchedule;
use crate::topic_registry::PublicationPolicy;

fn deployment() -> DeploymentId {
    DeploymentId::from_script_hash([0x5a; DeploymentId::LEN])
}

fn key(byte: u8) -> PublicKey {
    PublicKey::new(vec![byte; 32])
}

/// A snapshot of `deployment` with one node, one restricted topic whose
/// second publisher signs with SLH-DSA, and the cutoff `cutoff`.
fn snapshot_of(deployment: DeploymentId, cutoff: u64) -> RegistrySnapshot {
    let topic = TopicId::from_id([0x77; 32]);
    let mut snapshot = RegistrySnapshot {
        deployment,
        cutoff: Slot(cutoff),
        schedule: EpochSchedule::new(EpochIndex::new(0), Slot(0), 100, None).expect("a schedule"),
        nodes: BTreeMap::from([(
            key(1),
            NodeRecord {
                active: true,
                topics: BTreeSet::from([topic.clone()]),
            },
        )]),
        topics: BTreeMap::from([(
            topic,
            TopicRecord {
                policy: PublicationPolicy::Restricted(BTreeSet::from([key(1), key(2)])),
                retention: 3,
                ends_at: Some(EpochIndex::new(40)),
                schemes: BTreeMap::from([(key(2), SignatureScheme::SlhDsaSha2_128s)]),
            },
        )]),
        digest: [0; 32],
    };
    snapshot.digest = snapshot_digest(&snapshot).expect("a digest");
    snapshot
}

/// The inputs of epoch `index` on the fixtures' snapshot, with a
/// narrowing of its topic.
fn inputs(index: u64) -> EpochInputs {
    inputs_on(index, snapshot_of(deployment(), 50))
}

fn inputs_on(index: u64, snapshot: RegistrySnapshot) -> EpochInputs {
    let narrowing = TipNarrowing {
        node_keys_only: true,
        listed_only: Some(BTreeSet::from([key(2)])),
        stated: BTreeMap::from([(key(2), BTreeSet::from([SignatureScheme::SlhDsaSha2_128s]))]),
    };
    EpochInputs {
        index: EpochIndex::new(index),
        start_slot: Slot(index * 100),
        end_slot: Slot(index * 100 + 100),
        eta: EpochRandomness::from_bytes(&[u8::try_from(index % 256).expect("a byte"); 32])
            .expect("32 bytes"),
        snapshot: Arc::new(snapshot),
        narrowings: Arc::new(Narrowings::from([(
            TopicId::from_id([0x77; 32]),
            narrowing,
        )])),
    }
}

/// Inputs compare by their fields; `EpochInputs` has no `PartialEq`.
fn same(a: &EpochInputs, b: &EpochInputs) -> bool {
    a.index == b.index
        && a.start_slot == b.start_slot
        && a.end_slot == b.end_slot
        && a.eta == b.eta
        && a.snapshot == b.snapshot
        && a.narrowings == b.narrowings
}

fn indexes(loaded: &[EpochInputs]) -> Vec<u64> {
    loaded.iter().map(|inputs| inputs.index.get()).collect()
}

fn store() -> (tempfile::TempDir, EpochStore) {
    let dir = tempfile::tempdir().expect("a directory");
    let store = EpochStore::open(&dir.path().join(EPOCHS_DIR), Durability::NoSync)
        .expect("the store opens");
    (dir, store)
}

fn files(store: &EpochStore) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&store.dir)
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .collect();
    names.sort();
    names
}

#[test]
fn a_kept_epoch_reads_back_as_it_was() {
    let (_dir, store) = store();
    let kept = inputs(7);
    store.keep(&kept).expect("kept");
    let loaded = store.load(&deployment()).expect("loaded");
    assert_eq!(loaded.len(), 1);
    assert!(same(&loaded[0], &kept));
    assert_eq!(
        files(&store),
        [format!(
            "0000000000000007-{}.epoch",
            hex::encode(kept.snapshot.digest)
        )]
    );
}

#[test]
fn the_store_keeps_the_four_greatest_epochs_and_one_file_for_each() {
    let (_dir, store) = store();
    for index in [3, 1, 4, 5, 9, 2, 6] {
        store.keep(&inputs(index)).expect("kept");
    }
    assert_eq!(
        indexes(&store.load(&deployment()).expect("loaded")),
        [9, 6, 5, 4]
    );
    // Epoch 6 again, on a snapshot the chain gives it now: the file of the
    // earlier snapshot goes.
    let other = inputs_on(6, snapshot_of(deployment(), 51));
    store.keep(&other).expect("kept");
    let loaded = store.load(&deployment()).expect("loaded");
    assert_eq!(indexes(&loaded), [9, 6, 5, 4]);
    assert!(same(&loaded[1], &other));
    assert_eq!(files(&store).len(), 4);
}

#[test]
fn a_torn_write_leaves_the_file_before_it_and_is_passed_over() {
    let (_dir, store) = store();
    store.keep(&inputs(4)).expect("kept");
    let bytes = encode_epoch_file(&inputs(5)).expect("a file");
    let name = epoch_file_name(EpochIndex::new(5), &inputs(5).snapshot.digest);
    // A crash before the rename: the file beside the name, cut short.
    fs::write(
        store.dir.join(format!("{name}{TEMP_SUFFIX}")),
        &bytes[..bytes.len() / 2],
    )
    .expect("written");
    assert_eq!(indexes(&store.load(&deployment()).expect("loaded")), [4]);
    // A file cut short under its own name, as a disk that lost its tail
    // would leave it.
    fs::write(store.dir.join(&name), &bytes[..bytes.len() - 1]).expect("written");
    assert_eq!(indexes(&store.load(&deployment()).expect("loaded")), [4]);
    // The next keep of the epoch replaces both.
    store.keep(&inputs(5)).expect("kept");
    assert_eq!(indexes(&store.load(&deployment()).expect("loaded")), [5, 4]);
}

#[test]
fn a_file_whose_digest_does_not_verify_is_passed_over() {
    let (_dir, store) = store();
    store.keep(&inputs(4)).expect("kept");
    let five = inputs(5);
    let bytes = encode_epoch_file(&five).expect("a file");
    // A sound file under a name that states another digest.
    fs::write(
        store
            .dir
            .join(epoch_file_name(EpochIndex::new(5), &[0xee; 32])),
        &bytes,
    )
    .expect("written");
    // A sound file under another epoch's name.
    fs::write(
        store
            .dir
            .join(epoch_file_name(EpochIndex::new(6), &five.snapshot.digest)),
        &bytes,
    )
    .expect("written");
    // A byte of the snapshot changed, the check made again: the layout
    // reads back as another snapshot, whose digest is not the name's.
    let mut changed = bytes.clone();
    let at = changed.len() - CHECK_LEN - 40;
    changed[at] ^= 1;
    let body_len = changed.len() - 8 - CHECK_LEN;
    let sum = check(&changed[8..8 + body_len]);
    changed[8 + body_len..].copy_from_slice(&sum);
    fs::write(
        store
            .dir
            .join(epoch_file_name(EpochIndex::new(7), &five.snapshot.digest)),
        &changed,
    )
    .expect("written");
    // A byte changed with no new check.
    let mut flipped = bytes;
    flipped[20] ^= 1;
    fs::write(
        store
            .dir
            .join(epoch_file_name(EpochIndex::new(5), &five.snapshot.digest)),
        &flipped,
    )
    .expect("written");
    assert_eq!(indexes(&store.load(&deployment()).expect("loaded")), [4]);
}

// What is not a sound epoch of the node's deployment takes no place among
// the kept: four files of greater epochs, unsound or of another
// deployment, neither push out the epoch just kept nor are they removed.
#[test]
fn unsound_and_foreign_files_take_no_place_among_the_kept() {
    let (_dir, store) = store();
    let foreign = DeploymentId::from_script_hash([1; 28]);
    for index in [20, 21] {
        store
            .keep(&inputs_on(index, snapshot_of(foreign, 50)))
            .expect("kept");
    }
    for index in [22_u64, 23] {
        let name = epoch_file_name(EpochIndex::new(index), &[7; 32]);
        fs::write(store.dir.join(name), b"not an epoch").expect("written");
    }
    let before: Vec<String> = files(&store);
    let kept = inputs(3);
    store.keep(&kept).expect("kept");
    let loaded = store.load(&deployment()).expect("loaded");
    assert_eq!(indexes(&loaded), [3]);
    // The others are left as they were.
    let after = files(&store);
    assert_eq!(after.len(), before.len() + 1);
    assert!(before.iter().all(|name| after.contains(name)));
}

// The file just kept is never the one let go, though four greater epochs
// are kept.
#[test]
fn the_epoch_just_kept_is_never_let_go() {
    let (_dir, store) = store();
    for index in [5, 6, 7, 8] {
        store.keep(&inputs(index)).expect("kept");
    }
    store.keep(&inputs(2)).expect("kept");
    assert_eq!(
        indexes(&store.load(&deployment()).expect("loaded")),
        [8, 7, 6, 5, 2]
    );
    // The next keep lets it go.
    store.keep(&inputs(9)).expect("kept");
    assert_eq!(
        indexes(&store.load(&deployment()).expect("loaded")),
        [9, 8, 7, 6]
    );
}

#[test]
fn another_deployments_epoch_is_passed_over_and_not_imported() {
    let (_dir, store) = store();
    let foreign = inputs_on(5, snapshot_of(DeploymentId::from_script_hash([1; 28]), 50));
    store.keep(&foreign).expect("kept");
    assert!(store.load(&deployment()).expect("loaded").is_empty());
    let bytes = encode_epoch_file(&foreign).expect("a file");
    let (_other, fresh) = super::tests::store();
    assert_eq!(
        fresh.import(&bytes, &deployment()),
        Err(ImportError::WrongDeployment)
    );
    assert_eq!(
        fresh.import(&bytes[1..], &deployment()),
        Err(ImportError::NotAnEpoch)
    );
    assert!(files(&fresh).is_empty());
}

#[test]
fn an_exported_epoch_imports_as_the_same_epoch() {
    let (_dir, store) = store();
    for index in [4, 5] {
        store.keep(&inputs(index)).expect("kept");
    }
    let (index, bytes) = store
        .export(Some(EpochIndex::new(4)), &deployment())
        .expect("read")
        .expect("epoch 4 is kept");
    assert_eq!(index, EpochIndex::new(4));
    assert_eq!(
        store
            .export(None, &deployment())
            .expect("read")
            .map(|(index, _)| index),
        Some(EpochIndex::new(5))
    );
    assert_eq!(
        store
            .export(Some(EpochIndex::new(3)), &deployment())
            .expect("read"),
        None
    );

    let (_other, fresh) = super::tests::store();
    assert_eq!(
        fresh.import(&bytes, &deployment()),
        Ok((EpochIndex::new(4), inputs(4).snapshot.digest))
    );
    let loaded = fresh.load(&deployment()).expect("loaded");
    assert_eq!(loaded.len(), 1);
    assert!(same(&loaded[0], &inputs(4)));
}

// The pinned epoch's file stays however many later epochs are kept
// after it, and however the chain gives its index again.
#[test]
fn the_pinned_epoch_is_never_let_go() {
    let (_dir, store) = store();
    let two = inputs(2);
    let store = store.pinned(Some((two.index, two.snapshot.digest)));
    store.keep(&two).expect("kept");
    for index in 3..=8 {
        store.keep(&inputs(index)).expect("kept");
    }
    store
        .keep(&inputs_on(2, snapshot_of(deployment(), 51)))
        .expect("kept");
    // The file just kept stays until the next keep; the pinned one stays.
    let loaded = store.load(&deployment()).expect("loaded");
    assert_eq!(indexes(&loaded), [8, 7, 6, 5, 2, 2]);
    store.keep(&inputs(9)).expect("kept");
    let loaded = store.load(&deployment()).expect("loaded");
    assert_eq!(indexes(&loaded), [9, 8, 7, 6, 2]);
    assert!(loaded.iter().any(|inputs| same(inputs, &two)));
}

// Under a pin, only the pinned epoch and snapshot import, older than the
// kept four or not; without one, an epoch before one kept already is
// refused, for the node would not start from it. Nothing refused is
// written.
#[test]
fn an_import_is_refused_unless_the_node_would_start_from_it() {
    let (_dir, store) = store();
    for index in 3..=7 {
        store.keep(&inputs(index)).expect("kept");
    }
    let two = encode_epoch_file(&inputs(2)).expect("a file");
    let other_two =
        encode_epoch_file(&inputs_on(2, snapshot_of(deployment(), 51))).expect("a file");
    let before = files(&store);

    assert_eq!(
        store.import(&two, &deployment()),
        Err(ImportError::Superseded)
    );
    let pinned = store
        .clone()
        .pinned(Some((EpochIndex::new(2), inputs(2).snapshot.digest)));
    assert_eq!(
        pinned.import(&other_two, &deployment()),
        Err(ImportError::NotPinned)
    );
    assert_eq!(
        pinned.import(
            &encode_epoch_file(&inputs(7)).expect("a file"),
            &deployment()
        ),
        Err(ImportError::NotPinned)
    );
    assert_eq!(files(&store), before);

    assert_eq!(
        pinned.import(&two, &deployment()),
        Ok((EpochIndex::new(2), inputs(2).snapshot.digest))
    );
    assert_eq!(
        indexes(&store.load(&deployment()).expect("loaded")),
        [7, 6, 5, 4, 2]
    );
    let eight = encode_epoch_file(&inputs(8)).expect("a file");
    assert_eq!(
        store.import(&eight, &deployment()),
        Ok((EpochIndex::new(8), inputs(8).snapshot.digest))
    );
}

// A sound file whose slots are not the ones its schedule gives the epoch
// is passed over, an older one taken in its place, and is not imported.
#[test]
fn an_epoch_whose_slots_are_not_scheduled_is_passed_over_and_not_imported() {
    let (_dir, store) = store();
    store.keep(&inputs(4)).expect("kept");
    let five = inputs(5);
    for shifted in [
        EpochInputs {
            start_slot: Slot(five.start_slot.0 + 1),
            ..five.clone()
        },
        EpochInputs {
            end_slot: Slot(five.end_slot.0 + 1),
            ..five.clone()
        },
    ] {
        let bytes = encode_epoch_file(&shifted).expect("a file");
        let name = epoch_file_name(shifted.index, &shifted.snapshot.digest);
        fs::write(store.dir.join(&name), &bytes).expect("written");
        assert_eq!(indexes(&store.load(&deployment()).expect("loaded")), [4]);
        let (_other, fresh) = super::tests::store();
        assert_eq!(
            fresh.import(&bytes, &deployment()),
            Err(ImportError::NotAnEpoch)
        );
    }
}

// Without a pin, the same epoch on another snapshot than the kept one is
// refused; a later file that a start would pass over does not stand in
// the way.
#[test]
fn an_import_is_measured_against_the_epochs_a_start_would_take() {
    let (_dir, store) = store();
    store.keep(&inputs(4)).expect("kept");
    let other_four =
        encode_epoch_file(&inputs_on(4, snapshot_of(deployment(), 51))).expect("a file");
    assert_eq!(
        store.import(&other_four, &deployment()),
        Err(ImportError::Superseded)
    );
    assert_eq!(
        store.import(
            &encode_epoch_file(&inputs(4)).expect("a file"),
            &deployment()
        ),
        Ok((EpochIndex::new(4), inputs(4).snapshot.digest))
    );
    let six = inputs(6);
    fs::write(
        store
            .dir
            .join(epoch_file_name(six.index, &six.snapshot.digest)),
        b"PSE1 cut short",
    )
    .expect("written");
    assert_eq!(
        store.import(
            &encode_epoch_file(&inputs(5)).expect("a file"),
            &deployment()
        ),
        Ok((EpochIndex::new(5), inputs(5).snapshot.digest))
    );
}

#[test]
fn the_clock_reads_back_and_a_broken_clock_file_is_none() {
    let (_dir, store) = store();
    assert_eq!(store.clock(), None);
    let anchor = ClockAnchor {
        slot: Slot(12),
        unix_ms: 1_700_000_000_000,
        slot_length_ms: 1_000,
    };
    store.keep_clock(anchor).expect("kept");
    assert_eq!(store.clock(), Some(anchor));
    let path = store.dir.join(CLOCK_FILE);
    let mut bytes = fs::read(&path).expect("read");
    bytes[6] ^= 1;
    fs::write(&path, &bytes).expect("written");
    assert_eq!(store.clock(), None);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// No prefix of an epoch file, and no file with one byte changed,
    /// reads as an epoch, unless the change is one the check cannot see.
    #[test]
    fn a_damaged_epoch_file_reads_as_none(cut in any::<usize>(), at in any::<usize>(), bit in 0_u8..8) {
        let bytes = encode_epoch_file(&inputs(5)).expect("a file");
        prop_assert!(decode_epoch_file(&bytes[..cut % bytes.len()]).is_none());
        let mut flipped = bytes.clone();
        flipped[at % bytes.len()] ^= 1 << bit;
        prop_assert!(decode_epoch_file(&flipped).is_none());
    }
}
