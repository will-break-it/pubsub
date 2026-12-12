use std::path::Path;
use std::sync::Arc;

use proptest::prelude::*;

use super::{tick, LogClock};
use crate::chain::{ChainSource, DevnetChain, DevnetGenesis, Durability, Slot};
use crate::epoch::{ManualClock, WallClock};

const START_MS: u64 = 1_700_000_000_000;
const SLOT_MS: u64 = 1_000;

fn devnet(dir: &Path) {
    DevnetChain::init(
        dir,
        &DevnetGenesis {
            system_start_unix_ms: START_MS,
            slot_length_ms: SLOT_MS,
        },
    )
    .expect("a new devnet");
}

/// The lines of the devnet's log.
fn lines(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("chain.log"))
        .expect("the log")
        .lines()
        .count()
}

fn tip_slot(dir: &Path) -> Slot {
    DevnetChain::open(dir, Arc::new(ManualClock::new(0)), Durability::NoSync)
        .and_then(|mut chain| chain.tip())
        .expect("a tip")
        .slot
}

// A devnet with nothing on it is at its slot 0; the clock reads the time
// of the slot of the last record, and appends nothing when it is read.
#[test]
fn the_clock_reads_the_slot_of_the_last_record() {
    let root = tempfile::tempdir().expect("a directory");
    devnet(root.path());
    let clock = LogClock::open(root.path()).expect("the clock");
    assert_eq!(clock.now_unix_ms(), START_MS);
    assert_eq!(lines(root.path()), 0);

    assert_eq!(tick(root.path(), 3).expect("a tick"), Slot(3));
    assert_eq!(clock.now_unix_ms(), START_MS + 3 * SLOT_MS);
    assert_eq!(tick(root.path(), 2).expect("a tick"), Slot(5));
    assert_eq!(clock.now_unix_ms(), START_MS + 5 * SLOT_MS);
    assert_eq!(lines(root.path()), 2);
}

// Each tick appends exactly one record, `slots` past the last.
#[test]
fn a_tick_appends_one_record() {
    let root = tempfile::tempdir().expect("a directory");
    devnet(root.path());
    for (n, slots) in [1_u64, 1, 7, 30].into_iter().enumerate() {
        let before = tip_slot(root.path());
        let after = tick(root.path(), slots).expect("a tick");
        assert_eq!(after, Slot(before.0 + slots));
        assert_eq!(lines(root.path()), n + 1);
    }
    // No slots, no record.
    assert_eq!(tick(root.path(), 0).expect("nothing to do"), Slot(39));
    assert_eq!(lines(root.path()), 4);
}

// A log that cannot be read leaves the clock where it was.
#[test]
fn a_log_that_cannot_be_read_leaves_the_clock_where_it_was() {
    let root = tempfile::tempdir().expect("a directory");
    devnet(root.path());
    let clock = LogClock::open(root.path()).expect("the clock");
    tick(root.path(), 4).expect("a tick");
    assert_eq!(clock.now_unix_ms(), START_MS + 4 * SLOT_MS);
    std::fs::rename(root.path().join("chain.log"), root.path().join("away")).expect("moved");
    assert_eq!(clock.now_unix_ms(), START_MS + 4 * SLOT_MS);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    // Whatever the ticks and the readings between them, the clock never
    // goes back, and reads the time of the last record's slot.
    #[test]
    fn the_clock_never_goes_back(ticks in proptest::collection::vec(0_u64..20, 1..12)) {
        let root = tempfile::tempdir().expect("a directory");
        devnet(root.path());
        let clock = LogClock::open(root.path()).expect("the clock");
        let mut last = clock.now_unix_ms();
        for slots in ticks {
            let slot = tick(root.path(), slots).expect("a tick");
            let now = clock.now_unix_ms();
            prop_assert!(now >= last);
            prop_assert_eq!(now, START_MS + slot.0 * SLOT_MS);
            last = now;
        }
    }
}
