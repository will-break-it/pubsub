//! Clocks: the wall-clock time, and the slot a time falls in.
//!
//! Slots are the chain's unit of time, and epoch boundaries are slots. A
//! node reads the time through a [`WallClock`] and turns it into a slot with
//! a [`SlotClock`], which a chain source's [`ClockAnchor`] calibrates: one
//! slot, the time it begins, and the length of a slot.
//!
//! The clock is a seam so that tests, and a devnet whose time is its chain
//! log, can say what time it is. Nothing in the pure core reads a clock;
//! the shell does, and tells the core the slot.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::chain::{ClockAnchor, Slot};

/// A source of the current time.
pub trait WallClock: Send + Sync + 'static {
    /// The current time in milliseconds since the Unix epoch.
    fn now_unix_ms(&self) -> u64;
}

/// The operating system's clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl WallClock for SystemClock {
    /// A system time before the Unix epoch reads as 0.
    fn now_unix_ms(&self) -> u64 {
        unix_ms_of(SystemTime::now())
    }
}

/// The whole milliseconds from the Unix epoch to `time`. A time before the
/// Unix epoch reads as 0.
fn unix_ms_of(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, whole_ms)
}

/// The whole milliseconds of `duration`, or the last representable time
/// for one that has more than 64 bits of them.
fn whole_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// A clock that stands still until it is advanced. For tests.
#[derive(Debug)]
pub struct ManualClock {
    now_unix_ms: AtomicU64,
}

impl ManualClock {
    /// A clock that reads `unix_ms`.
    #[must_use]
    pub fn new(unix_ms: u64) -> Self {
        Self {
            now_unix_ms: AtomicU64::new(unix_ms),
        }
    }

    /// Moves the clock forward by `ms` milliseconds. It stops at the last
    /// representable time.
    pub fn advance(&self, ms: u64) {
        // The closure always returns a value, so the update cannot fail.
        let _ = self
            .now_unix_ms
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                Some(now.saturating_add(ms))
            });
    }
}

impl WallClock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.now_unix_ms.load(Ordering::SeqCst)
    }
}

/// Why a slot clock cannot be built.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ClockError {
    /// An anchor whose slots have no length.
    #[error("slot length must be at least one millisecond")]
    ZeroSlotLength,
}

/// The relation between time and slots.
///
/// A value of this type always has a slot length of at least one
/// millisecond.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotClock {
    /// The anchored slot.
    slot: Slot,
    /// When the anchored slot begins, in milliseconds since the Unix epoch.
    unix_ms: u64,
    /// The length of a slot in milliseconds.
    slot_length_ms: NonZeroU64,
}

impl SlotClock {
    /// The clock calibrated by `anchor`.
    ///
    /// An anchor comes from a chain source. One whose slot length is zero
    /// is refused.
    pub fn new(anchor: ClockAnchor) -> Result<Self, ClockError> {
        Ok(Self {
            slot: anchor.slot,
            unix_ms: anchor.unix_ms,
            slot_length_ms: NonZeroU64::new(anchor.slot_length_ms)
                .ok_or(ClockError::ZeroSlotLength)?,
        })
    }

    /// The slot that contains the time `unix_ms`.
    ///
    /// A time before slot 0 begins reads as slot 0, and a time beyond the
    /// last slot as the last slot.
    #[must_use]
    pub fn slot_at(&self, unix_ms: u64) -> Slot {
        let slot = if let Some(since) = unix_ms.checked_sub(self.unix_ms) {
            // At or after the anchor: the slots that have ended since.
            self.slot.0.saturating_add(since / self.slot_length_ms)
        } else {
            // Before the anchor: the slots that begin after this time, up
            // to and including the anchored one.
            let before = self.unix_ms.abs_diff(unix_ms);
            self.slot
                .0
                .saturating_sub(before.div_ceil(self.slot_length_ms.get()))
        };
        Slot(slot)
    }

    /// The time at which `slot` begins, in milliseconds since the Unix
    /// epoch.
    ///
    /// A slot that began before the Unix epoch reads as 0, and one that
    /// begins beyond the last representable time as that time.
    #[must_use]
    pub fn unix_ms_of(&self, slot: Slot) -> u64 {
        let length = self.slot_length_ms.get();
        if let Some(after) = slot.0.checked_sub(self.slot.0) {
            self.unix_ms.saturating_add(after.saturating_mul(length))
        } else {
            let before = self.slot.0.abs_diff(slot.0);
            self.unix_ms.saturating_sub(before.saturating_mul(length))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use proptest::prelude::*;

    use super::{unix_ms_of, whole_ms, ClockError, ManualClock, SlotClock, WallClock};
    use crate::chain::{ClockAnchor, Slot};

    fn slot_clock(slot: u64, unix_ms: u64, slot_length_ms: u64) -> SlotClock {
        SlotClock::new(ClockAnchor {
            slot: Slot(slot),
            unix_ms,
            slot_length_ms,
        })
        .expect("a slot length of at least one millisecond")
    }

    /// The slot of a time, in arithmetic wide enough not to overflow.
    fn slot_by_the_model(slot: u64, unix_ms: u64, slot_length_ms: u64, at: u64) -> u64 {
        let since = i128::from(at) - i128::from(unix_ms);
        let slots = since.div_euclid(i128::from(slot_length_ms));
        let wide = i128::from(slot) + slots;
        u64::try_from(wide.max(0)).unwrap_or(u64::MAX)
    }

    /// The time a slot begins at, in arithmetic wide enough not to
    /// overflow.
    fn time_by_the_model(slot: u64, unix_ms: u64, slot_length_ms: u64, of: u64) -> u64 {
        let slots = i128::from(of) - i128::from(slot);
        let wide = slots
            .checked_mul(i128::from(slot_length_ms))
            .and_then(|ms| ms.checked_add(i128::from(unix_ms)));
        match wide {
            Some(ms) => u64::try_from(ms.max(0)).unwrap_or(u64::MAX),
            None if slots < 0 => 0,
            None => u64::MAX,
        }
    }

    fn any_u64() -> impl Strategy<Value = u64> {
        prop_oneof![
            0_u64..5_000,
            any::<u64>(),
            (0_u64..5_000).prop_map(|below| u64::MAX - below),
        ]
    }

    // ---- wall clocks ----------------------------------------------------------

    #[test]
    fn a_manual_clock_reads_what_it_was_set_to() {
        assert_eq!(ManualClock::new(0).now_unix_ms(), 0);
        assert_eq!(
            ManualClock::new(1_700_000_000_000).now_unix_ms(),
            1_700_000_000_000
        );
    }

    #[test]
    fn a_manual_clock_moves_only_when_advanced() {
        let clock = ManualClock::new(1_000);
        assert_eq!(clock.now_unix_ms(), 1_000);
        assert_eq!(clock.now_unix_ms(), 1_000);
        clock.advance(250);
        assert_eq!(clock.now_unix_ms(), 1_250);
        clock.advance(0);
        assert_eq!(clock.now_unix_ms(), 1_250);
        clock.advance(1);
        clock.advance(2);
        assert_eq!(clock.now_unix_ms(), 1_253);
    }

    #[test]
    fn a_manual_clock_stops_at_the_last_time() {
        let clock = ManualClock::new(u64::MAX - 5);
        clock.advance(10);
        assert_eq!(clock.now_unix_ms(), u64::MAX);
        clock.advance(u64::MAX);
        assert_eq!(clock.now_unix_ms(), u64::MAX);
    }

    // The clock is shared: whoever holds it as a wall clock sees the time
    // its owner sets.
    #[test]
    fn a_shared_manual_clock_is_one_clock() {
        let manual = Arc::new(ManualClock::new(500));
        let wall: Arc<dyn WallClock> = manual.clone();
        manual.advance(40);
        assert_eq!(wall.now_unix_ms(), 540);
    }

    // What the system clock reads is the system's time through this
    // function. The times here are fixed: no test reads the machine's
    // clock.
    #[test]
    fn a_system_time_reads_as_whole_milliseconds_since_the_unix_epoch() {
        let after = |duration| UNIX_EPOCH + duration;
        assert_eq!(unix_ms_of(UNIX_EPOCH), 0);
        assert_eq!(unix_ms_of(after(Duration::from_millis(1))), 1);
        assert_eq!(unix_ms_of(after(Duration::from_millis(1_234))), 1_234);
        // The unit: a second and a half, and a time in 2023.
        assert_eq!(unix_ms_of(after(Duration::from_secs_f64(1.5))), 1_500);
        assert_eq!(
            unix_ms_of(after(Duration::from_secs(1_700_000_000))),
            1_700_000_000_000,
        );
        // A part of a millisecond is dropped.
        assert_eq!(unix_ms_of(after(Duration::from_nanos(999_999))), 0);
        assert_eq!(unix_ms_of(after(Duration::from_nanos(1_999_999))), 1);
    }

    #[test]
    fn a_system_time_before_the_unix_epoch_reads_as_zero() {
        let before = |duration| UNIX_EPOCH - duration;
        assert_eq!(unix_ms_of(before(Duration::from_nanos(1))), 0);
        assert_eq!(unix_ms_of(before(Duration::from_millis(1))), 0);
        assert_eq!(unix_ms_of(before(Duration::from_secs(1))), 0);
        assert_eq!(unix_ms_of(before(Duration::from_secs(1_700_000_000))), 0);
    }

    #[test]
    fn a_time_beyond_sixty_four_bits_of_milliseconds_reads_as_the_last_time() {
        let last = Duration::from_millis(u64::MAX);
        assert_eq!(whole_ms(Duration::ZERO), 0);
        assert_eq!(whole_ms(Duration::from_millis(u64::MAX - 1)), u64::MAX - 1);
        assert_eq!(whole_ms(last), u64::MAX);
        assert_eq!(whole_ms(last + Duration::from_millis(1)), u64::MAX);
        assert_eq!(whole_ms(Duration::MAX), u64::MAX);
    }

    // ---- the slot clock -------------------------------------------------------

    #[test]
    fn a_slot_length_of_zero_is_refused() {
        let anchor = ClockAnchor {
            slot: Slot(10),
            unix_ms: 1_000,
            slot_length_ms: 0,
        };
        assert_eq!(SlotClock::new(anchor), Err(ClockError::ZeroSlotLength));
        assert!(SlotClock::new(ClockAnchor {
            slot_length_ms: 1,
            ..anchor
        })
        .is_ok());
    }

    #[test]
    fn a_time_is_in_the_slot_that_has_begun_and_not_ended() {
        // Slot 100 begins at 1,000,000 ms; slots last one second.
        let clock = slot_clock(100, 1_000_000, 1_000);
        assert_eq!(clock.slot_at(1_000_000), Slot(100));
        assert_eq!(clock.slot_at(1_000_999), Slot(100));
        assert_eq!(clock.slot_at(1_001_000), Slot(101));
        assert_eq!(clock.slot_at(1_010_500), Slot(110));
        assert_eq!(clock.slot_at(999_999), Slot(99));
        assert_eq!(clock.slot_at(999_000), Slot(99));
        assert_eq!(clock.slot_at(998_999), Slot(98));
        assert_eq!(clock.slot_at(900_000), Slot(0));
    }

    #[test]
    fn a_slot_begins_a_whole_number_of_slot_lengths_from_the_anchor() {
        let clock = slot_clock(100, 1_000_000, 1_000);
        assert_eq!(clock.unix_ms_of(Slot(100)), 1_000_000);
        assert_eq!(clock.unix_ms_of(Slot(101)), 1_001_000);
        assert_eq!(clock.unix_ms_of(Slot(99)), 999_000);
        assert_eq!(clock.unix_ms_of(Slot(0)), 900_000);
        // Three thousand million slots on, and back.
        assert_eq!(clock.unix_ms_of(Slot(3_000_000_100)), 3_000_001_000_000);
        assert_eq!(clock.slot_at(3_000_001_000_999), Slot(3_000_000_100));
        // And as far before an anchor late enough to have them.
        let late = slot_clock(4_000_000_000, 5_000_000_000_000, 1_000);
        assert_eq!(late.unix_ms_of(Slot(1_000_000_000)), 2_000_000_000_000);
        assert_eq!(late.slot_at(2_000_000_000_999), Slot(1_000_000_000));
        assert_eq!(late.slot_at(1_999_999_999_999), Slot(999_999_999));
        // A devnet's short slots.
        let fast = slot_clock(0, 5_000, 20);
        assert_eq!(fast.unix_ms_of(Slot(3)), 5_060);
        assert_eq!(fast.slot_at(5_059), Slot(2));
        assert_eq!(fast.slot_at(5_060), Slot(3));
    }

    // Slot 0 begins at 8,000 ms; every earlier time reads as slot 0.
    #[test]
    fn a_time_before_slot_zero_reads_as_slot_zero() {
        let clock = slot_clock(2, 10_000, 1_000);
        assert_eq!(clock.slot_at(9_999), Slot(1));
        assert_eq!(clock.slot_at(8_000), Slot(0));
        assert_eq!(clock.slot_at(7_999), Slot(0));
        assert_eq!(clock.slot_at(1), Slot(0));
        assert_eq!(clock.slot_at(0), Slot(0));
    }

    #[test]
    fn a_time_beyond_the_last_slot_reads_as_the_last_slot() {
        let clock = slot_clock(u64::MAX - 1, 1_000, 10);
        assert_eq!(clock.slot_at(1_009), Slot(u64::MAX - 1));
        assert_eq!(clock.slot_at(1_010), Slot(u64::MAX));
        assert_eq!(clock.slot_at(1_020), Slot(u64::MAX));
        assert_eq!(clock.slot_at(u64::MAX), Slot(u64::MAX));
    }

    #[test]
    fn the_time_of_a_slot_stays_within_the_representable_times() {
        // Slot 5 begins at 3,000 ms: slot 2 began at the Unix epoch and
        // slots 1 and 0 before it.
        let early = slot_clock(5, 3_000, 1_000);
        assert_eq!(early.unix_ms_of(Slot(3)), 1_000);
        assert_eq!(early.unix_ms_of(Slot(2)), 0);
        assert_eq!(early.unix_ms_of(Slot(1)), 0);
        assert_eq!(early.unix_ms_of(Slot(0)), 0);

        let late = slot_clock(0, u64::MAX - 25, 10);
        assert_eq!(late.unix_ms_of(Slot(2)), u64::MAX - 5);
        assert_eq!(late.unix_ms_of(Slot(3)), u64::MAX);
        assert_eq!(late.unix_ms_of(Slot(u64::MAX)), u64::MAX);
        assert_eq!(slot_clock(u64::MAX, 7, u64::MAX).unix_ms_of(Slot(0)), 0);
    }

    proptest! {
        // The round trip: a slot begins at a time that is in it, the
        // millisecond before is in the slot before, and the slot lasts its
        // length.
        #[test]
        fn a_slot_holds_the_time_it_begins_at_and_lasts_its_length(
            anchored in 0_u64..1_000_000,
            unix_ms in 1_000_000_000_000_u64..2_000_000_000_000,
            slot_length_ms in 1_u64..100_000,
            slot in 0_u64..2_000_000,
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            let begins = clock.unix_ms_of(Slot(slot));
            prop_assert_eq!(clock.slot_at(begins), Slot(slot));
            prop_assert_eq!(clock.slot_at(begins + slot_length_ms - 1), Slot(slot));
            prop_assert_eq!(clock.slot_at(begins + slot_length_ms), Slot(slot + 1));
            prop_assert_eq!(clock.slot_at(begins - 1), Slot(slot.saturating_sub(1)));
            prop_assert_eq!(clock.unix_ms_of(Slot(slot + 1)) - begins, slot_length_ms);
        }

        #[test]
        fn a_time_is_within_the_slot_it_reads_as(
            anchored in 0_u64..1_000_000,
            unix_ms in 1_000_000_000_000_u64..2_000_000_000_000,
            slot_length_ms in 1_u64..100_000,
            at in 1_000_000_000_000_u64..2_000_000_000_000,
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            let slot = clock.slot_at(at);
            let begins = clock.unix_ms_of(slot);
            // Before slot 0 the time reads as slot 0 without being in it.
            if at >= clock.unix_ms_of(Slot(0)) {
                prop_assert!(begins <= at);
                prop_assert!(at - begins < slot_length_ms);
            } else {
                prop_assert_eq!(slot, Slot(0));
            }
        }

        // Any anchor a chain source could give and any time: the slot the
        // unbounded arithmetic gives, held to the range of slots. Nothing
        // panics and nothing wraps.
        #[test]
        fn the_slot_of_any_time_is_the_model_s(
            anchored in any_u64(),
            unix_ms in any_u64(),
            slot_length_ms in any_u64().prop_map(|ms| ms.max(1)),
            at in any_u64(),
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            prop_assert_eq!(
                clock.slot_at(at),
                Slot(slot_by_the_model(anchored, unix_ms, slot_length_ms, at)),
            );
        }

        #[test]
        fn the_time_of_any_slot_is_the_model_s(
            anchored in any_u64(),
            unix_ms in any_u64(),
            slot_length_ms in any_u64().prop_map(|ms| ms.max(1)),
            of in any_u64(),
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            prop_assert_eq!(
                clock.unix_ms_of(Slot(of)),
                time_by_the_model(anchored, unix_ms, slot_length_ms, of),
            );
        }

        // The same two comparisons far from the anchor on either side, over
        // numbers small enough that every product is exact. In the second
        // the anchor is late enough that no slot begins before the Unix
        // epoch, so nothing saturates.
        #[test]
        fn the_slot_of_a_time_far_from_the_anchor_is_the_model_s(
            anchored in 0_u64..1_000_000_000_000,
            unix_ms in 0_u64..4_000_000_000_000,
            slot_length_ms in 1_u64..100_000,
            at in 0_u64..4_000_000_000_000,
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            prop_assert_eq!(
                clock.slot_at(at),
                Slot(slot_by_the_model(anchored, unix_ms, slot_length_ms, at)),
            );
        }

        #[test]
        fn the_time_of_a_slot_far_from_the_anchor_is_the_model_s(
            anchored in 0_u64..1_000_000_000_000,
            unix_ms in 100_000_000_000_000_000_u64..200_000_000_000_000_000,
            slot_length_ms in 1_u64..100_000,
            of in 0_u64..1_000_000_000_000,
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            prop_assert_eq!(
                clock.unix_ms_of(Slot(of)),
                time_by_the_model(anchored, unix_ms, slot_length_ms, of),
            );
        }

        // Time does not run backwards through the clock.
        #[test]
        fn a_later_time_is_in_no_earlier_slot(
            anchored in any_u64(),
            unix_ms in any_u64(),
            slot_length_ms in any_u64().prop_map(|ms| ms.max(1)),
            a in any_u64(),
            b in any_u64(),
        ) {
            let clock = slot_clock(anchored, unix_ms, slot_length_ms);
            let (earlier, later) = (a.min(b), a.max(b));
            prop_assert!(clock.slot_at(earlier) <= clock.slot_at(later));
        }
    }
}
