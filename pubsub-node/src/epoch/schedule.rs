//! The epoch schedule: which slots each dissemination epoch covers, and the
//! registration cutoff of an epoch.
//!
//! A deployment's parameter output anchors the schedule: epoch
//! `anchor_epoch` starts at slot `anchor_slot`, and every epoch lasts
//! `t_epoch` slots. An announced change of the length takes effect at the
//! start of epoch `effective_from`; from that epoch on the new length
//! applies:
//!
//! ```text
//! start(e) = anchor_slot + (e − anchor_epoch) × t_epoch                           e ≤ effective_from, or no change
//! start(e) = start(effective_from) + (e − effective_from) × pending.t_epoch       e > effective_from
//! end(e)   = start(e + 1)                                                         exclusive
//! ```
//!
//! When the change is promoted the output is re-anchored at
//! `(effective_from, start(effective_from))` with the new length
//! ([`EpochSchedule::promoted`]). Promotion moves no epoch, so a node needs
//! only the output it reads, promoted or not, and never the history of
//! earlier lengths.
//!
//! The registration cutoff of an epoch is the slot up to which the
//! registries count for it. It lies `margin` slots before the slot at which
//! the epoch's randomness is fixed, and that slot is the beacon's to say
//! ([`BeaconSource::fixing_slot`]): membership is settled before the
//! randomness that draws the topology over it (CIP, "The snapshot and the
//! registration cutoff").
//!
//! Every number here is read from the chain. All arithmetic is checked, and
//! a schedule that cannot be evaluated in 64 bits is an error, never a
//! wrapped slot.

use super::context::EpochIndex;
use crate::chain::{BeaconSource, ParametersDatum, PendingChange, Slot};

/// Why a schedule, or a slot of it, cannot be given.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ScheduleError {
    /// An epoch length of zero slots: the current one, an announced one, or
    /// the ledger epoch length of a beacon descriptor.
    #[error("epoch length must be at least one slot")]
    ZeroLength,
    /// An announced change that takes effect at or before the anchor epoch.
    #[error("pending change must take effect after the anchor")]
    PendingNotAfterAnchor,
    /// An epoch before the one the schedule is anchored at. The schedule
    /// says nothing about it.
    #[error("epoch {0} precedes the schedule anchor")]
    BeforeAnchor(EpochIndex),
    /// A slot or an epoch index beyond 64 bits.
    #[error("slot arithmetic overflow")]
    Overflow,
    /// A cutoff margin of zero slots.
    #[error("cutoff margin must be at least one slot")]
    ZeroMargin,
    /// A fixing slot or a cutoff before slot zero.
    #[error("cutoff would precede slot zero")]
    CutoffUnderflow,
    /// An epoch that starts before the first ledger epoch the beacon
    /// descriptor describes.
    #[error("epoch starts before the first ledger epoch the beacon describes")]
    BeforeLedgerZero,
}

/// The schedule of a deployment's epochs, as one parameter output states it.
///
/// A value of this type always has an epoch length of at least one slot,
/// and an announced change, if there is one, has a length of at least one
/// slot and takes effect after the anchor epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochSchedule {
    anchor_epoch: EpochIndex,
    anchor_slot: Slot,
    t_epoch: u64,
    pending: Option<PendingChange>,
}

impl EpochSchedule {
    /// The schedule anchored at epoch `anchor_epoch`, slot `anchor_slot`,
    /// with epochs of `t_epoch` slots and the announced change `pending`.
    pub fn new(
        anchor_epoch: EpochIndex,
        anchor_slot: Slot,
        t_epoch: u64,
        pending: Option<PendingChange>,
    ) -> Result<Self, ScheduleError> {
        if t_epoch == 0 {
            return Err(ScheduleError::ZeroLength);
        }
        if let Some(change) = pending {
            if change.t_epoch == 0 {
                return Err(ScheduleError::ZeroLength);
            }
            if change.effective_from <= anchor_epoch {
                return Err(ScheduleError::PendingNotAfterAnchor);
            }
        }
        Ok(Self {
            anchor_epoch,
            anchor_slot,
            t_epoch,
            pending,
        })
    }

    /// The schedule a parameters datum states.
    ///
    /// A decoded datum already satisfies the rules checked here; one built
    /// by hand need not.
    pub fn from_parameters(parameters: &ParametersDatum) -> Result<Self, ScheduleError> {
        Self::new(
            parameters.anchor_epoch,
            parameters.anchor_slot,
            parameters.t_epoch,
            parameters.pending,
        )
    }

    /// The epoch the schedule is anchored at.
    #[must_use]
    pub fn anchor_epoch(&self) -> EpochIndex {
        self.anchor_epoch
    }

    /// The slot at which the anchor epoch starts.
    #[must_use]
    pub fn anchor_slot(&self) -> Slot {
        self.anchor_slot
    }

    /// The length in slots of an epoch before any announced change takes
    /// effect. At least 1.
    #[must_use]
    pub fn t_epoch(&self) -> u64 {
        self.t_epoch
    }

    /// The announced change of the epoch length, if there is one.
    #[must_use]
    pub fn pending(&self) -> Option<PendingChange> {
        self.pending
    }

    /// The first slot of epoch `e`.
    pub fn start_slot(&self, e: EpochIndex) -> Result<Slot, ScheduleError> {
        let since_anchor = e
            .get()
            .checked_sub(self.anchor_epoch.get())
            .ok_or(ScheduleError::BeforeAnchor(e))?;
        // Of the epochs between the anchor and `e`, those before the change
        // have the current length and the others the new one.
        let (at_current_length, at_new_length, new_length) = match self.pending {
            Some(change) => {
                let before_change = self.epochs_before(change);
                (
                    since_anchor.min(before_change),
                    since_anchor.saturating_sub(before_change),
                    change.t_epoch,
                )
            }
            None => (since_anchor, 0, self.t_epoch),
        };
        at_current_length
            .checked_mul(self.t_epoch)
            .zip(at_new_length.checked_mul(new_length))
            .and_then(|(current, new)| current.checked_add(new))
            .and_then(|offset| self.anchor_slot.0.checked_add(offset))
            .map(Slot)
            .ok_or(ScheduleError::Overflow)
    }

    /// The slot after the last slot of epoch `e`: the first slot of the
    /// following epoch.
    pub fn end_slot(&self, e: EpochIndex) -> Result<Slot, ScheduleError> {
        self.start_slot(e.checked_next().ok_or(ScheduleError::Overflow)?)
    }

    /// The epoch that contains `slot`.
    ///
    /// `None` if the slot is before the anchor, where the schedule says
    /// nothing, or if the epoch's index is beyond 64 bits.
    #[must_use]
    pub fn epoch_at(&self, slot: Slot) -> Option<EpochIndex> {
        let since_anchor = slot.0.checked_sub(self.anchor_slot.0)?;
        // How many epochs of the current length have ended by `slot`.
        let at_current_length = since_anchor.checked_div(self.t_epoch)?;
        let epochs = match self.pending {
            // That many reach the change: the slot is at or after the start
            // of the change's epoch, and the rest of the way is in epochs
            // of the new length.
            Some(change) if at_current_length >= self.epochs_before(change) => {
                let before_change = self.epochs_before(change);
                let into_new_length =
                    since_anchor.checked_sub(before_change.checked_mul(self.t_epoch)?)?;
                before_change.checked_add(into_new_length.checked_div(change.t_epoch)?)?
            }
            _ => at_current_length,
        };
        self.anchor_epoch
            .get()
            .checked_add(epochs)
            .map(EpochIndex::new)
    }

    /// The schedule after the announced change is promoted: anchored at the
    /// first epoch of the new length, with that length and no change
    /// pending. It gives every epoch from its anchor on the slots this
    /// schedule gives it.
    ///
    /// `None` if no change is pending, or if the change takes effect beyond
    /// the last slot.
    #[must_use]
    pub fn promoted(&self) -> Option<EpochSchedule> {
        let change = self.pending?;
        Some(Self {
            anchor_epoch: change.effective_from,
            anchor_slot: self.start_slot(change.effective_from).ok()?,
            t_epoch: change.t_epoch,
            pending: None,
        })
    }

    /// How many epochs lie between the anchor and the epoch `change` takes
    /// effect at. At least 1 for the schedule's own change.
    fn epochs_before(&self, change: PendingChange) -> u64 {
        change
            .effective_from
            .get()
            .saturating_sub(self.anchor_epoch.get())
    }
}

/// The registration cutoff of epoch `e`: `margin` slots before the slot at
/// which `beacon` fixes the randomness of an epoch starting at `start(e)`.
///
/// The registry state of epoch `e` is the state after every confirmed
/// transaction in a slot up to and including the cutoff.
pub fn cutoff_slot(
    schedule: &EpochSchedule,
    beacon: &BeaconSource,
    margin: u64,
    e: EpochIndex,
) -> Result<Slot, ScheduleError> {
    if margin == 0 {
        return Err(ScheduleError::ZeroMargin);
    }
    let fixing = beacon.fixing_slot(schedule.start_slot(e)?)?;
    fixing
        .0
        .checked_sub(margin)
        .map(Slot)
        .ok_or(ScheduleError::CutoffUnderflow)
}

/// The most slots a registration cutoff can lie before the start of its
/// epoch, over every epoch a schedule could have: the notice a scheduled
/// change needs so that it is on the chain before the cutoff of the epoch
/// it applies from.
///
/// With the deterministic source every cutoff is `lead + margin` before its
/// epoch. With the ledger epoch nonce an epoch that starts in the last slot
/// of a ledger epoch has its cutoff `(epoch_length − 1) +
/// stabilisation_window + margin` before it. A sum beyond 64 bits is given
/// as `u64::MAX`.
#[must_use]
pub fn max_cutoff_lead(beacon: &BeaconSource, margin: u64) -> u64 {
    match beacon {
        BeaconSource::Deterministic { lead, .. } => lead.saturating_add(margin),
        BeaconSource::LedgerEpochNonce {
            epoch_length,
            stabilisation_window,
            ..
        } => epoch_length
            .saturating_sub(1)
            .saturating_add(*stabilisation_window)
            .saturating_add(margin),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{cutoff_slot, max_cutoff_lead, EpochSchedule, ScheduleError};
    use crate::chain::{Authority, BeaconSource, ParametersDatum, PendingChange, Slot};
    use crate::epoch::EpochIndex;

    // ---- builders -----------------------------------------------------------

    fn change(t_epoch: u64, effective_from: u64) -> PendingChange {
        PendingChange {
            t_epoch,
            effective_from: EpochIndex::new(effective_from),
        }
    }

    /// A schedule from plain numbers; the pending change is `(t_epoch,
    /// effective_from)`.
    fn schedule(
        anchor_epoch: u64,
        anchor_slot: u64,
        t_epoch: u64,
        pending: Option<(u64, u64)>,
    ) -> EpochSchedule {
        EpochSchedule::new(
            EpochIndex::new(anchor_epoch),
            Slot(anchor_slot),
            t_epoch,
            pending.map(|(length, from)| change(length, from)),
        )
        .expect("a valid schedule")
    }

    fn start(schedule: &EpochSchedule, e: u64) -> Result<u64, ScheduleError> {
        schedule.start_slot(EpochIndex::new(e)).map(|slot| slot.0)
    }

    fn end(schedule: &EpochSchedule, e: u64) -> Result<u64, ScheduleError> {
        schedule.end_slot(EpochIndex::new(e)).map(|slot| slot.0)
    }

    fn epoch_at(schedule: &EpochSchedule, slot: u64) -> Option<u64> {
        schedule.epoch_at(Slot(slot)).map(EpochIndex::get)
    }

    fn cutoff(
        schedule: &EpochSchedule,
        beacon: &BeaconSource,
        margin: u64,
        e: u64,
    ) -> Result<u64, ScheduleError> {
        cutoff_slot(schedule, beacon, margin, EpochIndex::new(e)).map(|slot| slot.0)
    }

    fn deterministic(lead: u64) -> BeaconSource {
        BeaconSource::Deterministic {
            seed: vec![0x5e; 16],
            lead,
        }
    }

    fn ledger(
        zero_epoch: u64,
        zero_slot: u64,
        epoch_length: u64,
        stabilisation_window: u64,
    ) -> BeaconSource {
        BeaconSource::LedgerEpochNonce {
            zero_epoch,
            zero_slot,
            epoch_length,
            stabilisation_window,
        }
    }

    /// A parameters datum with this schedule; the other fields are of no
    /// interest to a schedule.
    fn parameters(
        anchor_epoch: u64,
        anchor_slot: u64,
        t_epoch: u64,
        pending: Option<PendingChange>,
    ) -> ParametersDatum {
        ParametersDatum {
            node_registry: [0xaa; 28],
            topic_registry: [0xbb; 28],
            t_epoch,
            anchor_epoch: EpochIndex::new(anchor_epoch),
            anchor_slot: Slot(anchor_slot),
            pending,
            authority: Authority::Immutable,
            cutoff_margin: 7,
            min_notice: 11,
            deposit: 13,
            withdrawal_delay: 2,
            beacon: deterministic(2),
        }
    }

    /// The first slot of epoch `e` by the module's formula, in arithmetic
    /// wide enough not to overflow. `None` before the anchor.
    fn start_by_the_formula(
        anchor_epoch: u64,
        anchor_slot: u64,
        t_epoch: u64,
        pending: Option<(u64, u64)>,
        e: u64,
    ) -> Option<u128> {
        let since_anchor = u128::from(e.checked_sub(anchor_epoch)?);
        let offset = match pending {
            Some((new_length, from)) if e > from => {
                u128::from(from - anchor_epoch) * u128::from(t_epoch)
                    + u128::from(e - from) * u128::from(new_length)
            }
            _ => since_anchor * u128::from(t_epoch),
        };
        Some(u128::from(anchor_slot) + offset)
    }

    // ---- strategies ---------------------------------------------------------

    /// The numbers of a schedule: `(anchor_epoch, anchor_slot, t_epoch,
    /// pending)`.
    type Numbers = (u64, u64, u64, Option<(u64, u64)>);

    /// Schedules far from the end of the slot range, with a change, if
    /// any, at most 60 epochs after the anchor.
    fn small_numbers() -> impl Strategy<Value = Numbers> {
        (
            0_u64..1_000,
            0_u64..1_000_000_000,
            1_u64..100_000,
            proptest::option::of((1_u64..100_000, 1_u64..=60)),
        )
            .prop_map(|(anchor_epoch, anchor_slot, t_epoch, pending)| {
                let pending = pending.map(|(length, after)| (length, anchor_epoch + after));
                (anchor_epoch, anchor_slot, t_epoch, pending)
            })
    }

    /// A small schedule and one of its epochs, before, at or after the
    /// change.
    fn small_schedule_and_epoch() -> impl Strategy<Value = (EpochSchedule, u64)> {
        (small_numbers(), 0_u64..200).prop_map(
            |((anchor_epoch, anchor_slot, t_epoch, pending), offset)| {
                (
                    schedule(anchor_epoch, anchor_slot, t_epoch, pending),
                    anchor_epoch + offset,
                )
            },
        )
    }

    /// A small schedule that has a change pending, with the change's epoch.
    fn small_schedule_with_a_change() -> impl Strategy<Value = (EpochSchedule, u64)> {
        (
            0_u64..1_000,
            0_u64..1_000_000_000,
            1_u64..100_000,
            1_u64..100_000,
            1_u64..=60,
        )
            .prop_map(|(anchor_epoch, anchor_slot, t_epoch, length, after)| {
                let from = anchor_epoch + after;
                (
                    schedule(anchor_epoch, anchor_slot, t_epoch, Some((length, from))),
                    from,
                )
            })
    }

    /// A number anywhere in 64 bits, with both ends of the range likely.
    fn any_u64() -> impl Strategy<Value = u64> {
        prop_oneof![
            0_u64..1_000,
            any::<u64>(),
            (0_u64..1_000).prop_map(|below| u64::MAX - below),
        ]
    }

    /// The numbers of any schedule the type can hold.
    fn any_numbers() -> impl Strategy<Value = Numbers> {
        (
            any_u64(),
            any_u64(),
            any_u64(),
            proptest::option::of((any_u64(), any_u64())),
        )
            .prop_map(|(anchor_epoch, anchor_slot, t_epoch, pending)| {
                // A change needs an epoch after the anchor to take effect at.
                let pending = pending.and_then(|(length, after)| {
                    let from = anchor_epoch.checked_add(after.max(1))?;
                    Some((length.max(1), from))
                });
                (anchor_epoch, anchor_slot, t_epoch.max(1), pending)
            })
    }

    /// Where in a range a number lies: near its start, anywhere, or near
    /// its end.
    #[derive(Clone, Copy, Debug)]
    enum Place {
        Low(u64),
        Anywhere(u64),
        High(u64),
    }

    impl Place {
        /// The number of `0..=most` at this place.
        fn within(self, most: u64) -> u64 {
            match self {
                Self::Low(above) => above.min(most),
                Self::Anywhere(n) => most.checked_add(1).map_or(n, |count| n % count),
                Self::High(below) => most - below.min(most),
            }
        }
    }

    fn any_place() -> impl Strategy<Value = Place> {
        prop_oneof![
            (0_u64..1_000).prop_map(Place::Low),
            any::<u64>().prop_map(Place::Anywhere),
            (0_u64..1_000).prop_map(Place::High),
        ]
    }

    /// Which of a schedule's epochs: one among all that have a start, or
    /// one from the change on (among all, where there is no change).
    #[derive(Clone, Copy, Debug)]
    enum Which {
        Among(Place),
        FromTheChange(Place),
    }

    fn any_epoch_of_a_schedule() -> impl Strategy<Value = Which> {
        prop_oneof![
            any_place().prop_map(Which::Among),
            any_place().prop_map(Which::FromTheChange),
        ]
    }

    /// An anchor's epoch or slot: where a deployment has it, anywhere in 64
    /// bits, or close to the end of the range.
    fn any_anchor() -> impl Strategy<Value = u64> {
        prop_oneof![
            0_u64..1_000,
            0_u64..1_000_000_000_000,
            any::<u64>(),
            (0_u64..1_000).prop_map(|below| u64::MAX - below),
        ]
    }

    /// An epoch length of at least one slot: of a devnet, of a network, or
    /// anywhere in 64 bits.
    fn any_length() -> impl Strategy<Value = u64> {
        prop_oneof![
            2 => 1_u64..1_000,
            2 => 1_u64..10_000_000_000,
            1 => any_u64().prop_map(|length| length.max(1)),
        ]
    }

    /// Where a schedule's epoch lies with respect to its change.
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    enum Reach {
        /// The schedule has no change.
        Unchanged,
        Before,
        AtIt,
        After,
    }

    fn reach(numbers: Numbers, e: u64) -> Reach {
        match numbers.3 {
            None => Reach::Unchanged,
            Some((_, from)) if e < from => Reach::Before,
            Some((_, from)) if e == from => Reach::AtIt,
            Some(_) => Reach::After,
        }
    }

    /// Any schedule the type can hold with one of the epochs it has a
    /// start for, which every epoch from the anchor to the last whose start
    /// fits in 64 bits is: `(numbers, e)`. The anchor and the lengths are
    /// drawn first, and the change and the epoch from what they leave room
    /// for, so that every case is one a property can assert on. A change,
    /// if there is one, takes effect at an epoch that has a start.
    fn any_schedule_and_one_of_its_epochs() -> impl Strategy<Value = (Numbers, u64)> {
        (
            any_anchor(),
            any_anchor(),
            any_length(),
            proptest::option::weighted(0.75, (any_length(), any_place())),
            any_epoch_of_a_schedule(),
        )
            .prop_map(|(anchor_epoch, anchor_slot, t_epoch, change, which)| {
                // How many epochs after the anchor have an index, and how
                // many slots after the anchor there are.
                let indexes = u64::MAX - anchor_epoch;
                let slots = u64::MAX - anchor_slot;
                let at_current_length = indexes.min(slots / t_epoch);
                let change =
                    change
                        .filter(|_| at_current_length >= 1)
                        .map(|(new_length, after)| {
                            (new_length, 1 + after.within(at_current_length - 1))
                        });
                let (pending, to_the_change, most) = match change {
                    Some((new_length, after)) => {
                        let at_new_length =
                            (indexes - after).min((slots - after * t_epoch) / new_length);
                        (
                            Some((new_length, anchor_epoch + after)),
                            after,
                            after + at_new_length,
                        )
                    }
                    None => (None, 0, at_current_length),
                };
                let since_anchor = match which {
                    Which::Among(place) => place.within(most),
                    Which::FromTheChange(place) => {
                        to_the_change + place.within(most - to_the_change)
                    }
                };
                (
                    (anchor_epoch, anchor_slot, t_epoch, pending),
                    anchor_epoch + since_anchor,
                )
            })
    }

    /// Any schedule and one of its epochs, as above, with a beacon
    /// descriptor that gives the epoch a fixing slot and the place of a
    /// margin: `(numbers, e, beacon, margin)`. The descriptor's numbers are
    /// drawn from what the epoch's start leaves room for.
    fn any_cutoff_case() -> impl Strategy<Value = (Numbers, u64, BeaconSource, Place)> {
        (
            any_schedule_and_one_of_its_epochs(),
            any::<bool>(),
            any_u64(),
            any_place(),
            any_length(),
            any_place(),
            any_place(),
        )
            .prop_map(
                |((numbers, e), of_the_ledger, zero_epoch, zero_slot, length, back, margin)| {
                    let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
                    let first =
                        start_by_the_formula(anchor_epoch, anchor_slot, t_epoch, pending, e)
                            .and_then(|slot| u64::try_from(slot).ok())
                            .expect("the epoch was drawn from those that have a start");
                    let beacon = if of_the_ledger {
                        let zero_slot = zero_slot.within(first);
                        let ledger_epoch_start = first - (first - zero_slot) % length;
                        ledger(
                            zero_epoch,
                            zero_slot,
                            length,
                            back.within(ledger_epoch_start),
                        )
                    } else {
                        deterministic(back.within(first))
                    };
                    (numbers, e, beacon, margin)
                },
            )
    }

    /// Both kinds of beacon descriptor, small enough that no cutoff of a
    /// small schedule overflows, with the first ledger epoch at slot zero
    /// so that no epoch starts before it.
    fn small_beacon() -> impl Strategy<Value = BeaconSource> {
        prop_oneof![
            (0_u64..5_000).prop_map(deterministic),
            (0_u64..500, 1_u64..200_000, 0_u64..50_000).prop_map(
                |(zero_epoch, epoch_length, window)| ledger(zero_epoch, 0, epoch_length, window)
            ),
        ]
    }

    // ---- construction -------------------------------------------------------

    #[test]
    fn a_schedule_keeps_the_numbers_it_was_given() {
        let built = schedule(3, 1_000, 3_600, Some((7_200, 5)));
        assert_eq!(built.anchor_epoch(), EpochIndex::new(3));
        assert_eq!(built.anchor_slot(), Slot(1_000));
        assert_eq!(built.t_epoch(), 3_600);
        assert_eq!(built.pending(), Some(change(7_200, 5)));
        assert_eq!(schedule(3, 1_000, 3_600, None).pending(), None);
    }

    #[test]
    fn a_schedule_is_read_from_the_parameters() {
        let with_a_change = parameters(3, 1_000, 3_600, Some(change(7_200, 5)));
        assert_eq!(
            EpochSchedule::from_parameters(&with_a_change),
            Ok(schedule(3, 1_000, 3_600, Some((7_200, 5)))),
        );
        let without = parameters(3, 1_000, 3_600, None);
        assert_eq!(
            EpochSchedule::from_parameters(&without),
            Ok(schedule(3, 1_000, 3_600, None)),
        );
    }

    #[test]
    fn an_epoch_length_of_zero_is_refused() {
        assert_eq!(
            EpochSchedule::from_parameters(&parameters(0, 0, 0, None)),
            Err(ScheduleError::ZeroLength),
        );
        assert_eq!(
            EpochSchedule::new(EpochIndex::ZERO, Slot(0), 0, None),
            Err(ScheduleError::ZeroLength),
        );
        assert!(EpochSchedule::from_parameters(&parameters(0, 0, 1, None)).is_ok());
    }

    #[test]
    fn an_announced_length_of_zero_is_refused() {
        assert_eq!(
            EpochSchedule::from_parameters(&parameters(0, 0, 10, Some(change(0, 4)))),
            Err(ScheduleError::ZeroLength),
        );
        assert!(EpochSchedule::from_parameters(&parameters(0, 0, 10, Some(change(1, 4)))).is_ok());
    }

    #[test]
    fn a_change_must_take_effect_after_the_anchor() {
        for from in [0, 6, 7] {
            assert_eq!(
                EpochSchedule::from_parameters(&parameters(7, 0, 10, Some(change(20, from)))),
                Err(ScheduleError::PendingNotAfterAnchor),
                "effective from epoch {from}, anchored at 7",
            );
        }
        assert!(EpochSchedule::from_parameters(&parameters(7, 0, 10, Some(change(20, 8)))).is_ok());
    }

    // ---- the pinned example -------------------------------------------------

    // Anchor (0, 1000), 3600 slots, a change to 7200 from epoch 5.
    #[test]
    fn the_example_schedule_has_the_stated_slots() {
        let example = schedule(0, 1_000, 3_600, Some((7_200, 5)));
        let starts: Vec<u64> = (0..=7)
            .map(|e| start(&example, e).expect("in range"))
            .collect();
        assert_eq!(
            starts,
            [1_000, 4_600, 8_200, 11_800, 15_400, 19_000, 26_200, 33_400],
        );
        let ends: Vec<u64> = (0..=6)
            .map(|e| end(&example, e).expect("in range"))
            .collect();
        assert_eq!(ends, starts[1..]);

        assert_eq!(epoch_at(&example, 999), None);
        assert_eq!(epoch_at(&example, 1_000), Some(0));
        assert_eq!(epoch_at(&example, 4_599), Some(0));
        assert_eq!(epoch_at(&example, 4_600), Some(1));
        assert_eq!(epoch_at(&example, 18_999), Some(4));
        assert_eq!(epoch_at(&example, 19_000), Some(5));
        assert_eq!(epoch_at(&example, 26_199), Some(5));
        assert_eq!(epoch_at(&example, 26_200), Some(6));
        assert_eq!(epoch_at(&example, 33_400), Some(7));
    }

    #[test]
    fn the_example_schedule_promotes_to_the_stated_anchor() {
        let example = schedule(0, 1_000, 3_600, Some((7_200, 5)));
        let promoted = example.promoted().expect("a change is pending");
        assert_eq!(promoted, schedule(5, 19_000, 7_200, None));
        let starts: Vec<u64> = (5..=7)
            .map(|e| start(&promoted, e).expect("in range"))
            .collect();
        assert_eq!(starts, [19_000, 26_200, 33_400]);
        assert_eq!(
            start(&promoted, 4),
            Err(ScheduleError::BeforeAnchor(EpochIndex::new(4))),
        );
    }

    // ---- before the anchor --------------------------------------------------

    #[test]
    fn the_schedule_says_nothing_before_its_anchor() {
        let anchored = schedule(10, 500, 100, None);
        assert_eq!(
            start(&anchored, 9),
            Err(ScheduleError::BeforeAnchor(EpochIndex::new(9))),
        );
        assert_eq!(
            start(&anchored, 0),
            Err(ScheduleError::BeforeAnchor(EpochIndex::ZERO)),
        );
        assert_eq!(start(&anchored, 10), Ok(500));
        assert_eq!(
            end(&anchored, 8),
            Err(ScheduleError::BeforeAnchor(EpochIndex::new(9))),
        );
        assert_eq!(end(&anchored, 9), Ok(500));
        assert_eq!(epoch_at(&anchored, 499), None);
        assert_eq!(epoch_at(&anchored, 0), None);
        assert_eq!(epoch_at(&anchored, 500), Some(10));
    }

    // What an operator reads names the epoch by its number.
    #[test]
    fn the_refusal_of_an_epoch_before_the_anchor_names_the_epoch() {
        assert_eq!(
            ScheduleError::BeforeAnchor(EpochIndex::new(4)).to_string(),
            "epoch 4 precedes the schedule anchor",
        );
    }

    // ---- the end of the range -----------------------------------------------

    #[test]
    fn a_slot_beyond_sixty_four_bits_is_an_overflow() {
        // Epoch 11 would start at slot 2^64.
        let late = schedule(10, u64::MAX - 99, 100, None);
        assert_eq!(start(&late, 10), Ok(u64::MAX - 99));
        assert_eq!(start(&late, 11), Err(ScheduleError::Overflow));
        assert_eq!(end(&late, 10), Err(ScheduleError::Overflow));
        assert_eq!(epoch_at(&late, u64::MAX), Some(10));

        // The product alone overflows.
        let long = schedule(0, 0, u64::MAX, None);
        assert_eq!(start(&long, 1), Ok(u64::MAX));
        assert_eq!(start(&long, 2), Err(ScheduleError::Overflow));

        // After a change: the old part fits, the new part does not.
        let changing = schedule(0, 0, 10, Some((u64::MAX, 3)));
        assert_eq!(start(&changing, 3), Ok(30));
        assert_eq!(start(&changing, 4), Err(ScheduleError::Overflow));
    }

    #[test]
    fn the_last_epoch_has_no_end() {
        let anchored_late = schedule(u64::MAX, 40, 1, None);
        assert_eq!(start(&anchored_late, u64::MAX), Ok(40));
        assert_eq!(end(&anchored_late, u64::MAX), Err(ScheduleError::Overflow));
        // Slot 41 would be in epoch 2^64.
        assert_eq!(epoch_at(&anchored_late, 40), Some(u64::MAX));
        assert_eq!(epoch_at(&anchored_late, 41), None);
    }

    #[test]
    fn a_change_beyond_the_last_slot_never_takes_effect() {
        // Epoch 3 would start past the last slot.
        let never = schedule(0, 0, u64::MAX / 2, Some((5, 3)));
        assert_eq!(never.promoted(), None);
        assert_eq!(start(&never, 2), Ok(u64::MAX - 1));
        assert_eq!(start(&never, 3), Err(ScheduleError::Overflow));
        assert_eq!(epoch_at(&never, u64::MAX), Some(2));
    }

    #[test]
    fn a_schedule_without_a_change_does_not_promote() {
        assert_eq!(schedule(0, 1_000, 3_600, None).promoted(), None);
    }

    // ---- properties ---------------------------------------------------------

    proptest! {
        #[test]
        fn start_slots_strictly_increase((schedule, e) in small_schedule_and_epoch()) {
            let this = start(&schedule, e).expect("in range");
            let next = start(&schedule, e + 1).expect("in range");
            prop_assert!(this < next, "start({e}) = {this}, start({}) = {next}", e + 1);
        }

        #[test]
        fn an_epoch_ends_where_the_next_starts((schedule, e) in small_schedule_and_epoch()) {
            prop_assert_eq!(end(&schedule, e), start(&schedule, e + 1));
            prop_assert!(end(&schedule, e).is_ok());
        }

        #[test]
        fn the_first_and_the_last_slot_of_an_epoch_are_in_it(
            (schedule, e) in small_schedule_and_epoch(),
        ) {
            let first = start(&schedule, e).expect("in range");
            let after = end(&schedule, e).expect("in range");
            prop_assert_eq!(epoch_at(&schedule, first), Some(e));
            prop_assert_eq!(epoch_at(&schedule, after - 1), Some(e));
            prop_assert_eq!(epoch_at(&schedule, after), Some(e + 1));
        }

        #[test]
        fn a_slot_is_in_the_epoch_whose_interval_holds_it(
            (schedule, e) in small_schedule_and_epoch(),
            into in any::<prop::sample::Index>(),
        ) {
            let first = start(&schedule, e).expect("in range");
            let after = end(&schedule, e).expect("in range");
            let length = usize::try_from(after - first).expect("a small epoch");
            let slot = first + u64::try_from(into.index(length)).expect("below the length");
            prop_assert_eq!(epoch_at(&schedule, slot), Some(e));
        }

        // Epochs before the change keep the current length, the epoch of
        // the change and every later one have the new length, and none
        // overlaps or leaves a gap.
        #[test]
        fn the_length_changes_at_the_announced_epoch_without_a_gap(
            (schedule, from) in small_schedule_with_a_change(),
            offset in 0_u64..200,
        ) {
            let e = schedule.anchor_epoch().get() + offset;
            let first = start(&schedule, e).expect("in range");
            let length = end(&schedule, e).expect("in range") - first;
            let pending = schedule.pending().expect("a change is pending");
            let expected = if e < from { schedule.t_epoch() } else { pending.t_epoch };
            prop_assert_eq!(length, expected);
            prop_assert_eq!(end(&schedule, e), start(&schedule, e + 1));
        }

        // A change says nothing about the epochs up to and including the
        // one it takes effect at: their starts are those of the schedule
        // without it.
        #[test]
        fn a_pending_change_moves_no_epoch_up_to_its_own(
            (with_a_change, from) in small_schedule_with_a_change(),
            offset in 0_u64..200,
        ) {
            let without = EpochSchedule::new(
                with_a_change.anchor_epoch(),
                with_a_change.anchor_slot(),
                with_a_change.t_epoch(),
                None,
            )
            .expect("a valid schedule");
            let e = with_a_change.anchor_epoch().get() + offset;
            if e <= from {
                prop_assert_eq!(start(&with_a_change, e), start(&without, e));
            } else {
                // Later epochs move exactly when the length changes.
                let new_length = with_a_change.pending().expect("a change is pending").t_epoch;
                prop_assert_eq!(
                    start(&with_a_change, e) == start(&without, e),
                    new_length == with_a_change.t_epoch(),
                );
            }
        }

        #[test]
        fn promotion_moves_no_epoch(
            (schedule, from) in small_schedule_with_a_change(),
            offset in 0_u64..200,
            into in 0_u64..10_000_000,
        ) {
            let promoted = schedule.promoted().expect("a change is pending");
            prop_assert_eq!(promoted.anchor_epoch(), EpochIndex::new(from));
            prop_assert_eq!(Ok(promoted.anchor_slot().0), start(&schedule, from));
            prop_assert_eq!(promoted.t_epoch(), schedule.pending().expect("pending").t_epoch);
            prop_assert_eq!(promoted.pending(), None);

            let e = from + offset;
            prop_assert_eq!(start(&promoted, e), start(&schedule, e));
            prop_assert_eq!(end(&promoted, e), end(&schedule, e));
            let slot = promoted.anchor_slot().0 + into;
            prop_assert_eq!(epoch_at(&promoted, slot), epoch_at(&schedule, slot));
            // The epochs before the change are before the new anchor.
            prop_assert_eq!(
                start(&promoted, from - 1),
                Err(ScheduleError::BeforeAnchor(EpochIndex::new(from - 1))),
            );
            prop_assert_eq!(epoch_at(&promoted, promoted.anchor_slot().0 - 1), None);
        }

        // Over every schedule the type can hold and every epoch: the start
        // is the formula's value, or an overflow exactly when that value
        // does not fit a slot. Nothing panics and nothing wraps.
        #[test]
        fn the_start_is_the_formula_or_an_overflow(numbers in any_numbers(), e in any_u64()) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let expected = |e: u64| {
                match start_by_the_formula(anchor_epoch, anchor_slot, t_epoch, pending, e) {
                    None => Err(ScheduleError::BeforeAnchor(EpochIndex::new(e))),
                    Some(slot) => u64::try_from(slot).map_err(|_| ScheduleError::Overflow),
                }
            };
            prop_assert_eq!(start(&schedule, e), expected(e));
            // The last epoch has no following one to end at.
            let expected_end = e.checked_add(1).map_or(Err(ScheduleError::Overflow), expected);
            prop_assert_eq!(end(&schedule, e), expected_end);
        }

        // Over every schedule and every slot: the epoch found has the slot
        // in its interval, and a slot from the anchor on has an epoch
        // unless the epoch's index does not fit.
        #[test]
        fn the_epoch_of_any_slot_holds_it(numbers in any_numbers(), slot in any_u64()) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            match epoch_at(&schedule, slot) {
                Some(e) => {
                    let first = start(&schedule, e);
                    prop_assert!(
                        matches!(first, Ok(first) if first <= slot),
                        "start({e}) = {first:?}",
                    );
                    match end(&schedule, e) {
                        Ok(after) => prop_assert!(slot < after, "end({e}) = {after}"),
                        Err(error) => prop_assert_eq!(error, ScheduleError::Overflow),
                    }
                }
                None if slot < anchor_slot => {}
                None => {
                    // Every epoch that fits starts at or before the slot and
                    // ends at or before it too: the slot lies beyond them.
                    let last = start(&schedule, u64::MAX);
                    prop_assert!(
                        matches!(last, Ok(last) if last <= slot),
                        "start(max) = {last:?}",
                    );
                }
            }
        }

        // Over every schedule and every epoch of it that has a start: the
        // start is in the epoch, and the slot before it is in the epoch
        // before, or in none where the epoch is the anchor.
        #[test]
        fn the_start_of_any_epoch_is_in_it(
            (numbers, e) in any_schedule_and_one_of_its_epochs(),
        ) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let first = start(&schedule, e);
            prop_assert!(first.is_ok(), "start({e}) = {first:?}");
            let first = first.expect("checked");
            prop_assert_eq!(epoch_at(&schedule, first), Some(e));
            if let Some(before) = first.checked_sub(1) {
                let expected = if e == anchor_epoch { None } else { Some(e - 1) };
                prop_assert_eq!(epoch_at(&schedule, before), expected);
            }
        }

        // Over every schedule: it promotes exactly when it has a change
        // whose epoch has a start.
        #[test]
        fn any_schedule_promotes_exactly_when_its_change_has_a_start(
            numbers in any_numbers(),
        ) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let expected = pending.and_then(|(new_length, from)| {
                let first = start(&schedule, from).ok()?;
                Some(self::schedule(from, first, new_length, None))
            });
            prop_assert_eq!(schedule.promoted(), expected);
        }

        // Over every schedule whose change has a start and every epoch of
        // it that has one: the promoted schedule gives the epochs from the
        // change on the slots they had, and says nothing of the others.
        #[test]
        fn promoting_any_schedule_moves_no_epoch(
            (numbers, e) in any_schedule_and_one_of_its_epochs(),
        ) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let Some((_, from)) = pending else {
                prop_assert_eq!(schedule.promoted(), None);
                return Ok(());
            };
            let promoted = schedule.promoted();
            prop_assert!(promoted.is_some(), "start({from}) = {:?}", start(&schedule, from));
            let promoted = promoted.expect("checked");
            let first = start(&schedule, e);
            prop_assert!(first.is_ok(), "start({e}) = {first:?}");
            if e >= from {
                prop_assert_eq!(start(&promoted, e), first);
                prop_assert_eq!(end(&promoted, e), end(&schedule, e));
                prop_assert_eq!(epoch_at(&promoted, first.expect("checked")), Some(e));
            } else {
                prop_assert_eq!(
                    start(&promoted, e),
                    Err(ScheduleError::BeforeAnchor(EpochIndex::new(e))),
                );
                prop_assert_eq!(epoch_at(&promoted, first.expect("checked")), None);
            }
        }
    }

    // The properties over every schedule assert on each case, so the cases
    // must be spread: schedules with and without a change, epochs on either
    // side of it, at the anchor and far from it, and the last epoch that
    // has a start. The runner's seed is fixed, so the counts are the same
    // on every run.
    #[test]
    fn the_schedules_of_the_whole_range_are_spread() {
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::deterministic();
        let strategy = any_schedule_and_one_of_its_epochs();
        let cases = 2_000;
        let mut reached = std::collections::BTreeMap::new();
        let (mut at_the_anchor, mut far, mut last) = (0, 0, 0);
        for _ in 0..cases {
            let (numbers, e) = strategy.new_tree(&mut runner).expect("a case").current();
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            *reached.entry(reach(numbers, e)).or_insert(0) += 1;
            at_the_anchor += u32::from(e == anchor_epoch);
            far += u32::from(e - anchor_epoch > 1_000_000);
            // The last epoch that has a start: the next has none.
            let next = e
                .checked_add(1)
                .and_then(|next| {
                    start_by_the_formula(anchor_epoch, anchor_slot, t_epoch, pending, next)
                })
                .and_then(|slot| u64::try_from(slot).ok());
            last += u32::from(next.is_none());
        }
        for (class, least) in [
            (Reach::Unchanged, 300),
            (Reach::Before, 150),
            (Reach::AtIt, 100),
            (Reach::After, 300),
        ] {
            let count = reached.get(&class).copied().unwrap_or(0);
            assert!(count >= least, "{class:?}: {count} of {cases}");
        }
        assert!(at_the_anchor >= 100, "at the anchor: {at_the_anchor}");
        assert!(far >= 400, "far from the anchor: {far}");
        assert!(last >= 200, "the last epoch: {last}");
    }

    // ---- the registration cutoff --------------------------------------------

    #[test]
    fn the_cutoff_lies_the_margin_before_the_fixing_slot() {
        let example = schedule(0, 1_000, 3_600, None);
        // Fixed 2 slots before the epoch, cutoff 1 slot before that.
        assert_eq!(cutoff(&example, &deterministic(2), 1, 0), Ok(997));
        assert_eq!(cutoff(&example, &deterministic(2), 1, 1), Ok(4_597));
        assert_eq!(cutoff(&example, &deterministic(0), 5, 1), Ok(4_595));
    }

    // A ledger of 86,400-slot epochs from slot 0 whose nonce is determined
    // 34,560 slots before each, with a margin of 600.
    #[test]
    fn the_cutoff_under_the_ledger_nonce_has_the_stated_slots() {
        let beacon = ledger(0, 0, 86_400, 34_560);
        for (start_slot, expected) in [
            (86_400, 51_240),
            (89_999, 51_240),
            (172_799, 51_240),
            (172_800, 137_640),
            (172_810, 137_640),
        ] {
            let anchored = schedule(0, start_slot, 3_600, None);
            assert_eq!(
                cutoff(&anchored, &beacon, 600, 0),
                Ok(expected),
                "an epoch starting at slot {start_slot}",
            );
        }
    }

    // The same descriptor and margin with the example schedule, anchored
    // at slot 1,000: the fixing slot of the first ledger epoch would be
    // 34,560 slots before slot 0, so no epoch that starts in that ledger
    // epoch has a cutoff. Without the change of length those are epochs 0
    // to 23, and epoch 24, which starts at slot 87,400, is the first that
    // has one.
    #[test]
    fn an_epoch_in_the_descriptor_s_first_ledger_epoch_has_no_cutoff() {
        let beacon = ledger(0, 0, 86_400, 34_560);
        let anchored = schedule(0, 1_000, 3_600, Some((7_200, 5)));
        for e in [0, 1, 5, 6, 14] {
            assert_eq!(
                cutoff(&anchored, &beacon, 600, e),
                Err(ScheduleError::CutoffUnderflow),
                "epoch {e}",
            );
        }
        let unchanged = schedule(0, 1_000, 3_600, None);
        assert_eq!(start(&unchanged, 23), Ok(83_800));
        assert_eq!(
            cutoff(&unchanged, &beacon, 600, 23),
            Err(ScheduleError::CutoffUnderflow),
        );
        assert_eq!(start(&unchanged, 24), Ok(87_400));
        assert_eq!(cutoff(&unchanged, &beacon, 600, 24), Ok(51_240));
        // A first ledger epoch that starts late enough has one.
        let later = ledger(0, 35_160, 86_400, 34_560);
        let in_it = schedule(0, 36_000, 3_600, None);
        assert_eq!(cutoff(&in_it, &later, 600, 0), Ok(0));
        assert_eq!(
            cutoff(&in_it, &later, 601, 0),
            Err(ScheduleError::CutoffUnderflow),
        );
    }

    #[test]
    fn a_margin_of_zero_is_refused() {
        let example = schedule(0, 1_000, 3_600, None);
        assert_eq!(
            cutoff(&example, &deterministic(2), 0, 0),
            Err(ScheduleError::ZeroMargin),
        );
        assert_eq!(
            cutoff(&example, &ledger(0, 0, 100, 10), 0, 0),
            Err(ScheduleError::ZeroMargin),
        );
    }

    #[test]
    fn a_cutoff_before_slot_zero_is_refused() {
        let early = schedule(0, 10, 100, None);
        // Fixed at slot 3: a margin of 3 reaches slot 0, a margin of 4 does
        // not exist.
        assert_eq!(cutoff(&early, &deterministic(7), 3, 0), Ok(0));
        assert_eq!(
            cutoff(&early, &deterministic(7), 4, 0),
            Err(ScheduleError::CutoffUnderflow),
        );
        // The fixing slot itself would be before slot zero.
        assert_eq!(
            cutoff(&early, &deterministic(11), 1, 0),
            Err(ScheduleError::CutoffUnderflow),
        );
        assert_eq!(cutoff(&early, &deterministic(7), 3, 1), Ok(100));
    }

    #[test]
    fn the_cutoff_passes_on_what_the_schedule_and_the_beacon_refuse() {
        let anchored = schedule(4, 1_000, 100, None);
        assert_eq!(
            cutoff(&anchored, &deterministic(2), 1, 3),
            Err(ScheduleError::BeforeAnchor(EpochIndex::new(3))),
        );
        assert_eq!(
            cutoff(&anchored, &ledger(0, 1_001, 100, 0), 1, 4),
            Err(ScheduleError::BeforeLedgerZero),
        );
        assert_eq!(
            cutoff(&schedule(0, u64::MAX, 1, None), &deterministic(2), 1, 1),
            Err(ScheduleError::Overflow),
        );
    }

    #[test]
    fn the_greatest_lead_of_a_cutoff_is_as_stated() {
        assert_eq!(max_cutoff_lead(&deterministic(2), 1), 3);
        assert_eq!(max_cutoff_lead(&deterministic(0), 1), 1);
        assert_eq!(
            max_cutoff_lead(&ledger(0, 0, 86_400, 34_560), 600),
            86_399 + 34_560 + 600,
        );
        assert_eq!(max_cutoff_lead(&ledger(9, 77, 1, 0), 1), 1);
    }

    #[test]
    fn the_greatest_lead_saturates() {
        assert_eq!(max_cutoff_lead(&deterministic(u64::MAX), 1), u64::MAX);
        assert_eq!(max_cutoff_lead(&deterministic(1), u64::MAX), u64::MAX);
        assert_eq!(max_cutoff_lead(&ledger(0, 0, u64::MAX, 2), 1), u64::MAX);
        assert_eq!(max_cutoff_lead(&ledger(0, 0, 5, u64::MAX), 1), u64::MAX);
        assert_eq!(max_cutoff_lead(&ledger(0, 0, 5, 5), u64::MAX), u64::MAX);
        // A descriptor built by hand with a ledger epoch of no slots.
        assert_eq!(max_cutoff_lead(&ledger(0, 0, 0, 5), 2), 7);
    }

    /// A small schedule placed late enough that no cutoff precedes slot
    /// zero, with one of its epochs, a beacon and a margin.
    fn cutoff_case() -> impl Strategy<Value = (EpochSchedule, u64, BeaconSource, u64)> {
        (small_numbers(), 0_u64..200, small_beacon(), 1_u64..5_000).prop_map(
            |((anchor_epoch, anchor_slot, t_epoch, pending), offset, beacon, margin)| {
                (
                    schedule(anchor_epoch, anchor_slot + 1_000_000, t_epoch, pending),
                    anchor_epoch + offset,
                    beacon,
                    margin,
                )
            },
        )
    }

    proptest! {
        // The order the CIP requires: the cutoff is strictly before the
        // slot at which the randomness is fixed, which is not after the
        // epoch starts.
        #[test]
        fn the_cutoff_precedes_the_fixing_slot_which_precedes_the_epoch(
            (schedule, e, beacon, margin) in cutoff_case(),
        ) {
            let first = start(&schedule, e).expect("in range");
            let fixing = beacon.fixing_slot(Slot(first)).expect("in range").0;
            let cutoff = cutoff(&schedule, &beacon, margin, e).expect("in range");
            prop_assert!(cutoff < fixing);
            prop_assert!(fixing <= first);
            prop_assert_eq!(fixing - cutoff, margin);
        }

        #[test]
        fn cutoffs_never_decrease((schedule, e, beacon, margin) in cutoff_case()) {
            let this = cutoff(&schedule, &beacon, margin, e).expect("in range");
            let next = cutoff(&schedule, &beacon, margin, e + 1).expect("in range");
            prop_assert!(this <= next, "cutoff({e}) = {this}, cutoff({}) = {next}", e + 1);
        }

        #[test]
        fn no_cutoff_leads_its_epoch_by_more_than_the_greatest_lead(
            (schedule, e, beacon, margin) in cutoff_case(),
        ) {
            let first = start(&schedule, e).expect("in range");
            let cutoff = cutoff(&schedule, &beacon, margin, e).expect("in range");
            prop_assert!(first - cutoff <= max_cutoff_lead(&beacon, margin));
            prop_assert!(first - cutoff >= margin);
        }

        // The deterministic source reaches the greatest lead at every
        // epoch.
        #[test]
        fn the_deterministic_cutoff_always_leads_by_the_greatest_lead(
            (schedule, e, _, margin) in cutoff_case(),
            lead in 0_u64..5_000,
        ) {
            let beacon = deterministic(lead);
            let first = start(&schedule, e).expect("in range");
            let cutoff = cutoff(&schedule, &beacon, margin, e).expect("in range");
            prop_assert_eq!(first - cutoff, max_cutoff_lead(&beacon, margin));
            prop_assert_eq!(first - cutoff, lead + margin);
        }

        // The ledger nonce reaches it for an epoch that starts in the last
        // slot of a ledger epoch. An epoch that starts in the first slot
        // of one has the least lead, the window and the margin.
        #[test]
        fn the_ledger_cutoff_reaches_the_greatest_lead_at_the_end_of_a_ledger_epoch(
            zero_slot in 0_u64..1_000_000,
            epoch_length in 1_u64..200_000,
            window in 0_u64..50_000,
            margin in 1_u64..5_000,
            ledger_epochs in 1_u64..50,
        ) {
            let beacon = ledger(3, zero_slot, epoch_length, window);
            let boundary = zero_slot + ledger_epochs * epoch_length + 1_000_000 * epoch_length;
            let greatest = max_cutoff_lead(&beacon, margin);
            prop_assert_eq!(greatest, epoch_length - 1 + window + margin);

            let at_the_end = schedule(0, boundary - 1, 10, None);
            let cutoff_at_the_end = cutoff(&at_the_end, &beacon, margin, 0).expect("in range");
            prop_assert_eq!(boundary - 1 - cutoff_at_the_end, greatest);

            let at_the_start = schedule(0, boundary, 10, None);
            let cutoff_at_the_start = cutoff(&at_the_start, &beacon, margin, 0).expect("in range");
            prop_assert_eq!(boundary - cutoff_at_the_start, window + margin);
        }

        // What the follower relies on when it reads the schedule at the
        // cutoff it computed from the schedule at the horizon: a change
        // moves no cutoff up to and including its own epoch's.
        #[test]
        fn a_pending_change_moves_no_cutoff_up_to_its_own(
            (with_a_change, from) in small_schedule_with_a_change(),
            beacon in small_beacon(),
            margin in 1_u64..5_000,
            offset in 0_u64..=60,
        ) {
            let late = |schedule: &EpochSchedule, pending| {
                EpochSchedule::new(
                    schedule.anchor_epoch(),
                    Slot(schedule.anchor_slot().0 + 1_000_000),
                    schedule.t_epoch(),
                    pending,
                )
                .expect("a valid schedule")
            };
            let with = late(&with_a_change, with_a_change.pending());
            let without = late(&with_a_change, None);
            let e = with.anchor_epoch().get() + offset;
            prop_assume!(e <= from);
            let cutoff_with = cutoff(&with, &beacon, margin, e);
            prop_assert!(cutoff_with.is_ok(), "{cutoff_with:?}");
            prop_assert_eq!(cutoff_with, cutoff(&without, &beacon, margin, e));
        }

        // Over every schedule, every epoch of it that has a start and
        // every descriptor that gives the epoch a fixing slot: with a
        // margin up to the fixing slot the cutoff is the margin before it,
        // in the order the CIP requires and within the greatest lead; with
        // a greater margin, or a fixing slot of 0, there is none.
        #[test]
        fn the_cutoff_of_any_epoch_keeps_the_order(
            (numbers, e, beacon, margin) in any_cutoff_case(),
        ) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let first = start(&schedule, e).expect("an epoch that has a start");
            let fixing = beacon.fixing_slot(Slot(first));
            prop_assert!(fixing.is_ok(), "fixing_slot({first}) = {fixing:?}");
            let fixing = fixing.expect("checked").0;
            prop_assert!(fixing <= first);

            if let Some(greatest_margin) = fixing.checked_sub(1) {
                let margin = 1 + margin.within(greatest_margin);
                let cutoff = cutoff(&schedule, &beacon, margin, e);
                prop_assert_eq!(cutoff, Ok(fixing - margin));
                let cutoff = cutoff.expect("checked");
                prop_assert!(cutoff < fixing);
                prop_assert!(first - cutoff >= margin);
                prop_assert!(first - cutoff <= max_cutoff_lead(&beacon, margin));
            }
            if let Some(too_great) = fixing.checked_add(1) {
                prop_assert_eq!(
                    cutoff(&schedule, &beacon, too_great, e),
                    Err(ScheduleError::CutoffUnderflow),
                );
            }
            prop_assert_eq!(
                cutoff(&schedule, &beacon, 0, e),
                Err(ScheduleError::ZeroMargin),
            );
        }

        // Any numbers a chain could hold, drawn apart from one another: an
        // answer or an error, never a panic. Few of these cases have a
        // cutoff; the property before this one holds the order.
        #[test]
        fn a_cutoff_from_any_numbers_is_an_answer_or_an_error(
            numbers in any_numbers(),
            e in any_u64(),
            margin in any_u64(),
            beacon in prop_oneof![
                any_u64().prop_map(deterministic),
                (any_u64(), any_u64(), any_u64(), any_u64())
                    .prop_map(|(a, b, c, d)| ledger(a, b, c, d)),
            ],
        ) {
            let (anchor_epoch, anchor_slot, t_epoch, pending) = numbers;
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let _ = max_cutoff_lead(&beacon, margin);
            if let Ok(cutoff) = cutoff(&schedule, &beacon, margin, e) {
                let first = start(&schedule, e).expect("the cutoff needed the start");
                prop_assert!(cutoff < first);
                prop_assert!(first - cutoff <= max_cutoff_lead(&beacon, margin));
            }
        }
    }

    // The same for the cutoffs of the whole range: nearly every case has a
    // cutoff, under either kind of descriptor, and in many the fixing slot
    // is far before the epoch.
    #[test]
    fn the_cutoff_cases_of_the_whole_range_are_spread() {
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::deterministic();
        let strategy = any_cutoff_case();
        let cases = 2_000;
        let (mut deterministic_with, mut ledger_with, mut far) = (0, 0, 0);
        for _ in 0..cases {
            let ((anchor_epoch, anchor_slot, t_epoch, pending), e, beacon, _) =
                strategy.new_tree(&mut runner).expect("a case").current();
            let schedule = schedule(anchor_epoch, anchor_slot, t_epoch, pending);
            let first = start(&schedule, e).expect("an epoch that has a start");
            let fixing = beacon
                .fixing_slot(Slot(first))
                .expect("a descriptor that gives the epoch a fixing slot")
                .0;
            let of_the_ledger = matches!(beacon, BeaconSource::LedgerEpochNonce { .. });
            deterministic_with += u32::from(fixing >= 1 && !of_the_ledger);
            ledger_with += u32::from(fixing >= 1 && of_the_ledger);
            far += u32::from(first - fixing > 1_000_000);
        }
        assert!(deterministic_with >= 400, "{deterministic_with} of {cases}");
        assert!(ledger_with >= 400, "{ledger_with} of {cases}");
        assert!(far >= 400, "{far} of {cases}");
    }
}
