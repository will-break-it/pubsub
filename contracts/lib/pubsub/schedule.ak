//// The epoch schedule a parameter output states, as the reference
//// implementation computes it (`pubsub-node/src/epoch/schedule.rs`), and the
//// slots a transaction's validity range allows.
////
//// ```text
//// start(e) = anchor_slot + (e − anchor_epoch) × t_epoch                        e ≤ effective_from, or no change
//// start(e) = start(effective_from) + (e − effective_from) × pending.t_epoch    e > effective_from
//// ```
////
//// A script sees time, not slots: its validity range is in POSIX
//// milliseconds. A `SlotClock` turns one into the other. A ledger validity
//// interval `[from, until)` in slots reaches a script as times that are
//// whole slots, so the conversion is exact.

use aiken/interval.{Finite, Interval}
use aiken/math
use pubsub/types.{Change, NoChange, Parameters, SlotClock}

/// The first slot of epoch `e`. Fails for an epoch before the anchor, of
/// which the schedule says nothing.
pub fn start_slot(p: Parameters, e: Int) -> Int {
  let since_anchor = e - p.anchor_epoch
  expect since_anchor >= 0
  when p.pending is {
    NoChange -> p.anchor_slot + since_anchor * p.t_epoch
    Change { t_epoch, effective_from } -> {
      let before_change = effective_from - p.anchor_epoch
      let at_current = math.min(since_anchor, before_change)
      let at_new = math.max(0, since_anchor - before_change)
      p.anchor_slot + at_current * p.t_epoch + at_new * t_epoch
    }
  }
}

/// The epoch that contains `slot`; `None` before the anchor.
pub fn epoch_at(p: Parameters, slot: Int) -> Option<Int> {
  let since_anchor = slot - p.anchor_slot
  if since_anchor < 0 {
    None
  } else {
    let at_current = since_anchor / p.t_epoch
    when p.pending is {
      Change { t_epoch, effective_from } -> {
        let before_change = effective_from - p.anchor_epoch
        if at_current >= before_change {
          let into_new = since_anchor - before_change * p.t_epoch
          Some(p.anchor_epoch + before_change + into_new / t_epoch)
        } else {
          Some(p.anchor_epoch + at_current)
        }
      }
      NoChange -> Some(p.anchor_epoch + at_current)
    }
  }
}

/// The epoch `slot` is in, or the anchor epoch before the anchor.
pub fn epoch_or_anchor(p: Parameters, slot: Int) -> Int {
  when epoch_at(p, slot) is {
    Some(e) -> e
    None -> p.anchor_epoch
  }
}

/// Whether epoch `e` starts at least `min_notice` slots after the upper
/// validity bound of a transaction whose last possible slot is `latest`:
/// whether a change that applies from `e` is announced with notice (P4,
/// T3). The ledger's upper bound is exclusive, so it is the slot after
/// `latest`.
pub fn with_notice(p: Parameters, e: Int, latest: Int) -> Bool {
  e >= p.anchor_epoch && start_slot(p, e) >= latest + 1 + p.min_notice
}

/// The first epoch in which the deposit of a node retired at slot `now` can
/// be claimed (CIP, "Step 4. Claim"; N4):
///
/// `max(e_wait + withdrawal_delay, e_last + 1)`, where `e_wait` is the first
/// epoch that starts at or after `now`, and `e_last` the last epoch that
/// starts less than `min_notice` slots after `now`, the last whose snapshot
/// may have been fixed with the node active.
///
/// The reference implementation's devnet computes the same
/// (`pubsub-node/src/devnet/tx.rs`, `claimable_from`).
pub fn claimable_from(p: Parameters, now: Int) -> Int {
  let e_wait = when epoch_at(p, now) is {
    None -> p.anchor_epoch
    Some(e) ->
      if start_slot(p, e) == now {
        e
      } else {
        e + 1
      }
  }
  let waited = e_wait + p.withdrawal_delay
  when epoch_at(p, now + p.min_notice - 1) is {
    None -> waited
    Some(e_last) -> math.max(waited, e_last + 1)
  }
}

/// The slot a POSIX time in milliseconds falls in.
fn slot_of(clock: SlotClock, time: Int) -> Int {
  clock.zero_slot + ( time - clock.zero_time ) / clock.slot_length
}

/// The first slot a transaction with `range` can be in. Fails if the range
/// has no finite lower bound.
pub fn earliest_slot(clock: SlotClock, range: Interval) -> Int {
  expect Finite(time) = range.lower_bound.bound_type
  // The first whole slot at or after the bound, or after it if exclusive.
  let time = if range.lower_bound.is_inclusive {
    time
  } else {
    time + 1
  }
  let slot = slot_of(clock, time + clock.slot_length - 1)
  slot
}

/// The last slot a transaction with `range` can be in. Fails if the range
/// has no finite upper bound.
pub fn latest_slot(clock: SlotClock, range: Interval) -> Int {
  expect Finite(time) = range.upper_bound.bound_type
  let time = if range.upper_bound.is_inclusive {
    time
  } else {
    time - 1
  }
  slot_of(clock, time)
}

/// Whether epoch `e` has started by slot `earliest`. An epoch before the
/// anchor started before the anchor slot: an anchor moves only by
/// promotion, which happens from the start of the epoch it anchors at.
pub fn started(p: Parameters, e: Int, earliest: Int) -> Bool {
  if e < p.anchor_epoch {
    earliest >= p.anchor_slot
  } else {
    earliest >= start_slot(p, e)
  }
}
