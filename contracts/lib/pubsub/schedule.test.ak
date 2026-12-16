use aiken/collection/list
use aiken/interval.{Finite, Interval}
use cardano/address.{VerificationKey}
use pubsub/schedule.{
  claimable_from, earliest_slot, epoch_at, latest_slot, start_slot,
}
use pubsub/types.{
  Authorised, Change, LedgerEpochNonce, NoChange, Parameters, PendingChange,
  Registries, SlotClock,
}

// ---- the reference implementation's examples ------------------------------

fn example(
  anchor_epoch: Int,
  anchor_slot: Int,
  t_epoch: Int,
  pending: PendingChange,
  min_notice: Int,
  withdrawal_delay: Int,
) -> Parameters {
  Parameters {
    registries: Registries { node_registry: #"", topic_registry: #"" },
    t_epoch,
    anchor_epoch,
    anchor_slot,
    pending,
    authority: Authorised(VerificationKey(#"")),
    cutoff_margin: 1,
    min_notice,
    deposit: 0,
    withdrawal_delay,
    beacon: LedgerEpochNonce(0, 0, 1, 0),
  }
}

// `src/epoch/schedule.rs`, the_example_schedule_has_the_stated_slots.
test the_example_schedule_has_the_stated_slots() {
  let p = example(0, 1000, 3600, Change(7200, 5), 0, 1)
  and {
    list.map(list.range(0, 7), start_slot(p, _)) == [
      1000, 4600, 8200, 11800, 15400, 19000, 26200, 33400,
    ],
    epoch_at(p, 999) == None,
    epoch_at(p, 1000) == Some(0),
    epoch_at(p, 4599) == Some(0),
    epoch_at(p, 4600) == Some(1),
    epoch_at(p, 18999) == Some(4),
    epoch_at(p, 19000) == Some(5),
    epoch_at(p, 26199) == Some(5),
    epoch_at(p, 26200) == Some(6),
    epoch_at(p, 33400) == Some(7),
  }
}

test the_schedule_says_nothing_before_its_anchor() fail {
  start_slot(example(10, 500, 100, NoChange, 0, 1), 9) > 0
}

// Every slot of the first epochs, with and without a change: the epoch a
// slot is in starts at or before it and ends after it.
test epoch_at_inverts_start_slot() {
  let schedules = [
    example(0, 4, 10, NoChange, 0, 1),
    example(3, 7, 4, Change(9, 5), 0, 1),
    example(2, 0, 1, Change(3, 3), 0, 1),
  ]
  list.all(
    schedules,
    fn(p) {
      list.all(
        list.range(p.anchor_slot, p.anchor_slot + 60),
        fn(slot) {
          expect Some(e) = epoch_at(p, slot)
          start_slot(p, e) <= slot && slot < start_slot(p, e + 1)
        },
      )
    },
  )
}

// `src/devnet/tx/tests.rs`, claimable_from_follows_the_next_epoch_and_the_notice.
test claimable_from_follows_the_next_epoch_and_the_notice() {
  let p = example(0, 4, 10, NoChange, 3, 1)
  let short = example(0, 4, 2, NoChange, 5, 1)
  and {
    list.map([0, 4, 5, 11, 12, 14, 15, 21], claimable_from(p, _)) == [
      1, 1, 2, 2, 2, 2, 3, 3,
    ],
    claimable_from(example(0, 4, 10, NoChange, 10, 1), 4) == 1,
    claimable_from(example(0, 4, 10, NoChange, 11, 1), 4) == 2,
    claimable_from(short, 4) == 3,
    claimable_from(Parameters { ..short, withdrawal_delay: 4 }, 4) == 4,
  }
}

// ---- the clock ----------------------------------------------------------------

const clock =
  SlotClock { zero_time: 1000000, zero_slot: 100, slot_length: 1000 }

test a_ledger_validity_interval_maps_back_to_its_slots() {
  // Slots [110, 120): from 1 010 000 ms inclusive to 1 020 000 ms exclusive.
  let range = interval.between(1010000, 1020000 - 1)
  let ledger = Interval {
    lower_bound: interval.IntervalBound(Finite(1010000), True),
    upper_bound: interval.IntervalBound(Finite(1020000), False),
  }
  and {
    earliest_slot(clock, ledger) == 110,
    latest_slot(clock, ledger) == 119,
    earliest_slot(clock, range) == 110,
    latest_slot(clock, range) == 119,
  }
}

test an_unbounded_range_has_no_latest_slot() fail {
  latest_slot(clock, interval.after(1010000)) > 0
}

test an_exclusive_lower_bound_starts_at_the_next_slot() {
  earliest_slot(
    clock,
    Interval {
      lower_bound: interval.IntervalBound(Finite(1010000), False),
      upper_bound: interval.IntervalBound(interval.PositiveInfinity, True),
    },
  ) == 111
}
