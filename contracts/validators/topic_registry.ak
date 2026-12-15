//// The topic registry (CIP, "The topic registry").
////
//// Creating a topic runs no validator; the reference implementation checks
//// that its identifier is derived from the creating transaction (contract
//// requirements, section 3). This validator governs what happens to an
//// entry once it exists: requirements C1, C2, T1 to T4 and T7.

use aiken/collection/list
use aiken/crypto.{blake2b_224}
use cardano/address.{Credential, VerificationKey}
use cardano/transaction.{OutputReference, Transaction}
use pubsub/authorisation.{signed_by}
use pubsub/layout
use pubsub/registry.{
  count_topic_inputs, own_hash, own_input, reference_parameters, single,
  topic_datum, topic_outputs,
}
use pubsub/schedule
use pubsub/testing.{
  from_slot, owner, parameter_hash, slots, spending, topic_entry, topic_output,
}
use pubsub/types.{
  AnnounceEnd, CancelEnd, Ending, Live, Open, PublicationPolicy, PublisherEntry,
  RemoveTopic, Restricted, SlotClock, TopicAction, TopicRegistration,
  UpdateTopic,
}

/// `parameter` is the deployment's parameter script, whose output is given
/// as a reference input; `clock` turns the validity range into slots.
validator topic_registry(parameter: ByteArray, clock: SlotClock) {
  spend(
    datum: Option<TopicRegistration>,
    action: TopicAction,
    utxo: OutputReference,
    self: Transaction,
  ) {
    expect Some(entry) = datum
    let input = own_input(self, utxo)
    let hash = own_hash(input)
    let p = reference_parameters(self, parameter)
    expect p.registries.topic_registry == hash
    // T1: only the owner.
    expect signed_by(entry.owner, self)
    // C2: one spent output for one topic.
    expect count_topic_inputs(self.inputs, hash, entry.topic_id) == 1
    let continuing = topic_outputs(self.outputs, hash, entry.topic_id)
    when action is {
      // T2: the topic, its retention and its state stay; the policy is the
      // owner's to set, and the owner may hand the entry over to a
      // credential that agrees.
      UpdateTopic -> {
        expect Some(next) = topic_datum(single(continuing))
        and {
          layout.topic(next),
          next.topic_id == entry.topic_id,
          next.retention == entry.retention,
          next.state == entry.state,
          next.owner == entry.owner || signed_by(next.owner, self),
          publishers_ok(next.owner, next.policy),
        }
      }
      // T3: announced, or moved later, with notice for every epoch it
      // touches.
      AnnounceEnd { ends_at } -> {
        expect Some(next) = topic_datum(single(continuing))
        let latest = schedule.latest_slot(clock, self.validity_range)
        and {
          next == TopicRegistration { ..entry, state: Ending { ends_at } },
          layout.topic(next),
          schedule.with_notice(p, ends_at, latest),
          when entry.state is {
            Live -> True
            Ending { ends_at: before } ->
              ends_at >= before && schedule.with_notice(p, before, latest)
          },
        }
      }
      CancelEnd -> {
        expect Ending { ends_at: before } = entry.state
        expect Some(next) = topic_datum(single(continuing))
        let latest = schedule.latest_slot(clock, self.validity_range)
        and {
          next == TopicRegistration { ..entry, state: Live },
          schedule.with_notice(p, before, latest),
        }
      }
      // The entry leaves the chain once its end has come.
      RemoveTopic -> {
        expect Ending { ends_at } = entry.state
        and {
          continuing == [],
          schedule.started(
            p,
            ends_at,
            schedule.earliest_slot(clock, self.validity_range),
          ),
        }
      }
    }
  }

  else(_) {
    fail
  }
}

/// T4 and T7: the owner is not the key hash of a listed publisher key, and
/// no key is listed twice, under one scheme or two.
pub fn publishers_ok(owner: Credential, policy: PublicationPolicy) -> Bool {
  when policy is {
    Open -> True
    Restricted { publishers } -> {
      let keys = list.map(publishers, fn(e: PublisherEntry) { e.key })
      and {
        list.unique(keys) == keys,
        when owner is {
          VerificationKey(hash) ->
            !list.any(keys, fn(key) { blake2b_224(key) == hash })
          _ -> True
        },
      }
    }
  }
}

// ---- tests ------------------------------------------------------------------

const key_1 =
  #"1111111111111111111111111111111111111111111111111111111111111111"

const key_2 =
  #"2222222222222222222222222222222222222222222222222222222222222222"

fn run_on(
  entry: TopicRegistration,
  action: TopicAction,
  outputs: List<TopicRegistration>,
  signers: List<ByteArray>,
  range,
) -> Bool {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(entry),
    action,
    testing.reference(0),
    spending(
      topic_output(entry),
      list.map(outputs, topic_output),
      signers,
      range,
    ),
  )
}

fn update_to(next: TopicRegistration) -> Bool {
  run_on(topic_entry, UpdateTopic, [next], [owner], slots(0, 1))
}

fn restricted(keys: List<ByteArray>) -> PublicationPolicy {
  Restricted(list.map(keys, fn(key) { PublisherEntry { alg_id: 0, key } }))
}

test policy_becomes_restricted() {
  update_to(
    TopicRegistration { ..topic_entry, policy: restricted([key_1, key_2]) },
  )
}

test policy_becomes_restricted_to_no_one() {
  update_to(TopicRegistration { ..topic_entry, policy: restricted([]) })
}

test policy_names_a_key_once() fail {
  update_to(
    TopicRegistration { ..topic_entry, policy: restricted([key_1, key_1]) },
  )
}

test policy_names_a_key_once_across_schemes() fail {
  update_to(
    TopicRegistration {
      ..topic_entry,
      policy: Restricted(
        [
          PublisherEntry { alg_id: 0, key: key_1 },
          PublisherEntry { alg_id: 4, key: key_1 },
        ],
      ),
    },
  )
}

test the_owner_is_not_a_publisher() fail {
  let owner_of_key_1 = blake2b_224(key_1)
  let entry = TopicRegistration {
    ..topic_entry,
    owner: VerificationKey(owner_of_key_1),
  }
  run_on(
    entry,
    UpdateTopic,
    [TopicRegistration { ..entry, policy: restricted([key_1]) }],
    [owner_of_key_1],
    slots(0, 1),
  )
}

test policy_needs_the_owner() fail {
  run_on(
    topic_entry,
    UpdateTopic,
    [TopicRegistration { ..topic_entry, policy: restricted([key_1]) }],
    [],
    slots(0, 1),
  )
}

test update_keeps_the_retention() fail {
  update_to(TopicRegistration { ..topic_entry, retention: 3 })
}

test update_keeps_the_identifier() fail {
  update_to(TopicRegistration { ..topic_entry, topic_id: key_1 })
}

test update_does_not_end_the_topic() fail {
  update_to(TopicRegistration { ..topic_entry, state: Ending(9) })
}

test owner_hands_over_to_one_who_agrees() {
  run_on(
    topic_entry,
    UpdateTopic,
    [
      TopicRegistration {
        ..topic_entry,
        owner: VerificationKey(testing.operator),
      },
    ],
    [owner, testing.operator],
    slots(0, 1),
  )
}

test owner_does_not_hand_over_to_one_who_does_not_agree() fail {
  update_to(
    TopicRegistration {
      ..topic_entry,
      owner: VerificationKey(testing.operator),
    },
  )
}

// Slots [1250, 1260): the last is 1259, so an epoch announced with notice
// starts at 1409 or later: epoch 5 (at 1500) is, epoch 4 (at 1400) is not.
fn announce(from: TopicRegistration, ends_at: Int) -> Bool {
  run_on(
    from,
    AnnounceEnd(ends_at),
    [TopicRegistration { ..from, state: Ending(ends_at) }],
    [owner],
    slots(1250, 1260),
  )
}

test end_announced_with_notice() {
  announce(topic_entry, 5)
}

test end_not_announced_inside_the_notice() fail {
  announce(topic_entry, 4)
}

test end_moved_later() {
  announce(TopicRegistration { ..topic_entry, state: Ending(5) }, 7)
}

test end_not_brought_forward() fail {
  announce(TopicRegistration { ..topic_entry, state: Ending(7) }, 6)
}

test end_not_moved_inside_the_notice() fail {
  announce(TopicRegistration { ..topic_entry, state: Ending(4) }, 9)
}

test end_needs_an_upper_bound() fail {
  run_on(
    topic_entry,
    AnnounceEnd(5),
    [TopicRegistration { ..topic_entry, state: Ending(5) }],
    [owner],
    from_slot(1250),
  )
}

test end_changes_nothing_else() fail {
  run_on(
    topic_entry,
    AnnounceEnd(5),
    [
      TopicRegistration {
        ..topic_entry,
        policy: restricted([key_1]),
        state: Ending(5),
      },
    ],
    [owner],
    slots(1250, 1260),
  )
}

fn cancel(ends_at: Int) -> Bool {
  let ending = TopicRegistration { ..topic_entry, state: Ending(ends_at) }
  run_on(ending, CancelEnd, [topic_entry], [owner], slots(1250, 1260))
}

test end_cancelled_with_notice() {
  cancel(5)
}

test end_not_cancelled_inside_the_notice() fail {
  cancel(4)
}

test a_live_topic_has_no_end_to_cancel() fail {
  run_on(topic_entry, CancelEnd, [topic_entry], [owner], slots(1250, 1260))
}

fn remove(range) -> Bool {
  let ending = TopicRegistration { ..topic_entry, state: Ending(5) }
  run_on(ending, RemoveTopic, [], [owner], range)
}

test removed_once_ended() {
  remove(from_slot(1500))
}

test not_removed_before_its_end() fail {
  remove(slots(1499, 1600))
}

test a_live_topic_is_not_removed() fail {
  run_on(topic_entry, RemoveTopic, [], [owner], from_slot(99999))
}

test removal_leaves_no_continuation() fail {
  let ending = TopicRegistration { ..topic_entry, state: Ending(5) }
  run_on(ending, RemoveTopic, [ending], [owner], from_slot(1500))
}
