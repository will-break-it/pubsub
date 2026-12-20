//// The topic registry (CIP, "The topic registry").
////
//// The script is both the registry's validator and the policy of its entry
//// tokens. Creating a topic mints one token, named by the topic identifier,
//// into the output that creates the entry, and only if the transaction
//// creates no other topic, the identifier is derived from its first input
//// and the entry is one a node reads (CIP, "Step 1. Creation"; contract
//// requirements, sections 3 and 6). The token stays in the entry's one
//// continuing output and is burnt by the removal. What happens to an entry
//// once it exists is requirements C1, C2, T1 to T4 and T7. An output at the
//// registry without a token is no entry; the owner its datum names may take
//// it back.

use aiken/collection/list
use aiken/crypto.{blake2b_224}
use cardano/address.{Credential, VerificationKey}
use cardano/assets.{PolicyId}
use cardano/transaction.{Input, Output, OutputReference, Transaction}
use pubsub/authorisation.{signed_by}
use pubsub/cip
use pubsub/layout
use pubsub/registry.{
  count_entry_inputs, entry_output, first_input, holds_entry,
  holds_no_entry_token, minted, minted_names, no_entry_output, own_hash,
  own_input, reference_parameters, topic_datum,
}
use pubsub/schedule
use pubsub/testing.{
  from_slot, fuel, output_at, owner, parameter_hash, parameter_output,
  parameters, reference, slots, spending, stake_key, staked, topic_a,
  topic_entry, topic_hash, topic_output, with_token, without_tokens,
}
use pubsub/types.{
  AnnounceEnd, CancelEnd, Ending, Live, Open, PublicationPolicy, PublisherEntry,
  ReclaimTopic, RemoveTopic, Restricted, SlotClock, TopicAction,
  TopicRegistration, UpdateTopic,
}

/// `parameter` is the deployment's parameter script, whose output is given
/// as a reference input; `clock` turns the validity range into slots.
validator topic_registry(parameter: ByteArray, clock: SlotClock) {
  /// The creation guard: a transaction creates at most one topic, its
  /// identifier is derived from the transaction's first input, and the one
  /// output that receives its token is an entry a node reads, live. A
  /// transaction that only burns needs nothing here: each token it burns
  /// comes from an entry it spends, whose validator allows that only for a
  /// removal.
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    when minted_names(self, policy_id) is {
      [] -> True
      [topic_id] -> {
        let p = reference_parameters(self, parameter)
        expect p.registries.topic_registry == policy_id
        let output = entry_output(self.outputs, policy_id, topic_id)
        expect Some(entry) = topic_datum(output)
        and {
          topic_id == cip.topic_id(first_input(self)),
          entry.topic_id == topic_id,
          layout.topic(entry),
          entry.state == Live,
          publishers_ok(entry.owner, entry.policy),
        }
      }
      _ -> False
    }
  }

  spend(
    datum: Option<TopicRegistration>,
    action: TopicAction,
    utxo: OutputReference,
    self: Transaction,
  ) {
    expect Some(entry) = datum
    let input = own_input(self, utxo)
    let hash = own_hash(input)
    when action is {
      // No token, no entry: an output anyone could have paid the registry.
      // The owner it names takes it back, without notice, since no node
      // ever counted it.
      ReclaimTopic -> and {
          holds_no_entry_token(input.output, hash),
          signed_by(entry.owner, self),
        }
      _ -> {
        let p = reference_parameters(self, parameter)
        expect p.registries.topic_registry == hash
        // An entry holds its token, under its own identifier.
        expect holds_entry(input.output, hash, entry.topic_id)
        // T1: only the owner.
        expect signed_by(entry.owner, self)
        // C2: one spent output for one topic, whatever the datum of another.
        expect count_entry_inputs(self.inputs, hash, entry.topic_id) == 1
        let id = entry.topic_id
        when action is {
          // T2: the topic, its retention and its state stay; the policy is
          // the owner's to set, and the owner may hand the entry over to a
          // credential that agrees.
          UpdateTopic -> {
            expect minted(self, hash, id) == 0
            expect Some(next) = topic_datum(
              entry_output(self.outputs, hash, id),
            )
            and {
              layout.topic(next),
              next.topic_id == id,
              next.retention == entry.retention,
              next.state == entry.state,
              next.owner == entry.owner || signed_by(next.owner, self),
              publishers_ok(next.owner, next.policy),
            }
          }
          // T3: announced, or moved later, with notice for every epoch it
          // touches.
          AnnounceEnd { ends_at } -> {
            expect minted(self, hash, id) == 0
            expect Some(next) = topic_datum(
              entry_output(self.outputs, hash, id),
            )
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
            expect minted(self, hash, id) == 0
            expect Some(next) = topic_datum(
              entry_output(self.outputs, hash, id),
            )
            let latest = schedule.latest_slot(clock, self.validity_range)
            and {
              next == TopicRegistration { ..entry, state: Live },
              schedule.with_notice(p, before, latest),
            }
          }
          // The entry leaves the chain once its end has come, and its token
          // with it.
          RemoveTopic -> {
            expect Ending { ends_at } = entry.state
            and {
              minted(self, hash, id) == -1,
              no_entry_output(self.outputs, hash, id),
              schedule.started(
                p,
                ends_at,
                schedule.earliest_slot(clock, self.validity_range),
              ),
            }
          }
          ReclaimTopic -> False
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

// Slots [1250, 1260): the upper bound is 1260, so an epoch announced with
// notice starts at 1410 or later: epoch 5 (at 1500) is, epoch 4 (at 1400)
// is not.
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

test end_notice_counts_from_the_upper_bound() fail {
  // Slots [1250, 1351): the upper bound 1351 and the notice of 150 slots
  // reach 1501, after epoch 5 starts.
  run_on(
    topic_entry,
    AnnounceEnd(5),
    [TopicRegistration { ..topic_entry, state: Ending(5) }],
    [owner],
    slots(1250, 1351),
  )
}

test end_notice_up_to_the_last_slot() {
  // Slots [1250, 1350): 1350 and 150 slots reach 1500, where epoch 5 starts.
  run_on(
    topic_entry,
    AnnounceEnd(5),
    [TopicRegistration { ..topic_entry, state: Ending(5) }],
    [owner],
    slots(1250, 1350),
  )
}

test end_keeps_the_token() fail {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(topic_entry),
    AnnounceEnd(5),
    reference(0),
    spending(
      topic_output(topic_entry),
      [
        without_tokens(
          topic_output(TopicRegistration { ..topic_entry, state: Ending(5) }),
          topic_hash,
        ),
      ],
      [owner],
      slots(1250, 1260),
    ),
  )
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

fn removing(
  entry: TopicRegistration,
  outputs: List<TopicRegistration>,
  burnt: Int,
  range,
) -> Bool {
  let tx = spending(
    topic_output(entry),
    list.map(outputs, topic_output),
    [owner],
    range,
  )
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(entry),
    RemoveTopic,
    reference(0),
    Transaction { ..tx, mint: assets.from_asset(topic_hash, topic_a, burnt) },
  )
}

fn remove(range) -> Bool {
  removing(TopicRegistration { ..topic_entry, state: Ending(5) }, [], -1, range)
}

test removed_once_ended() {
  remove(from_slot(1500))
}

test not_removed_before_its_end() fail {
  remove(slots(1499, 1600))
}

test removal_burns_the_token() fail {
  removing(
    TopicRegistration { ..topic_entry, state: Ending(5) },
    [],
    0,
    from_slot(1500),
  )
}

test a_live_topic_is_not_removed() fail {
  removing(topic_entry, [], -1, from_slot(99999))
}

test removal_leaves_no_continuation() fail {
  let ending = TopicRegistration { ..topic_entry, state: Ending(5) }
  removing(ending, [ending], -1, from_slot(1500))
}

test update_mints_no_token_of_the_topic() fail {
  let tx = spending(
    topic_output(topic_entry),
    [topic_output(topic_entry)],
    [owner],
    slots(0, 1),
  )
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(topic_entry),
    UpdateTopic,
    reference(0),
    Transaction { ..tx, mint: assets.from_asset(topic_hash, topic_a, 1) },
  )
}

test an_output_without_a_token_is_not_updated() fail {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(topic_entry),
    UpdateTopic,
    reference(0),
    spending(
      output_at(topic_hash, 2000000, topic_entry),
      [topic_output(topic_entry)],
      [owner],
      slots(0, 1),
    ),
  )
}

test two_entries_of_one_topic_are_not_spent_together() fail {
  let tx = spending(
    topic_output(topic_entry),
    [topic_output(topic_entry)],
    [owner],
    slots(0, 1),
  )
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(topic_entry),
    UpdateTopic,
    reference(0),
    Transaction {
      ..tx,
      inputs: [
        Input {
          output_reference: reference(1),
          output: topic_output(topic_entry),
        },
        ..tx.inputs
      ],
    },
  )
}

// ---- reclaim ------------------------------------------------------------------

fn reclaim(spent: Output, signers: List<ByteArray>) -> Bool {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(topic_entry),
    ReclaimTopic,
    reference(0),
    spending(spent, [], signers, from_slot(0)),
  )
}

test reclaim_an_output_without_a_token() {
  reclaim(output_at(topic_hash, 2000000, topic_entry), [owner])
}

test reclaim_a_malformed_output_without_a_token() {
  // Retention 0 is no entry a node reads; without a token it is no entry at
  // all, and its owner takes it back at once.
  let malformed = TopicRegistration { ..topic_entry, retention: 0 }
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(malformed),
    ReclaimTopic,
    reference(0),
    spending(
      output_at(topic_hash, 2000000, malformed),
      [],
      [owner],
      from_slot(0),
    ),
  )
}

test reclaim_needs_the_owner_it_names() fail {
  reclaim(output_at(topic_hash, 2000000, topic_entry), [testing.operator])
}

test reclaim_takes_no_entry() fail {
  reclaim(topic_output(topic_entry), [owner])
}

// ---- creation -----------------------------------------------------------------

/// The topic the transactions below create: derived from `fuel(0)`, their
/// first input.
fn created_id() -> ByteArray {
  cip.topic_id(fuel(0).output_reference)
}

fn created_entry() -> TopicRegistration {
  TopicRegistration { ..topic_entry, topic_id: created_id() }
}

fn mint(self: Transaction) -> Bool {
  topic_registry.mint(parameter_hash, testing.clock, Void, topic_hash, self)
}

/// A transaction that spends `fuel(0)` and `fuel(1)`, creates `outputs` and
/// mints `minted`.
fn creating(outputs: List<Output>, minted: assets.Assets) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [fuel(1), fuel(0)],
    reference_inputs: [
      Input {
        output_reference: reference(99),
        output: parameter_output(parameters),
      },
    ],
    outputs,
    mint: minted,
    validity_range: slots(1250, 1260),
  }
}

fn create(entry: TopicRegistration) -> Bool {
  mint(
    creating(
      [topic_output(entry)],
      assets.from_asset(topic_hash, entry.topic_id, 1),
    ),
  )
}

test create_a_topic() {
  create(created_entry())
}

test create_a_restricted_topic() {
  create(TopicRegistration { ..created_entry(), policy: restricted([key_1]) })
}

test create_a_restricted_topic_for_no_one() {
  create(TopicRegistration { ..created_entry(), policy: restricted([]) })
}

test create_at_a_staked_address() {
  let entry = created_entry()
  mint(
    creating(
      [staked(topic_output(entry), stake_key)],
      assets.from_asset(topic_hash, entry.topic_id, 1),
    ),
  )
}

test create_the_derived_identifier() fail {
  create(topic_entry)
}

test create_from_the_first_input() fail {
  // Derived from the second input.
  create(
    TopicRegistration {
      ..topic_entry,
      topic_id: cip.topic_id(fuel(1).output_reference),
    },
  )
}

test create_one_topic() fail {
  let entry = created_entry()
  let other = TopicRegistration { ..topic_entry, topic_id: key_1 }
  mint(
    creating(
      [topic_output(entry), topic_output(other)],
      assets.from_asset(topic_hash, entry.topic_id, 1)
        |> assets.add(topic_hash, key_1, 1),
    ),
  )
}

test create_with_one_token() fail {
  let entry = created_entry()
  mint(
    creating(
      [with_token(topic_output(entry), topic_hash, entry.topic_id)],
      assets.from_asset(topic_hash, entry.topic_id, 2),
    ),
  )
}

test create_into_one_output() fail {
  let entry = created_entry()
  mint(
    creating(
      [topic_output(entry), topic_output(entry)],
      assets.from_asset(topic_hash, entry.topic_id, 1),
    ),
  )
}

test create_the_topic_the_token_names() fail {
  // The token is the derived one; the datum names another topic.
  let entry = created_entry()
  mint(
    creating(
      [
        with_token(
          output_at(topic_hash, 2000000, topic_entry),
          topic_hash,
          entry.topic_id,
        ),
      ],
      assets.from_asset(topic_hash, entry.topic_id, 1),
    ),
  )
}

test create_a_live_topic() fail {
  create(TopicRegistration { ..created_entry(), state: Ending(9) })
}

test create_a_topic_a_node_reads() fail {
  create(TopicRegistration { ..created_entry(), retention: 0 })
}

test create_no_owner_that_publishes() fail {
  let owner_of_key_1 = blake2b_224(key_1)
  create(
    TopicRegistration {
      ..created_entry(),
      owner: VerificationKey(owner_of_key_1),
      policy: restricted([key_1]),
    },
  )
}

test create_with_an_inline_datum() fail {
  let entry = created_entry()
  let output = topic_output(entry)
  mint(
    creating(
      [Output { ..output, datum: transaction.DatumHash(#"00") }],
      assets.from_asset(topic_hash, entry.topic_id, 1),
    ),
  )
}

test create_reads_the_parameters() fail {
  let tx = creating(
    [topic_output(created_entry())],
    assets.from_asset(topic_hash, created_id(), 1),
  )
  mint(Transaction { ..tx, reference_inputs: [] })
}

test create_is_of_the_registry_the_parameters_name() fail {
  topic_registry.mint(
    parameter_hash,
    testing.clock,
    Void,
    testing.node_hash,
    creating(
      [topic_output(created_entry())],
      assets.from_asset(testing.node_hash, created_id(), 1),
    ),
  )
}

test a_topic_and_a_node_in_one_transaction() {
  // The topic's creation, beside a node registration that lists it: the
  // node registry finds the topic's token among the outputs.
  let entry = created_entry()
  mint(
    creating(
      [topic_output(entry), testing.node_output(testing.node_entry)],
      assets.from_asset(topic_hash, entry.topic_id, 1)
        |> assets.add(testing.node_hash, testing.node_key, 1),
    ),
  )
}
