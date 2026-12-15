//// The node registry (CIP, "The node registry", "Lifecycle and the
//// registration cutoff").
////
//// A registration creates an output and runs no validator; the reference
//// implementation checks what makes it an entry (contract requirements,
//// section 3). This validator governs what happens to an entry once it
//// exists: requirements C1, C2 and N1 to N6.

use aiken/collection/list
use cardano/address.{VerificationKey}
use cardano/assets
use cardano/transaction.{Input, Output, OutputReference, Transaction}
use pubsub/authorisation.{key_signed, signed_by}
use pubsub/cip
use pubsub/layout
use pubsub/registry.{
  count_node_inputs, node_datum, node_outputs, own_hash, own_input,
  reference_parameters, single, topic_datum,
}
use pubsub/schedule
use pubsub/testing.{
  deposit, from_slot, fuel, node_entry, node_hash, node_output, other_operator,
  other_proof, output_at, parameter_hash, parameter_output, parameters,
  reference, slots, spending, topic_a, topic_b, topic_entry, topic_hash,
  topic_output,
}
use pubsub/types.{
  Active, Claim, Ending, Endpoint, HostName, Ipv4, Live, NodeAction,
  NodeRegistration, Parameters, Retire, SlotClock, TopicRegistration, UpdateNode,
  Withdrawing,
}

/// `parameter` is the deployment's parameter script, whose output is given
/// as a reference input; `clock` turns the validity range into slots.
validator node_registry(parameter: ByteArray, clock: SlotClock) {
  spend(
    datum: Option<NodeRegistration>,
    action: NodeAction,
    utxo: OutputReference,
    self: Transaction,
  ) {
    expect Some(entry) = datum
    let input = own_input(self, utxo)
    let hash = own_hash(input)
    let p = reference_parameters(self, parameter)
    expect p.registries.node_registry == hash
    // N1: only the operator.
    expect signed_by(entry.operator, self)
    // C2: one spent output for one key.
    expect count_node_inputs(self.inputs, hash, entry.node_id) == 1
    let continuing = node_outputs(self.outputs, hash, entry.node_id)
    when action is {
      UpdateNode -> {
        let output = single(continuing)
        expect Some(next) = node_datum(output)
        and {
          // C1
          layout.node(next),
          // N2
          next.node_id == entry.node_id,
          next.registered_epoch == entry.registered_epoch,
          next.deposit == entry.deposit,
          next.state == entry.state,
          operator_kept_or_handed_over(entry, next, self),
          // N3
          deposit_locked(output, next, p),
          // N6
          list.all(
            next.topics,
            fn(topic) {
              list.has(entry.topics, topic) || topic_live(self, p, clock, topic)
            },
          ),
        }
      }
      // N4: withdrawing, with the claim epoch the CIP states, computed for
      // the last slot the transaction can be in. Nothing else changes.
      Retire -> {
        expect Active = entry.state
        let output = single(continuing)
        expect Some(next) = node_datum(output)
        let latest = schedule.latest_slot(clock, self.validity_range)
        and {
          next == NodeRegistration {
            ..entry,
            state: Withdrawing {
              claimable_from: schedule.claimable_from(p, latest),
            },
          },
          deposit_locked(output, next, p),
        }
      }
      // N5: no continuation, from the start of the claim epoch on.
      Claim -> {
        expect Withdrawing { claimable_from } = entry.state
        and {
          continuing == [],
          schedule.started(
            p,
            claimable_from,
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

/// N2: the operator is kept, with its proof, or handed to a key that signs
/// the transaction and that the node key has a proof for. The reader takes
/// only a key operator.
fn operator_kept_or_handed_over(
  entry: NodeRegistration,
  next: NodeRegistration,
  self: Transaction,
) -> Bool {
  if next.operator == entry.operator {
    next.proof == entry.proof
  } else {
    expect VerificationKey(operator) = next.operator
    key_signed(next.operator, self) && cip.proof_holds(
      next.node_id,
      operator,
      next.proof,
    )
  }
}

/// N3: the output holds the deposit its datum states, and that is at least
/// the deployment's.
fn deposit_locked(output: Output, next: NodeRegistration, p: Parameters) -> Bool {
  assets.lovelace_of(output.value) >= next.deposit && next.deposit >= p.deposit
}

/// N6: `topic` has a live entry, given as a reference input or created by
/// this transaction. A topic output the transaction creates counts if it
/// is the topic this transaction derives, or continues one it spends. An
/// entry whose end is announced is live until the end's epoch, counted
/// from the last slot the transaction can be in.
fn topic_live(
  self: Transaction,
  p: Parameters,
  clock: SlotClock,
  topic: ByteArray,
) -> Bool {
  let topics_hash = p.registries.topic_registry
  let live = fn(output: Output) {
    registry.at_script(output, topics_hash) && when topic_datum(output) is {
      Some(t) ->
        t.topic_id == topic && layout.topic(t) && when t.state is {
          Live -> True
          Ending { ends_at } ->
            ends_at > schedule.epoch_or_anchor(
              p,
              schedule.latest_slot(clock, self.validity_range),
            )
        }
      None -> False
    }
  }
  or {
    list.any(self.reference_inputs, fn(input) { live(input.output) }),
    and {
      list.any(self.outputs, live),
      or {
        cip.topic_id(registry.first_input(self)) == topic,
        registry.count_topic_inputs(self.inputs, topics_hash, topic) > 0,
      },
    },
  }
}

// ---- tests ------------------------------------------------------------------

const operator_key = testing.operator

fn run(action: NodeAction, self: Transaction) -> Bool {
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(node_entry),
    action,
    reference(0),
    self,
  )
}

/// The entry spent and continued by `next`, signed by the operator.
fn update_to(next: NodeRegistration) -> Transaction {
  spending(
    node_output(node_entry),
    [node_output(next)],
    [operator_key],
    slots(1250, 1260),
  )
}

fn with_reference(self: Transaction, output) -> Transaction {
  Transaction {
    ..self,
    reference_inputs: [
      Input { output_reference: reference(98), output },
      ..self.reference_inputs
    ],
  }
}

test update_endpoints() {
  run(
    UpdateNode,
    update_to(
      NodeRegistration {
        ..node_entry,
        endpoints: [
          Endpoint { host: Ipv4(#"7f000001"), port: 3001 },
          Endpoint { host: HostName("b.example"), port: 1 },
        ],
      },
    ),
  )
}

test update_needs_the_operator() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [node_output(node_entry)],
      [],
      slots(0, 1),
    ),
  )
}

test update_keeps_the_deposit() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, deposit: deposit + 1 }),
  )
}

test update_keeps_the_registered_epoch() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, registered_epoch: 2 }),
  )
}

test update_keeps_the_state() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, state: Withdrawing(9) }),
  )
}

test update_keeps_the_proof() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, proof: other_proof }),
  )
}

test update_keeps_the_deposit_locked() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [output_at(node_hash, deposit - 1, node_entry)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_writes_no_malformed_endpoint() fail {
  run(
    UpdateNode,
    update_to(
      NodeRegistration {
        ..node_entry,
        endpoints: [Endpoint { host: HostName("bad host"), port: 3001 }],
      },
    ),
  )
}

test update_writes_no_ninth_endpoint() fail {
  let e = Endpoint { host: Ipv4(#"7f000001"), port: 3001 }
  run(
    UpdateNode,
    update_to(
      NodeRegistration { ..node_entry, endpoints: [e, e, e, e, e, e, e, e, e] },
    ),
  )
}

test update_keeps_a_topic() fail {
  run(UpdateNode, update_to(NodeRegistration { ..node_entry, topics: [] }))
}

test update_continues_into_one_output() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [node_output(node_entry), node_output(node_entry)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_writes_no_datum_the_reader_cannot_read() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [node_output(node_entry), output_at(node_hash, deposit, "junk")],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test two_outputs_with_one_key_are_not_spent_together() fail {
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction {
      ..tx,
      inputs: [
        Input {
          output_reference: reference(1),
          output: node_output(node_entry),
        },
        ..tx.inputs
      ],
    },
  )
}

test update_lists_a_topic_given_by_reference() {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
      |> with_reference(
          topic_output(TopicRegistration { ..topic_entry, topic_id: topic_b }),
        ),
  )
}

test update_lists_no_topic_without_an_entry() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] }),
  )
}

test update_lists_no_ended_topic() fail {
  // The transaction can be in slot 1259, epoch 2; the topic ended at 2.
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
      |> with_reference(
          topic_output(
            TopicRegistration {
              ..topic_entry,
              topic_id: topic_b,
              state: Ending(2),
            },
          ),
        ),
  )
}

test update_lists_a_topic_that_ends_later() {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
      |> with_reference(
          topic_output(
            TopicRegistration {
              ..topic_entry,
              topic_id: topic_b,
              state: Ending(3),
            },
          ),
        ),
  )
}

test update_lists_no_topic_from_another_registry() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
      |> with_reference(
          output_at(
            node_hash,
            2000000,
            TopicRegistration { ..topic_entry, topic_id: topic_b },
          ),
        ),
  )
}

/// The topic the transaction `update_to` builds derives: its first input is
/// the fuel, whose identifier is the smallest.
fn derived() -> ByteArray {
  cip.topic_id(fuel(0).output_reference)
}

test update_lists_a_topic_created_beside_it() {
  let tx = update_to(
    NodeRegistration { ..node_entry, topics: [topic_a, derived()] },
  )
  run(
    UpdateNode,
    Transaction {
      ..tx,
      outputs: [
        topic_output(TopicRegistration { ..topic_entry, topic_id: derived() }),
        ..tx.outputs
      ],
    },
  )
}

test update_lists_no_created_topic_that_is_not_derived() fail {
  let tx = update_to(
    NodeRegistration { ..node_entry, topics: [topic_a, topic_b] },
  )
  run(
    UpdateNode,
    Transaction {
      ..tx,
      outputs: [
        topic_output(TopicRegistration { ..topic_entry, topic_id: topic_b }),
        ..tx.outputs
      ],
    },
  )
}

test update_hands_over_to_a_key_with_a_proof() {
  let tx = update_to(
    NodeRegistration {
      ..node_entry,
      operator: VerificationKey(other_operator),
      proof: other_proof,
    },
  )
  run(
    UpdateNode,
    Transaction { ..tx, extra_signatories: [operator_key, other_operator] },
  )
}

test hand_over_needs_the_new_operator() fail {
  run(
    UpdateNode,
    update_to(
      NodeRegistration {
        ..node_entry,
        operator: VerificationKey(other_operator),
        proof: other_proof,
      },
    ),
  )
}

test hand_over_needs_a_proof_for_the_new_operator() fail {
  let tx = update_to(
    NodeRegistration { ..node_entry, operator: VerificationKey(other_operator) },
  )
  run(
    UpdateNode,
    Transaction { ..tx, extra_signatories: [operator_key, other_operator] },
  )
}

test update_reads_the_parameter_output() fail {
  let tx = update_to(node_entry)
  run(UpdateNode, Transaction { ..tx, reference_inputs: [] })
}

test update_reads_only_the_parameter_output_with_the_token() fail {
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction {
      ..tx,
      reference_inputs: [
        Input {
          output_reference: reference(99),
          output: output_at(parameter_hash, 2000000, parameters),
        },
      ],
    },
  )
}

test update_is_of_the_registry_the_parameters_name() fail {
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction {
      ..tx,
      reference_inputs: [
        Input {
          output_reference: reference(99),
          output: parameter_output(
            Parameters {
              ..parameters,
              registries: types.Registries(topic_hash, topic_hash),
            },
          ),
        },
      ],
    },
  )
}

// Slots [1250, 1260): the last slot is 1259, in epoch 2. The first epoch to
// start after it is 3, so the delay of two ends with epoch 4; the last epoch
// that starts less than 150 slots after it is 4 (at 1400). Claimable from 5.
fn retire_with(next: NodeRegistration, range) -> Transaction {
  spending(node_output(node_entry), [node_output(next)], [operator_key], range)
}

test retire_states_the_claim_epoch() {
  run(
    Retire,
    retire_with(
      NodeRegistration { ..node_entry, state: Withdrawing(5) },
      slots(1250, 1260),
    ),
  )
}

test retire_states_no_earlier_claim_epoch() fail {
  run(
    Retire,
    retire_with(
      NodeRegistration { ..node_entry, state: Withdrawing(4) },
      slots(1250, 1260),
    ),
  )
}

test retire_needs_an_upper_bound() fail {
  run(
    Retire,
    retire_with(
      NodeRegistration { ..node_entry, state: Withdrawing(5) },
      from_slot(1250),
    ),
  )
}

test retire_changes_nothing_else() fail {
  run(
    Retire,
    retire_with(
      NodeRegistration {
        ..node_entry,
        topics: [topic_b],
        state: Withdrawing(5),
      },
      slots(1250, 1260),
    ),
  )
}

test a_withdrawing_entry_does_not_retire_again() fail {
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(NodeRegistration { ..node_entry, state: Withdrawing(5) }),
    Retire,
    reference(0),
    retire_with(
      NodeRegistration { ..node_entry, state: Withdrawing(9) },
      slots(1250, 1260),
    ),
  )
}

fn claim(range) -> Bool {
  let withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(withdrawing),
    Claim,
    reference(0),
    spending(node_output(withdrawing), [], [operator_key], range),
  )
}

test claim_from_the_claim_epoch() {
  claim(from_slot(1500))
}

test claim_not_before_the_claim_epoch() fail {
  claim(slots(1499, 1600))
}

test claim_needs_the_operator() fail {
  let withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(withdrawing),
    Claim,
    reference(0),
    spending(node_output(withdrawing), [], [], from_slot(1500)),
  )
}

test claim_leaves_no_continuation() fail {
  let withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(withdrawing),
    Claim,
    reference(0),
    spending(
      node_output(withdrawing),
      [node_output(withdrawing)],
      [operator_key],
      from_slot(1500),
    ),
  )
}

test an_active_entry_is_not_claimed() fail {
  run(
    Claim,
    spending(node_output(node_entry), [], [operator_key], from_slot(9999)),
  )
}

test a_claim_epoch_before_a_promoted_anchor_has_started() {
  let withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }
  let tx = spending(
    node_output(withdrawing),
    [],
    [operator_key],
    from_slot(2000),
  )
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(withdrawing),
    Claim,
    reference(0),
    Transaction {
      ..tx,
      reference_inputs: [
        Input {
          output_reference: reference(99),
          output: parameter_output(
            Parameters { ..parameters, anchor_epoch: 10, anchor_slot: 2000 },
          ),
        },
      ],
    },
  )
}
