//// The node registry (CIP, "The node registry", "Lifecycle and the
//// registration cutoff").
////
//// The script is both the registry's validator and the policy of its entry
//// tokens. A registration mints one token, named by the node identity key,
//// into the output that registers the key, and only if that output is an
//// entry by every rule of a registration: the creation guard (CIP, "Step 1.
//// Registration"; contract requirements, sections 3 and 6). The token stays
//// in the entry's one continuing output and is burnt by the claim. What
//// happens to an entry once it exists is requirements C1, C2 and N1 to N6.
//// An output at the registry without a token is no entry; the operator its
//// datum names may take it back.

use aiken/collection/list
use cardano/address.{Script, VerificationKey, from_script}
use cardano/assets.{PolicyId}
use cardano/transaction.{Input, Output, OutputReference, Transaction}
use pubsub/authorisation.{key_signed, signed_by}
use pubsub/cip
use pubsub/layout
use pubsub/registry.{
  count_entry_inputs, entry_output, holds_entry, holds_no_entry_token, minted,
  minted_names, no_entry_output, node_datum, own_hash, own_input,
  reference_parameters, topic_datum,
}
use pubsub/schedule
use pubsub/testing.{
  deposit, from_slot, fuel, node_entry, node_hash, node_key, node_output,
  other_operator, other_proof, output_at, parameter_hash, parameter_output,
  parameters, reference, slots, spending, stake_key, staked, topic_a, topic_b,
  topic_entry, topic_hash, topic_output, with_token, without_tokens,
}
use pubsub/types.{
  Active, Claim, Ending, Endpoint, HostName, Ipv4, Live, NodeAction,
  NodeRegistration, Parameters, ReclaimNode, Retire, SlotClock,
  TopicRegistration, UpdateNode, Withdrawing,
}

/// `parameter` is the deployment's parameter script, whose output is given
/// as a reference input; `clock` turns the validity range into slots.
validator node_registry(parameter: ByteArray, clock: SlotClock) {
  /// The creation guard. Every token the transaction mints goes to the one
  /// output at this script that registers the key it is named by, by every
  /// rule of a registration. A transaction that only burns needs nothing
  /// here: each token it burns comes from an entry it spends, whose
  /// validator allows that only for a claim.
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    when minted_names(self, policy_id) is {
      [] -> True
      names -> {
        let p = reference_parameters(self, parameter)
        expect p.registries.node_registry == policy_id
        list.all(names, fn(node_id) { registered(self, p, clock, node_id) })
      }
    }
  }

  spend(
    datum: Option<NodeRegistration>,
    action: NodeAction,
    utxo: OutputReference,
    self: Transaction,
  ) {
    expect Some(entry) = datum
    let input = own_input(self, utxo)
    let hash = own_hash(input)
    when action is {
      // No token, no entry: an output anyone could have paid the registry.
      // The operator it names takes it back, without notice, since no node
      // ever counted it.
      ReclaimNode -> and {
          holds_no_entry_token(input.output, hash),
          signed_by(entry.operator, self),
        }
      _ -> {
        let p = reference_parameters(self, parameter)
        expect p.registries.node_registry == hash
        // An entry holds its token, under its own key.
        expect holds_entry(input.output, hash, entry.node_id)
        // N1: only the operator.
        expect signed_by(entry.operator, self)
        // C2: one spent output for one key, whatever the datum of another.
        expect count_entry_inputs(self.inputs, hash, entry.node_id) == 1
        when action is {
          UpdateNode -> {
            // The token goes on, in the one continuing output.
            expect minted(self, hash, entry.node_id) == 0
            let output = entry_output(self.outputs, hash, entry.node_id)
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
                  list.has(entry.topics, topic) || topic_live(
                    self,
                    p,
                    clock,
                    topic,
                  )
                },
              ),
            }
          }
          // N4: withdrawing, with the claim epoch the CIP states, computed
          // for the last slot the transaction can be in. Nothing else
          // changes.
          Retire -> {
            expect Active = entry.state
            expect minted(self, hash, entry.node_id) == 0
            let output = entry_output(self.outputs, hash, entry.node_id)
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
          // N5: no continuation, from the start of the claim epoch on. The
          // token is burnt, so the key's next registration mints its own.
          Claim -> {
            expect Withdrawing { claimable_from } = entry.state
            and {
              minted(self, hash, entry.node_id) == -1,
              no_entry_output(self.outputs, hash, entry.node_id),
              schedule.started(
                p,
                claimable_from,
                schedule.earliest_slot(clock, self.validity_range),
              ),
            }
          }
          ReclaimNode -> False
        }
      }
    }
  }

  else(_) {
    fail
  }
}

/// Whether the transaction registers `node_id`: the output that receives
/// the minted token is at this script with an inline datum for the key that
/// a node reads (C1), active, whose operator is a key that signs, with the
/// node key's proof for that operator, the deposit locked, and every topic
/// it lists live (CIP, "Step 1. Registration", rules 1 to 3; contract
/// requirements, section 3). Rule 4, one entry per key, is the reader's:
/// of two registrations of one key the earlier is the entry.
fn registered(
  self: Transaction,
  p: Parameters,
  clock: SlotClock,
  node_id: ByteArray,
) -> Bool {
  let output = entry_output(self.outputs, p.registries.node_registry, node_id)
  expect Some(entry) = node_datum(output)
  expect VerificationKey(operator) = entry.operator
  and {
    entry.node_id == node_id,
    layout.node(entry),
    entry.state == Active,
    key_signed(entry.operator, self),
    cip.proof_holds(node_id, operator, entry.proof),
    deposit_locked(output, entry, p),
    list.all(entry.topics, fn(topic) { topic_live(self, p, clock, topic) }),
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
/// the deployment's. Where the deposit is staked is the operator's choice:
/// the address's staking part is not read (ADR 0046).
fn deposit_locked(output: Output, next: NodeRegistration, p: Parameters) -> Bool {
  assets.lovelace_of(output.value) >= next.deposit && next.deposit >= p.deposit
}

/// N6: `topic` has a live entry, given as a reference input or among the
/// transaction's outputs. An output that holds a topic's token is that
/// topic's entry: the topic registry minted the token for it in this
/// transaction, or let the entry continue into it. An entry whose end is
/// announced is live until the end's epoch, counted from the last slot the
/// transaction can be in.
fn topic_live(
  self: Transaction,
  p: Parameters,
  clock: SlotClock,
  topic: ByteArray,
) -> Bool {
  let topics_hash = p.registries.topic_registry
  let live = fn(output: Output) {
    holds_entry(output, topics_hash, topic) && when topic_datum(output) is {
      Some(t) ->
        t.topic_id == topic && when t.state is {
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
    list.any(self.outputs, live),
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
      [
        with_token(
          output_at(node_hash, deposit - 1, node_entry),
          node_hash,
          node_key,
        ),
      ],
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
      [with_token(output_at(node_hash, deposit, "junk"), node_hash, node_key)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_keeps_the_token_in_the_continuation() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [without_tokens(node_output(node_entry), node_hash)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_mints_no_token_of_the_key() fail {
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction { ..tx, mint: assets.from_asset(node_hash, node_key, 1) },
  )
}

test update_burns_no_token_of_the_key() fail {
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction { ..tx, mint: assets.from_asset(node_hash, node_key, -1) },
  )
}

test an_output_without_a_token_beside_an_update_is_no_entry() {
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

test an_output_without_a_token_is_not_updated() fail {
  run(
    UpdateNode,
    spending(
      output_at(node_hash, deposit, node_entry),
      [node_output(node_entry)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test an_entry_with_a_second_token_is_not_updated() fail {
  run(
    UpdateNode,
    spending(
      with_token(node_output(node_entry), node_hash, topic_a),
      [node_output(node_entry)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_moves_the_deposit_to_a_staked_address() {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [staked(node_output(node_entry), stake_key)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_of_a_staked_entry() {
  run(
    UpdateNode,
    spending(
      staked(node_output(node_entry), stake_key),
      [staked(node_output(node_entry), stake_key)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_moves_a_staked_deposit_to_an_enterprise_address() {
  run(
    UpdateNode,
    spending(
      staked(node_output(node_entry), stake_key),
      [node_output(node_entry)],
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

test an_output_of_the_key_without_a_token_is_spent_beside_it() {
  // An output at the registry that holds no token is no entry, whatever its
  // datum says; spending it beside the entry is its own validator's matter.
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction {
      ..tx,
      inputs: [
        Input {
          output_reference: reference(1),
          output: output_at(node_hash, deposit, node_entry),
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

test update_lists_no_topic_without_its_token() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
      |> with_reference(
          output_at(
            topic_hash,
            2000000,
            TopicRegistration { ..topic_entry, topic_id: topic_b },
          ),
        ),
  )
}

test update_lists_no_topic_whose_token_names_another() fail {
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
      |> with_reference(
          with_token(
            output_at(
              topic_hash,
              2000000,
              TopicRegistration { ..topic_entry, topic_id: topic_b },
            ),
            topic_hash,
            topic_a,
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

test update_lists_no_created_topic_without_its_token() fail {
  let tx = update_to(
    NodeRegistration { ..node_entry, topics: [topic_a, derived()] },
  )
  run(
    UpdateNode,
    Transaction {
      ..tx,
      outputs: [
        output_at(
          topic_hash,
          2000000,
          TopicRegistration { ..topic_entry, topic_id: derived() },
        ),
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

test retire_keeps_the_token() fail {
  run(
    Retire,
    spending(
      node_output(node_entry),
      [
        without_tokens(
          node_output(NodeRegistration { ..node_entry, state: Withdrawing(5) }),
          node_hash,
        ),
      ],
      [operator_key],
      slots(1250, 1260),
    ),
  )
}

test retire_of_a_staked_entry() {
  run(
    Retire,
    spending(
      staked(node_output(node_entry), stake_key),
      [
        staked(
          node_output(NodeRegistration { ..node_entry, state: Withdrawing(5) }),
          stake_key,
        ),
      ],
      [operator_key],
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

/// `self` with the entry's token burnt.
fn burning(self: Transaction) -> Transaction {
  Transaction { ..self, mint: assets.from_asset(node_hash, node_key, -1) }
}

fn claim_with(spent: Output, outputs: List<Output>, signers, range) -> Bool {
  let withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(withdrawing),
    Claim,
    reference(0),
    burning(spending(spent, outputs, signers, range)),
  )
}

fn withdrawing_output() -> Output {
  node_output(NodeRegistration { ..node_entry, state: Withdrawing(5) })
}

fn claim(range) -> Bool {
  claim_with(withdrawing_output(), [], [operator_key], range)
}

test claim_from_the_claim_epoch() {
  claim(from_slot(1500))
}

test claim_not_before_the_claim_epoch() fail {
  claim(slots(1499, 1600))
}

test claim_needs_the_operator() fail {
  claim_with(withdrawing_output(), [], [], from_slot(1500))
}

test claim_burns_the_token() fail {
  let withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }
  node_registry.spend(
    parameter_hash,
    testing.clock,
    Some(withdrawing),
    Claim,
    reference(0),
    spending(withdrawing_output(), [], [operator_key], from_slot(1500)),
  )
}

test claim_leaves_no_continuation() fail {
  claim_with(
    withdrawing_output(),
    [withdrawing_output()],
    [operator_key],
    from_slot(1500),
  )
}

test claim_of_a_staked_entry() {
  claim_with(
    staked(withdrawing_output(), stake_key),
    [],
    [operator_key],
    from_slot(1500),
  )
}

test an_active_entry_is_not_claimed() fail {
  run(
    Claim,
    burning(
      spending(node_output(node_entry), [], [operator_key], from_slot(9999)),
    ),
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
    burning(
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
    ),
  )
}

// ---- reclaim ------------------------------------------------------------------

/// An output at the registry without a token, naming the operator.
fn stray() -> Output {
  output_at(node_hash, deposit, node_entry)
}

test reclaim_an_output_without_a_token() {
  run(ReclaimNode, spending(stray(), [], [operator_key], from_slot(0)))
}

test reclaim_a_staked_output_without_a_token() {
  run(
    ReclaimNode,
    spending(staked(stray(), stake_key), [], [operator_key], from_slot(0)),
  )
}

test reclaim_needs_the_operator_it_names() fail {
  run(ReclaimNode, spending(stray(), [], [other_operator], from_slot(0)))
}

test reclaim_takes_no_entry() fail {
  run(
    ReclaimNode,
    spending(node_output(node_entry), [], [operator_key], from_slot(0)),
  )
}

test reclaim_takes_no_output_with_another_token_of_the_policy() fail {
  run(
    ReclaimNode,
    spending(
      with_token(stray(), node_hash, topic_a),
      [],
      [operator_key],
      from_slot(0),
    ),
  )
}

// ---- registration -------------------------------------------------------------

fn mint(self: Transaction) -> Bool {
  node_registry.mint(parameter_hash, testing.clock, Void, node_hash, self)
}

/// A transaction that registers `outputs`, minting `minted` tokens of the
/// node key, with topic A's entry as a reference input, signed by `signers`.
fn registering(
  outputs: List<Output>,
  minted: Int,
  signers: List<ByteArray>,
) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [fuel(0)],
    reference_inputs: [
      Input {
        output_reference: reference(99),
        output: parameter_output(parameters),
      },
      Input {
        output_reference: reference(98),
        output: topic_output(topic_entry),
      },
    ],
    outputs,
    mint: assets.from_asset(node_hash, node_key, minted),
    extra_signatories: signers,
    validity_range: slots(1250, 1260),
  }
}

fn register(entry: NodeRegistration) -> Bool {
  mint(registering([node_output(entry)], 1, [operator_key]))
}

test register_at_an_enterprise_address() {
  register(node_entry)
}

test register_at_a_staked_address() {
  mint(
    registering([staked(node_output(node_entry), stake_key)], 1, [operator_key]),
  )
}

test a_transaction_that_mints_nothing_needs_nothing() {
  mint(Transaction { ..transaction.placeholder, mint: assets.zero })
}

test a_burn_needs_nothing_here() {
  // The token comes from a spent entry, whose validator allows a burn only
  // for a claim.
  mint(
    Transaction {
      ..transaction.placeholder,
      mint: assets.from_asset(node_hash, node_key, -1),
    },
  )
}

test register_needs_the_operator() fail {
  mint(registering([node_output(node_entry)], 1, []))
}

test register_needs_a_key_operator() fail {
  register(NodeRegistration { ..node_entry, operator: Script(operator_key) })
}

test register_needs_the_proof_for_the_operator() fail {
  register(NodeRegistration { ..node_entry, proof: other_proof })
}

test register_needs_the_deposit() fail {
  mint(
    registering(
      [
        with_token(
          output_at(node_hash, deposit - 1, node_entry),
          node_hash,
          node_key,
        ),
      ],
      1,
      [operator_key],
    ),
  )
}

test register_needs_the_deployment_deposit() fail {
  let low = NodeRegistration { ..node_entry, deposit: deposit - 1 }
  mint(
    registering(
      [with_token(output_at(node_hash, deposit, low), node_hash, node_key)],
      1,
      [operator_key],
    ),
  )
}

test register_an_active_entry() fail {
  register(NodeRegistration { ..node_entry, state: Withdrawing(9) })
}

test register_the_key_the_token_names() fail {
  // The token and the proof are the node key's; the datum names another.
  let other = NodeRegistration { ..node_entry, node_id: topic_a }
  mint(
    registering(
      [with_token(output_at(node_hash, deposit, other), node_hash, node_key)],
      1,
      [operator_key],
    ),
  )
}

test register_writes_a_datum_the_reader_reads() fail {
  register(
    NodeRegistration {
      ..node_entry,
      endpoints: [Endpoint { host: HostName("bad host"), port: 3001 }],
    },
  )
}

test register_needs_an_inline_datum() fail {
  let output = node_output(node_entry)
  mint(
    registering(
      [Output { ..output, datum: transaction.DatumHash(#"00") }],
      1,
      [operator_key],
    ),
  )
}

test register_into_the_registry() fail {
  let output = node_output(node_entry)
  mint(
    registering(
      [Output { ..output, address: from_script(topic_hash) }],
      1,
      [operator_key],
    ),
  )
}

test register_into_one_output() fail {
  mint(
    registering(
      [node_output(node_entry), node_output(node_entry)],
      1,
      [operator_key],
    ),
  )
}

test register_mints_one_token() fail {
  let output = with_token(node_output(node_entry), node_hash, node_key)
  mint(registering([output], 2, [operator_key]))
}

test register_lists_live_topics_only() fail {
  register(NodeRegistration { ..node_entry, topics: [topic_a, topic_b] })
}

test register_lists_no_topic_without_its_token() fail {
  let tx = registering([node_output(node_entry)], 1, [operator_key])
  mint(
    Transaction {
      ..tx,
      reference_inputs: [
        Input {
          output_reference: reference(99),
          output: parameter_output(parameters),
        },
        Input {
          output_reference: reference(98),
          output: without_tokens(topic_output(topic_entry), topic_hash),
        },
      ],
    },
  )
}

test register_reads_the_parameters() fail {
  let tx = registering([node_output(node_entry)], 1, [operator_key])
  mint(Transaction { ..tx, reference_inputs: [] })
}

test register_is_of_the_registry_the_parameters_name() fail {
  // Run as the topic registry's policy, which the parameters do not name as
  // the node registry.
  let tx = registering([node_output(node_entry)], 1, [operator_key])
  node_registry.mint(
    parameter_hash,
    testing.clock,
    Void,
    topic_hash,
    Transaction { ..tx, mint: assets.from_asset(topic_hash, node_key, 1) },
  )
}
