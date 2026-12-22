//// The node registry (CIP, "The node registry", "Lifecycle and the
//// registration cutoff"), with post-quantum root keys (feature 019).
////
//// One script, two handlers. As a minting policy it is the creation guard:
//// registering mints one token, named by the node key, into the entry's
//// output, and a node counts only an entry that holds it. The guard checks
//// at registration what the reader checks (contract requirements, section
//// 3) and the deployment's admission rule. As a spending validator it
//// governs what happens to an entry once it exists: requirements C1, C2
//// and N1 to N6, and, for an entry with a post-quantum root, that the
//// root's verifier ran.

use aiken/collection/list
use cardano/address.{VerificationKey}
use cardano/assets
use cardano/transaction.{Input, Output, OutputReference, Transaction}
use pubsub/authorisation.{admitted, key_signed, signed_by, verifier_ran}
use pubsub/cip
use pubsub/layout
use pubsub/registry.{
  at_script, burns_only, closes, continues, guarded, minted, minted_entry,
  node_datum, reference_parameters, sole_entry, stray_closes, swept, topic_datum,
  upper_time,
}
use pubsub/schedule
use pubsub/testing.{
  creating, deposit, fuel, minting, node_entry, node_hash, node_output,
  not_after, other_operator, other_proof, output_at, parameter_hash,
  parameter_output, parameters, recovered_proof, recovery_key, reference,
  rooted_proof, signing_key, slots, spending, topic_a, topic_b, topic_entry,
  topic_hash, topic_output, verifier, wallet, with_withdrawal,
}
use pubsub/types.{
  Active, Admission, Admitters, Burn, Claim, Create, Ending, Endpoint,
  GuardRedeemer, HostName, Ipv4, Live, Never, NoPqKey, NoRoot, NodeAction,
  NodeRedeemer, NodeRegistration, OpenAdmission, OpensAt, Parameters, PqRoot,
  ReclaimNode, RecoverRoot, Retire, Root, SlotClock, SomePqKey,
  TopicRegistration, UpdateNode, Withdrawing,
}

/// `parameter` is the deployment's parameter script, whose output is given
/// as a reference input; `clock` turns the validity range into slots;
/// `admission` is who may register a node, fixed for the deployment.
validator node_registry(
  parameter: ByteArray,
  clock: SlotClock,
  admission: Admission,
) {
  mint(redeemer: GuardRedeemer, own: ByteArray, self: Transaction) {
    when redeemer is {
      Create -> register(parameter, clock, admission, own, self)
      Burn -> burns_only(self, own)
    }
  }

  spend(
    datum: Option<Data>,
    redeemer: NodeRedeemer,
    utxo: OutputReference,
    self: Transaction,
  ) {
    // An output whose datum names no node is nobody's: it holds no entry
    // token, so anyone may sweep it rather than leave it locked for good.
    let decoded = when datum is {
      Some(raw) ->
        if raw is e: NodeRegistration {
          Some(e)
        } else {
          None
        }
      None -> None
    }
    when decoded is {
      // An output whose datum names no entry is nobody's: it holds no entry
      // token, so anyone may sweep it rather than leave it locked for good.
      None -> swept(self, utxo)
      Some(entry) -> {
        let p = reference_parameters(self, parameter)
        let hash = p.registries.node_registry
        // C2 and FR-005: the spent entry is the transaction's one input at the
        // registry the parameters name, and at most one registry output
        // follows it.
        let (input, continuing) = sole_entry(self, utxo, hash)
        // N1: only the operator.
        expect signed_by(entry.operator, self)
        // With a post-quantum root, every change is a node event the root's
        // verifier checks.
        expect root_acts(entry.pq_root, self)
        // The event is used no later than it says.
        expect upper_time(self) <= redeemer.not_after
        when redeemer.action is {
          // N5: no continuation, from the start of the claim epoch on; the
          // token is burnt and the value goes where the event says.
          Claim { refund } -> {
            expect Withdrawing { claimable_from } = entry.state
            and {
              schedule.started(
                p,
                claimable_from,
                schedule.earliest_slot(clock, self.validity_range),
              ),
              closes(self, input, continuing, hash, entry.node_id, refund),
            }
          }
          // An output at the registry without its entry token is no entry: the
          // operator its datum names takes it back at once (ADR 0068).
          ReclaimNode { refund } -> and {
              !guarded(input.output, hash, entry.node_id),
              stray_closes(self, input, continuing, hash, refund),
            }
          action -> {
            expect [output] = continuing
            expect Some(next) = node_datum(output)
            let seq = next.seq
            and {
              continues(input.output, output, hash, entry.node_id),
              minted(self, hash) == [],
              seq == entry.seq + 1,
              // N3
              deposit_locked(output, next, p),
              when action is {
                // N2: only the operator, its proof, the topics and the
                // endpoints change. C1 for what changed; the rest equals the
                // entry's.
                UpdateNode -> and {
                    next == NodeRegistration {
                      ..entry,
                      operator: next.operator,
                      proof: next.proof,
                      topics: next.topics,
                      endpoints: next.endpoints,
                      seq,
                    },
                    layout.node(next),
                    operator_kept_or_handed_over(parameter, entry, next, self),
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
                // N4: withdrawing, with the claim epoch the CIP states, computed
                // for the last slot the transaction can be in. Nothing else
                // changes.
                Retire -> {
                  expect Active = entry.state
                  let latest = schedule.latest_slot(clock, self.validity_range)
                  next == NodeRegistration {
                    ..entry,
                    state: Withdrawing {
                      claimable_from: schedule.claimable_from(p, latest),
                    },
                    seq,
                  }
                }
                // Only the root changes, by the old root's recovery key,
                // which the verifier checks, with the node key's proof for
                // the new root. The new root may name a new recovery key.
                RecoverRoot -> {
                  expect Root { recovery: SomePqKey { .. }, .. } = entry.pq_root
                  expect Root { .. } = next.pq_root
                  expect VerificationKey(operator) = next.operator
                  and {
                    next == NodeRegistration {
                      ..entry,
                      pq_root: next.pq_root,
                      proof: next.proof,
                      seq,
                    },
                    layout.root(next.pq_root),
                    proven(parameter, next, operator),
                  }
                }
                _ -> False
              },
            }
          }
        }
      }
    }
  }

  else(_) {
    fail
  }
}

// ---- registration (the creation guard) -------------------------------------

/// One registration per transaction, admitted by the deployment's rule: a
/// key operator that signs, the node key's proof for it, an active state,
/// sequence 0, the deposit locked, every listed topic live, a datum nodes
/// read, and the token named by the node key in the entry's output alone.
fn register(
  parameter: ByteArray,
  clock: SlotClock,
  admission: Admission,
  own: ByteArray,
  self: Transaction,
) -> Bool {
  let p = reference_parameters(self, parameter)
  let (name, output) = minted_entry(self, own)
  expect Some(node) = node_datum(output)
  // A node reads no script operator yet (contract requirements, section
  // 3); the guard mints for none.
  expect VerificationKey(operator) = node.operator
  and {
    p.registries.node_registry == own,
    admitted(admission, self),
    name == node.node_id,
    layout.node(node),
    node.state == Active,
    node.seq == 0,
    list.has(self.extra_signatories, operator),
    deposit_locked(output, node, p),
    list.all(node.topics, fn(topic) { topic_live(self, p, clock, topic) }),
    // The proof last: it costs the most.
    proven(parameter, node, operator),
  }
}

// ---- rules ---------------------------------------------------------------------

/// The node key's registration proof of version 2 for `operator`, in this
/// deployment (named by the parameter script's hash) and under the entry's
/// root, if any (ADR 0073).
fn proven(
  parameter: ByteArray,
  node: NodeRegistration,
  operator: ByteArray,
) -> Bool {
  let root = when node.pq_root is {
    NoRoot -> ""
    Root { root, .. } -> root.key
  }
  cip.proof_v2_holds(parameter, node.node_id, operator, root, node.proof)
}

/// With a post-quantum root, the root's verifier runs.
fn root_acts(root: PqRoot, self: Transaction) -> Bool {
  when root is {
    NoRoot -> True
    Root { verifier, .. } -> verifier_ran(verifier, self)
  }
}

/// N2: the operator is kept, with its proof, or handed to a key that signs
/// the transaction and that the node key has a proof for. The reader takes
/// only a key operator.
fn operator_kept_or_handed_over(
  parameter: ByteArray,
  entry: NodeRegistration,
  next: NodeRegistration,
  self: Transaction,
) -> Bool {
  if next.operator == entry.operator {
    next.proof == entry.proof
  } else {
    expect VerificationKey(operator) = next.operator
    key_signed(next.operator, self) && proven(parameter, next, operator)
  }
}

/// N3: the output holds the deposit its datum states, and that is at least
/// the deployment's. Where the deposit is staked is the operator's choice:
/// the address's staking part is not read (ADR 0046).
fn deposit_locked(output: Output, next: NodeRegistration, p: Parameters) -> Bool {
  assets.lovelace_of(output.value) >= next.deposit && next.deposit >= p.deposit
}

/// N6: `topic` has a live entry, given as a reference input or written by
/// this transaction. The entry holds the token named by `topic`, so the
/// topic registry ran for it (its creation guard, or its spending validator
/// for an entry it continues) and its datum is one a node reads. An entry
/// whose end is announced is live until the end's epoch, counted from the
/// last slot the transaction can be in.
fn topic_live(
  self: Transaction,
  p: Parameters,
  clock: SlotClock,
  topic: ByteArray,
) -> Bool {
  let topics_hash = p.registries.topic_registry
  let live = fn(output: Output) {
    and {
      at_script(output, topics_hash),
      assets.quantity_of(output.value, topics_hash, topic) == 1,
      when topic_datum(output) is {
        Some(t) ->
          when t.state is {
            Live -> True
            Ending { ends_at } ->
              ends_at > schedule.epoch_or_anchor(
                p,
                schedule.latest_slot(clock, self.validity_range),
              )
          }
        None -> False
      },
    }
  }
  or {
    list.any(self.reference_inputs, fn(input) { live(input.output) }),
    list.any(self.outputs, live),
  }
}

// ---- tests ------------------------------------------------------------------

const operator_key = testing.operator

fn run_on(
  entry: NodeRegistration,
  action: NodeAction,
  self: Transaction,
) -> Bool {
  node_registry.spend(
    parameter_hash,
    testing.clock,
    OpenAdmission,
    Some(as_data(entry)),
    NodeRedeemer { action, not_after },
    reference(0),
    self,
  )
}

fn run(action: NodeAction, self: Transaction) -> Bool {
  run_on(node_entry, action, self)
}

fn next_of(entry: NodeRegistration) -> NodeRegistration {
  NodeRegistration { ..entry, seq: entry.seq + 1 }
}

/// The entry spent and continued by `next`, signed by the operator.
fn update_to(next: NodeRegistration) -> Transaction {
  spending(
    node_output(node_entry),
    [node_output(next_of(next))],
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
      [node_output(next_of(node_entry))],
      [],
      slots(0, 1),
    ),
  )
}

test update_counts_one_more() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [node_output(node_entry)],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test event_not_used_after_its_time() fail {
  node_registry.spend(
    parameter_hash,
    testing.clock,
    OpenAdmission,
    Some(as_data(node_entry)),
    NodeRedeemer { action: UpdateNode, not_after: 500 },
    reference(0),
    update_to(node_entry),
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

test update_keeps_the_root() fail {
  run(
    UpdateNode,
    update_to(
      NodeRegistration {
        ..node_entry,
        pq_root: Root {
          root: signing_key,
          recovery: SomePqKey(recovery_key),
          verifier,
        },
      },
    ),
  )
}

test update_keeps_the_deposit_locked() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [
        Output {
          ..node_output(next_of(node_entry)),
          value: assets.add(
            assets.from_lovelace(deposit - 1),
            node_hash,
            node_entry.node_id,
            1,
          ),
        },
      ],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_keeps_the_guard_token() fail {
  run(
    UpdateNode,
    spending(
      node_output(node_entry),
      [output_at(node_hash, deposit, next_of(node_entry))],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test update_mints_nothing() fail {
  run(UpdateNode, update_to(node_entry) |> minting(node_hash, topic_a, 1))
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
      [node_output(next_of(node_entry)), node_output(next_of(node_entry))],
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
      [node_output(next_of(node_entry)), output_at(node_hash, deposit, "junk")],
      [operator_key],
      slots(0, 1),
    ),
  )
}

test two_registry_inputs_are_not_spent_together() fail {
  let tx = update_to(node_entry)
  run(
    UpdateNode,
    Transaction {
      ..tx,
      inputs: [
        Input {
          output_reference: reference(1),
          output: node_output(
            NodeRegistration { ..node_entry, node_id: topic_b },
          ),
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

test update_lists_a_topic_created_beside_it() {
  let created = cip.topic_id(fuel(0).output_reference)
  run(
    UpdateNode,
    update_to(NodeRegistration { ..node_entry, topics: [topic_a, created] })
      |> testing.paying(
          topic_output(TopicRegistration { ..topic_entry, topic_id: created }),
        ),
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

// ---- post-quantum root ----

const rooted =
  NodeRegistration {
    ..node_entry,
    pq_root: Root {
      root: signing_key,
      recovery: SomePqKey(recovery_key),
      verifier,
    },
    proof: rooted_proof,
  }

fn rooted_update(signers: List<ByteArray>) -> Transaction {
  spending(
    node_output(rooted),
    [node_output(next_of(rooted))],
    signers,
    slots(0, 1),
  )
}

test a_rooted_entry_changes_when_the_verifier_runs() {
  run_on(
    rooted,
    UpdateNode,
    rooted_update([operator_key]) |> with_withdrawal(verifier),
  )
}

test a_rooted_entry_needs_the_verifier() fail {
  run_on(rooted, UpdateNode, rooted_update([operator_key]))
}

test a_rooted_entry_still_needs_the_operator() fail {
  run_on(rooted, UpdateNode, rooted_update([]) |> with_withdrawal(verifier))
}

fn recover_root(from: NodeRegistration, to: PqRoot) -> Bool {
  recover_root_with(from, to, recovered_proof)
}

fn recover_root_with(
  from: NodeRegistration,
  to: PqRoot,
  proof: ByteArray,
) -> Bool {
  run_on(
    from,
    RecoverRoot,
    spending(
      node_output(from),
      [node_output(next_of(NodeRegistration { ..from, pq_root: to, proof }))],
      [operator_key],
      slots(0, 1),
    )
      |> with_withdrawal(verifier),
  )
}

const new_root =
  Root { root: recovery_key, recovery: SomePqKey(signing_key), verifier }

test a_root_is_recovered_by_its_recovery_key() {
  recover_root(rooted, new_root)
}

test a_root_without_a_recovery_key_is_not_recovered() fail {
  recover_root(
    NodeRegistration {
      ..rooted,
      pq_root: Root { root: signing_key, recovery: NoPqKey, verifier },
    },
    new_root,
  )
}

test an_entry_without_a_root_recovers_none() fail {
  recover_root(node_entry, new_root)
}

test recovery_does_not_drop_the_root() fail {
  recover_root(rooted, NoRoot)
}

test recovery_changes_only_the_root() fail {
  run_on(
    rooted,
    RecoverRoot,
    spending(
      node_output(rooted),
      [
        node_output(
          next_of(NodeRegistration { ..rooted, pq_root: new_root, topics: [] }),
        ),
      ],
      [operator_key],
      slots(0, 1),
    )
      |> with_withdrawal(verifier),
  )
}

test a_recovered_root_needs_the_node_keys_proof_for_it() fail {
  recover_root_with(rooted, new_root, rooted_proof)
}

test a_root_recovery_key_differs_from_the_root() fail {
  recover_root(
    rooted,
    Root { root: recovery_key, recovery: SomePqKey(recovery_key), verifier },
  )
}

// ---- retirement ----

// Slots [1250, 1260): the last slot is 1259, in epoch 2. The first epoch to
// start after it is 3, so the delay of two ends with epoch 4; the last epoch
// that starts less than 150 slots after it is 4 (at 1400). Claimable from 5.
fn retire_with(next: NodeRegistration, range) -> Transaction {
  spending(
    node_output(node_entry),
    [node_output(next_of(next))],
    [operator_key],
    range,
  )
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
      testing.from_slot(1250),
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

// ---- claim ----

const withdrawing = NodeRegistration { ..node_entry, state: Withdrawing(5) }

test a_withdrawing_entry_does_not_retire_again() fail {
  run_on(
    withdrawing,
    Retire,
    spending(
      node_output(withdrawing),
      [
        node_output(
          next_of(NodeRegistration { ..node_entry, state: Withdrawing(9) }),
        ),
      ],
      [operator_key],
      slots(1250, 1260),
    ),
  )
}

fn refund() -> Output {
  Output {
    ..output_at(node_hash, deposit, withdrawing),
    address: wallet,
    datum: transaction.NoDatum,
  }
}

fn claim_tx(
  entry: NodeRegistration,
  outputs: List<NodeRegistration>,
  signers: List<ByteArray>,
  range,
) -> Transaction {
  spending(node_output(entry), list.map(outputs, node_output), signers, range)
    |> testing.paying(refund())
    |> minting(node_hash, entry.node_id, -1)
}

fn claim(range) -> Bool {
  run_on(
    withdrawing,
    Claim(wallet),
    claim_tx(withdrawing, [], [operator_key], range),
  )
}

test claim_from_the_claim_epoch() {
  claim(slots(1500, 1600))
}

test claim_not_before_the_claim_epoch() fail {
  claim(slots(1499, 1600))
}

test claim_needs_the_operator() fail {
  run_on(
    withdrawing,
    Claim(wallet),
    claim_tx(withdrawing, [], [], slots(1500, 1600)),
  )
}

test claim_leaves_no_continuation() fail {
  run_on(
    withdrawing,
    Claim(wallet),
    claim_tx(
      withdrawing,
      [next_of(withdrawing)],
      [operator_key],
      slots(1500, 1600),
    ),
  )
}

test claim_burns_the_token() fail {
  run_on(
    withdrawing,
    Claim(wallet),
    spending(node_output(withdrawing), [], [operator_key], slots(1500, 1600))
      |> testing.paying(refund()),
  )
}

test claim_refunds_the_deposit() fail {
  run_on(
    withdrawing,
    Claim(wallet),
    spending(node_output(withdrawing), [], [operator_key], slots(1500, 1600))
      |> minting(node_hash, withdrawing.node_id, -1),
  )
}

fn claim_stray(signers: List<ByteArray>) -> Bool {
  run_on(
    node_entry,
    ReclaimNode(wallet),
    spending(
      output_at(node_hash, deposit, node_entry),
      [],
      signers,
      slots(0, 1),
    )
      |> testing.paying(refund()),
  )
}

test an_output_without_a_token_is_taken_back_by_its_operator() {
  claim_stray([operator_key])
}

test an_output_without_a_token_needs_its_operator() fail {
  claim_stray([])
}

test an_active_entry_is_not_claimed() fail {
  run_on(
    node_entry,
    Claim(wallet),
    claim_tx(node_entry, [], [operator_key], slots(9999, 10000)),
  )
}

test a_claim_epoch_before_a_promoted_anchor_has_started() {
  let tx = claim_tx(withdrawing, [], [operator_key], slots(2000, 2100))
  run_on(
    withdrawing,
    Claim(wallet),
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

// ---- the creation guard ----

const admitter_1 = #"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

const admitter_2 = #"a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"

const admitter_3 = #"a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"

const two_of_three =
  Admitters {
    signers: [admitter_1, admitter_2, admitter_3],
    required: 2,
    opens_at: Never,
  }

fn register_with(
  admission: Admission,
  entry: NodeRegistration,
  signers: List<ByteArray>,
  range,
  quantity: Int,
) -> Bool {
  node_registry.mint(
    parameter_hash,
    testing.clock,
    admission,
    Create,
    node_hash,
    creating([node_output(entry)], signers, range)
      |> with_reference(topic_output(topic_entry))
      |> minting(node_hash, entry.node_id, quantity),
  )
}

fn admit(admission: Admission, signers: List<ByteArray>) -> Bool {
  register_with(admission, node_entry, signers, slots(0, 1), 1)
}

test a_node_registers_in_an_open_deployment() {
  admit(OpenAdmission, [operator_key])
}

test registration_needs_the_operator() fail {
  admit(OpenAdmission, [])
}

test registration_admitted_by_two_of_three() {
  admit(two_of_three, [operator_key, admitter_1, admitter_3])
}

test registration_not_admitted_by_one_of_three() fail {
  admit(two_of_three, [operator_key, admitter_2])
}

test one_admitter_counts_once() fail {
  admit(
    Admitters {
      signers: [admitter_1, admitter_1],
      required: 2,
      opens_at: Never,
    },
    [operator_key, admitter_1],
  )
}

test registration_opens_at_its_time() {
  register_with(
    Admitters {
      signers: [admitter_1, admitter_2, admitter_3],
      required: 2,
      opens_at: OpensAt(1000000),
    },
    node_entry,
    [operator_key],
    slots(1000, 1001),
    1,
  )
}

test registration_not_open_before_its_time() fail {
  register_with(
    Admitters {
      signers: [admitter_1, admitter_2, admitter_3],
      required: 2,
      opens_at: OpensAt(1000000),
    },
    node_entry,
    [operator_key],
    slots(999, 1001),
    1,
  )
}

test registration_needs_the_proof() fail {
  register_with(
    OpenAdmission,
    NodeRegistration { ..node_entry, proof: other_proof },
    [operator_key],
    slots(0, 1),
    1,
  )
}

test registration_starts_at_sequence_0() fail {
  register_with(
    OpenAdmission,
    next_of(node_entry),
    [operator_key],
    slots(0, 1),
    1,
  )
}

test registration_starts_active() fail {
  register_with(
    OpenAdmission,
    NodeRegistration { ..node_entry, state: Withdrawing(5) },
    [operator_key],
    slots(0, 1),
    1,
  )
}

test registration_mints_one_token() fail {
  register_with(OpenAdmission, node_entry, [operator_key], slots(0, 1), 2)
}

test registration_lists_live_topics_only() fail {
  register_with(
    OpenAdmission,
    NodeRegistration { ..node_entry, topics: [topic_b] },
    [operator_key],
    slots(0, 1),
    1,
  )
}

test registration_with_a_post_quantum_root() {
  register_with(OpenAdmission, rooted, [operator_key], slots(0, 1), 1)
}

test tokens_are_burnt() {
  node_registry.mint(
    parameter_hash,
    testing.clock,
    OpenAdmission,
    Burn,
    node_hash,
    creating([], [], slots(0, 1)) |> minting(node_hash, topic_a, -1),
  )
}

test a_guarded_entry_is_not_reclaimed() fail {
  run_on(
    node_entry,
    ReclaimNode(wallet),
    spending(node_output(node_entry), [], [operator_key], slots(0, 1))
      |> testing.paying(refund()),
  )
}

fn sweep(datum: Option<Data>, spent: Output) -> Bool {
  node_registry.spend(
    parameter_hash,
    testing.clock,
    OpenAdmission,
    datum,
    NodeRedeemer { action: Retire, not_after },
    reference(0),
    spending(spent, [], [], slots(0, 1)),
  )
}

test an_output_with_an_unreadable_datum_is_swept_by_anyone() {
  sweep(Some(as_data(42)), output_at(node_hash, deposit, 42))
}

test an_output_without_a_datum_is_swept_by_anyone() {
  sweep(None, output_at(node_hash, deposit, 42))
}

test an_output_holding_a_token_is_not_swept() fail {
  sweep(
    Some(as_data(42)),
    testing.with_token(output_at(node_hash, deposit, 42), node_hash, "x"),
  )
}

// The CIP's version 1 proof for the same key and operator names neither
// the deployment nor the root: the guard takes only version 2.
test a_version_1_proof_is_refused() fail {
  register_with(
    OpenAdmission,
    NodeRegistration {
      ..node_entry,
      proof: #"ceabc60d953f93a083c4ee2a7c2ac79d365c273dbac6e23df88da8017315920eaef7108d60678f12eaf6b94942148cab8b3dca6e6cbd09f7feedde01d35d1006",
    },
    [operator_key],
    slots(0, 1),
    1,
  )
}

test a_proof_without_the_root_is_refused_for_a_rooted_entry() fail {
  register_with(
    OpenAdmission,
    NodeRegistration { ..rooted, proof: testing.proof },
    [operator_key],
    slots(0, 1),
    1,
  )
}
