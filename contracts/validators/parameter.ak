//// The parameter output: the deployment's one shared record (CIP, "The
//// parameter output"), and the one-shot policy of the token that marks it.
////
//// The script is both. Its hash is the deployment's identifier, the policy
//// of the token and the payment credential of the output, so a node is
//// configured with one hash and the asset name `pubsub/parameters`.
////
//// Requirements P1 to P5 of `pubsub-node/docs/contract-requirements.md`.

use aiken/collection/dict
use aiken/collection/list
use aiken/math
use cardano/address
use cardano/assets.{PolicyId}
use cardano/transaction.{Input, Output, OutputReference, Transaction}
use pubsub/authorisation.{signed_by}
use pubsub/layout
use pubsub/registry.{
  at_script, expect_parameters, holds_token, own_hash, own_input,
  parameter_token,
}
use pubsub/schedule
use pubsub/testing.{
  authority, from_slot, fuel, output_at, parameter_hash, parameter_output,
  parameters, slots, spending,
}
use pubsub/types.{
  Announce, Authorised, Cancel, Change, Deterministic, HandOver, Immutable,
  LedgerEpochNonce, Move, NoChange, ParameterAction, Parameters, Promote,
  SlotClock,
}

/// `seed` is an output the creating transaction spends, which makes the
/// policy one-shot. `clock` turns the validity range into slots.
validator parameter(seed: OutputReference, clock: SlotClock) {
  /// The creation: the seed is spent, exactly one token is minted, and it
  /// goes to one output at this script whose datum a node on a Cardano
  /// network accepts. Nothing else is ever minted or burnt (P1).
  mint(_redeemer: Data, policy_id: PolicyId, self: Transaction) {
    expect list.any(self.inputs, fn(input) { input.output_reference == seed })
    expect [Pair(name, 1)] = dict.to_pairs(assets.tokens(self.mint, policy_id))
    expect name == parameter_token
    expect [output] = list.filter(
      self.outputs,
      fn(output) {
        assets.quantity_of(output.value, policy_id, parameter_token) > 0
      },
    )
    expect holds_token(output, policy_id)
    let p = expect_parameters(output)
    created(p)
  }

  spend(
    datum: Option<Parameters>,
    action: ParameterAction,
    utxo: OutputReference,
    self: Transaction,
  ) {
    expect Some(p) = datum
    let input = own_input(self, utxo)
    let hash = own_hash(input)
    // Only the parameter output is ever spent: an output paid to the script
    // without the token is no one's to take, and no one's to rewrite.
    expect holds_token(input.output, hash)
    // P3: only the authority; with none, never.
    expect Authorised { credential } = p.authority
    expect signed_by(credential, self)
    // P1: the token stays in the one continuing output.
    expect [output] = list.filter(self.outputs, fn(o) { at_script(o, hash) })
    expect holds_token(output, hash)
    let next = expect_parameters(output)
    // P2 is in every branch: the expected datum is the old one with only
    // the fields the action names changed.
    when action is {
      Announce { t_epoch, effective_from } -> {
        expect NoChange = p.pending
        let latest = schedule.latest_slot(clock, self.validity_range)
        and {
          next == Parameters {
            ..p,
            pending: Change { t_epoch, effective_from },
          },
          schedule.with_notice(p, effective_from, latest),
        }
      }
      Move { t_epoch, effective_from } -> {
        expect Change { effective_from: before, .. } = p.pending
        let latest = schedule.latest_slot(clock, self.validity_range)
        and {
          next == Parameters {
            ..p,
            pending: Change { t_epoch, effective_from },
          },
          // Never brought forward.
          effective_from >= before,
          schedule.with_notice(p, before, latest),
          schedule.with_notice(next, effective_from, latest),
        }
      }
      Cancel -> {
        expect Change { effective_from: before, .. } = p.pending
        let latest = schedule.latest_slot(clock, self.validity_range)
        and {
          next == Parameters { ..p, pending: NoChange },
          schedule.with_notice(p, before, latest),
        }
      }
      // P5: the re-anchoring moves no epoch, and happens only once the
      // change's epoch has started.
      Promote -> {
        expect Change { t_epoch, effective_from } = p.pending
        let start = schedule.start_slot(p, effective_from)
        let earliest = schedule.earliest_slot(clock, self.validity_range)
        and {
          next == Parameters {
            ..p,
            t_epoch,
            anchor_epoch: effective_from,
            anchor_slot: start,
            pending: NoChange,
          },
          earliest >= start,
        }
      }
      // The new authority agrees, unless the authority is given up.
      HandOver { authority } -> and {
          next == Parameters { ..p, authority },
          when authority is {
            Immutable -> True
            Authorised { credential: successor } -> signed_by(successor, self)
          },
        }
    }
  }

  else(_) {
    fail
  }
}

/// What a parameter output has to state when it is created, beyond its
/// layout: what a node on a Cardano network checks of a deployment when it
/// starts (`deployment_refusal` in `pubsub-node/src/chain/follower.rs`),
/// since the token is minted once and none of these fields can change
/// afterwards (P2), and an output a node refuses would end the deployment
/// for good.
///
/// - The ledger's nonce as the beacon: a node refuses the devnet's.
/// - A cutoff margin of at least three quarters of the stabilisation
///   window, rounded up, and at least 1 (`cutoff_margin_floor`).
/// - A notice at least as long as the longest lead of a registration
///   cutoff (`max_cutoff_lead`). With that, "with notice" implies "before
///   the registration cutoff" (contract requirements, section 4).
/// - An anchor at or after the beacon's first ledger epoch, far enough on
///   that the anchor epoch's cutoff is a slot: the cutoff of every later
///   epoch is later, so a node can compute each (`cutoff_slot`).
pub fn created(p: Parameters) -> Bool {
  expect LedgerEpochNonce { zero_slot, epoch_length, stabilisation_window, .. }
    = p.beacon
  // The first slot of the ledger epoch the anchor slot is in.
  let ledger_start = p.anchor_slot - ( p.anchor_slot - zero_slot ) % epoch_length
  and {
    layout.parameters(p),
    p.cutoff_margin >= math.max(
      1,
      stabilisation_window - stabilisation_window / 4,
    ),
    p.min_notice >= epoch_length - 1 + stabilisation_window + p.cutoff_margin,
    p.anchor_slot >= zero_slot,
    ledger_start - stabilisation_window - p.cutoff_margin >= 0,
  }
}

// ---- tests ------------------------------------------------------------------

const seed = fuel(0).output_reference

/// The creating transaction: spends the seed, mints `minted` and pays
/// `outputs`.
fn create(inputs: List<Input>, minted: Int, outputs) -> Bool {
  parameter.mint(
    seed,
    testing.clock,
    Void,
    parameter_hash,
    Transaction {
      ..transaction.placeholder,
      inputs,
      mint: assets.from_asset(parameter_hash, parameter_token, minted),
      outputs,
    },
  )
}

test created_from_the_seed() {
  create([fuel(0)], 1, [parameter_output(parameters)])
}

test created_only_from_the_seed() fail {
  create([fuel(1)], 1, [parameter_output(parameters)])
}

test one_token_only() fail {
  create([fuel(0)], 2, [parameter_output(parameters)])
}

test the_token_goes_to_the_script() fail {
  let elsewhere = parameter_output(parameters)
  create(
    [fuel(0)],
    1,
    [Output { ..elsewhere, address: address.from_verification_key(authority) }],
  )
}

test not_created_with_the_devnet_beacon() fail {
  create(
    [fuel(0)],
    1,
    [
      parameter_output(
        Parameters { ..parameters, beacon: Deterministic("seed", 10) },
      ),
    ],
  )
}

test not_created_with_a_notice_shorter_than_a_cutoff_lead() fail {
  // The longest lead is 99 + 6 + 5 = 110 slots.
  create(
    [fuel(0)],
    1,
    [parameter_output(Parameters { ..parameters, min_notice: 109 })],
  )
}

test created_with_a_notice_as_long_as_a_cutoff_lead() {
  create(
    [fuel(0)],
    1,
    [parameter_output(Parameters { ..parameters, min_notice: 110 })],
  )
}

test not_created_with_a_margin_under_its_floor() fail {
  // Three quarters of a window of 6 slots, rounded up, is 5.
  create(
    [fuel(0)],
    1,
    [parameter_output(Parameters { ..parameters, cutoff_margin: 4 })],
  )
}

test not_created_with_a_margin_under_its_floor_for_a_real_window() fail {
  // A window of 129,600 slots, as on mainnet, needs a margin of 97,200.
  create(
    [fuel(0)],
    1,
    [
      parameter_output(
        Parameters {
          ..parameters,
          cutoff_margin: 97199,
          min_notice: 1000000,
          anchor_slot: 432000,
          beacon: LedgerEpochNonce {
            zero_epoch: 0,
            zero_slot: 0,
            epoch_length: 432000,
            stabilisation_window: 129600,
          },
        },
      ),
    ],
  )
}

test created_with_a_margin_at_its_floor_for_a_real_window() {
  create(
    [fuel(0)],
    1,
    [
      parameter_output(
        Parameters {
          ..parameters,
          t_epoch: 432000,
          cutoff_margin: 97200,
          min_notice: 1000000,
          anchor_slot: 432000,
          beacon: LedgerEpochNonce {
            zero_epoch: 0,
            zero_slot: 0,
            epoch_length: 432000,
            stabilisation_window: 129600,
          },
        },
      ),
    ],
  )
}

test not_created_with_an_anchor_before_the_beacon() fail {
  create(
    [fuel(0)],
    1,
    [
      parameter_output(
        Parameters {
          ..parameters,
          beacon: LedgerEpochNonce {
            zero_epoch: 0,
            zero_slot: 2000,
            epoch_length: 100,
            stabilisation_window: 6,
          },
        },
      ),
    ],
  )
}

test not_created_with_an_anchor_whose_cutoff_is_no_slot() fail {
  // The anchor's ledger epoch starts at 0; its cutoff would be 11 slots
  // before.
  create(
    [fuel(0)],
    1,
    [parameter_output(Parameters { ..parameters, anchor_slot: 50 })],
  )
}

test created_with_the_first_anchor_whose_cutoff_is_a_slot() {
  // The anchor's ledger epoch starts at 100; its cutoff is slot 89.
  create(
    [fuel(0)],
    1,
    [parameter_output(Parameters { ..parameters, anchor_slot: 100 })],
  )
}

fn spend_to(
  from: Parameters,
  action: ParameterAction,
  outputs,
  signers: List<ByteArray>,
  range,
) -> Bool {
  parameter.spend(
    seed,
    testing.clock,
    Some(from),
    action,
    testing.reference(0),
    spending(parameter_output(from), outputs, signers, range),
  )
}

fn change(
  from: Parameters,
  action: ParameterAction,
  next: Parameters,
  range,
) -> Bool {
  spend_to(from, action, [parameter_output(next)], [authority], range)
}

// Slots [1250, 1260): epoch 5 (at 1500) starts at least 150 slots after the
// upper bound 1260, epoch 4 (at 1400) does not.
test change_announced_with_notice() {
  change(
    parameters,
    Announce(200, 5),
    Parameters { ..parameters, pending: Change(200, 5) },
    slots(1250, 1260),
  )
}

test change_not_announced_inside_the_notice() fail {
  change(
    parameters,
    Announce(200, 4),
    Parameters { ..parameters, pending: Change(200, 4) },
    slots(1250, 1260),
  )
}

test change_needs_the_authority() fail {
  spend_to(
    parameters,
    Announce(200, 5),
    [parameter_output(Parameters { ..parameters, pending: Change(200, 5) })],
    [],
    slots(1250, 1260),
  )
}

test change_states_what_it_announces() fail {
  change(
    parameters,
    Announce(200, 5),
    Parameters { ..parameters, pending: Change(300, 5) },
    slots(1250, 1260),
  )
}

test change_fixes_the_deposit() fail {
  change(
    parameters,
    Announce(200, 5),
    Parameters { ..parameters, pending: Change(200, 5), deposit: 1 },
    slots(1250, 1260),
  )
}

test change_fixes_the_registries() fail {
  change(
    parameters,
    Announce(200, 5),
    Parameters {
      ..parameters,
      pending: Change(200, 5),
      registries: types.Registries(testing.topic_hash, testing.node_hash),
    },
    slots(1250, 1260),
  )
}

test one_change_at_a_time() fail {
  let pending = Parameters { ..parameters, pending: Change(200, 6) }
  change(
    pending,
    Announce(200, 5),
    Parameters { ..parameters, pending: Change(200, 5) },
    slots(1250, 1260),
  )
}

test change_keeps_the_token() fail {
  spend_to(
    parameters,
    Announce(200, 5),
    [
      output_at(
        parameter_hash,
        2000000,
        Parameters { ..parameters, pending: Change(200, 5) },
      ),
    ],
    [authority],
    slots(1250, 1260),
  )
}

test change_continues_into_one_output() fail {
  let next = Parameters { ..parameters, pending: Change(200, 5) }
  spend_to(
    parameters,
    Announce(200, 5),
    [parameter_output(next), output_at(parameter_hash, 2000000, next)],
    [authority],
    slots(1250, 1260),
  )
}

test change_moved_later() {
  change(
    Parameters { ..parameters, pending: Change(200, 5) },
    Move(300, 7),
    Parameters { ..parameters, pending: Change(300, 7) },
    slots(1250, 1260),
  )
}

test change_not_brought_forward() fail {
  change(
    Parameters { ..parameters, pending: Change(200, 7) },
    Move(200, 6),
    Parameters { ..parameters, pending: Change(200, 6) },
    slots(1250, 1260),
  )
}

test change_not_moved_from_inside_the_notice() fail {
  change(
    Parameters { ..parameters, pending: Change(200, 4) },
    Move(200, 9),
    Parameters { ..parameters, pending: Change(200, 9) },
    slots(1250, 1260),
  )
}

test change_cancelled_with_notice() {
  change(
    Parameters { ..parameters, pending: Change(200, 5) },
    Cancel,
    parameters,
    slots(1250, 1260),
  )
}

test change_not_cancelled_inside_the_notice() fail {
  change(
    Parameters { ..parameters, pending: Change(200, 4) },
    Cancel,
    parameters,
    slots(1250, 1260),
  )
}

// Epoch 5 starts at slot 1500 under the old length.
fn promote(next: Parameters, range) -> Bool {
  change(
    Parameters { ..parameters, pending: Change(200, 5) },
    Promote,
    next,
    range,
  )
}

const promoted =
  Parameters {
    ..parameters,
    t_epoch: 200,
    anchor_epoch: 5,
    anchor_slot: 1500,
    pending: NoChange,
  }

test promoted_from_the_change_epoch() {
  promote(promoted, from_slot(1500))
}

test not_promoted_before_the_change_epoch() fail {
  promote(promoted, slots(1499, 1600))
}

test promotion_moves_no_epoch() fail {
  promote(Parameters { ..promoted, anchor_slot: 1501 }, from_slot(1500))
}

test authority_handed_over_to_one_who_agrees() {
  let successor = testing.owner
  spend_to(
    parameters,
    HandOver(Authorised(address.VerificationKey(successor))),
    [
      parameter_output(
        Parameters {
          ..parameters,
          authority: Authorised(address.VerificationKey(successor)),
        },
      ),
    ],
    [authority, successor],
    slots(0, 1),
  )
}

test authority_not_handed_over_to_one_who_does_not_agree() fail {
  let successor = testing.owner
  change(
    parameters,
    HandOver(Authorised(address.VerificationKey(successor))),
    Parameters {
      ..parameters,
      authority: Authorised(address.VerificationKey(successor)),
    },
    slots(0, 1),
  )
}

test authority_given_up() {
  change(
    parameters,
    HandOver(Immutable),
    Parameters { ..parameters, authority: Immutable },
    slots(0, 1),
  )
}

test an_immutable_output_is_never_spent() fail {
  let fixed = Parameters { ..parameters, authority: Immutable }
  change(fixed, Cancel, fixed, slots(0, 1))
}

test authority_by_a_script_that_runs() {
  let governed = Parameters {
    ..parameters,
    authority: Authorised(address.Script(testing.node_hash)),
  }
  let next = Parameters { ..governed, pending: Change(200, 5) }
  let tx = spending(
    parameter_output(governed),
    [parameter_output(next)],
    [],
    slots(1250, 1260),
  )
  parameter.spend(
    seed,
    testing.clock,
    Some(governed),
    Announce(200, 5),
    testing.reference(0),
    Transaction {
      ..tx,
      withdrawals: [Pair(address.Script(testing.node_hash), 0)],
    },
  )
}

test authority_by_a_script_is_not_a_spent_input() fail {
  // An output at the governing script, spent beside the parameter output,
  // is no authority: whoever can spend any output there would otherwise
  // hold it (ADR 0067).
  let governed = Parameters {
    ..parameters,
    authority: Authorised(address.Script(testing.node_hash)),
  }
  let next = Parameters { ..governed, pending: Change(200, 5) }
  let tx = spending(
    parameter_output(governed),
    [parameter_output(next)],
    [],
    slots(1250, 1260),
  )
  parameter.spend(
    seed,
    testing.clock,
    Some(governed),
    Announce(200, 5),
    testing.reference(0),
    Transaction {
      ..tx,
      inputs: [
        Input {
          output_reference: testing.reference(7),
          output: output_at(testing.node_hash, 2000000, Void),
        },
        ..tx.inputs
      ],
    },
  )
}

test an_output_without_the_token_is_not_spent() fail {
  parameter.spend(
    seed,
    testing.clock,
    Some(parameters),
    Cancel,
    testing.reference(0),
    spending(
      output_at(parameter_hash, 2000000, parameters),
      [parameter_output(parameters)],
      [authority],
      slots(0, 1),
    ),
  )
}
