//// Reading the transaction: inputs and outputs at a script, validity
//// bounds, signers, the parameter output, the epoch schedule.

use aiken/collection/dict
use aiken/collection/list
use aiken/collection/pairs
use aiken/crypto.{ScriptHash, VerificationKeyHash}
use aiken/interval.{Finite}
use cardano/address.{Address, Credential, Script, VerificationKey}
use cardano/assets.{PolicyId}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction, Withdraw,
}
use pubsub/types.{
  Admission, Admitters, Change, Never, NoChange, OpenAdmission, OpensAt, Parameters,
  SlotClock,
}

/// The asset name of the deployment's parameter token.
pub const parameter_token_name = "pubsub/parameters"

/// The input spending `ref`.
pub fn own_input(self: Transaction, ref: OutputReference) -> Input {
  expect Some(input) =
    list.find(self.inputs, fn(input) { input.output_reference == ref })
  input
}

/// Whether an address is paid to this script.
pub fn is_at(address: Address, script: ScriptHash) -> Bool {
  address.payment_credential == Script(script)
}

/// The spending inputs at a script.
pub fn inputs_at(self: Transaction, script: ScriptHash) -> List<Input> {
  list.filter(self.inputs, fn(input) { is_at(input.output.address, script) })
}

/// The outputs at a script.
pub fn outputs_at(self: Transaction, script: ScriptHash) -> List<Output> {
  list.filter(self.outputs, fn(output) { is_at(output.address, script) })
}

/// An output's inline datum. Fails on a hash datum or none.
pub fn inline_datum(output: Output) -> Data {
  expect InlineDatum(datum) = output.datum
  datum
}

/// The finite upper bound of the validity interval (POSIX milliseconds).
/// Fails if the interval has none.
pub fn upper_bound(self: Transaction) -> Int {
  expect Finite(upper) = self.validity_range.upper_bound.bound_type
  upper
}

/// The finite lower bound of the validity interval (POSIX milliseconds).
/// Fails if the interval has none.
pub fn lower_bound(self: Transaction) -> Int {
  expect Finite(lower) = self.validity_range.lower_bound.bound_type
  lower
}

/// Whether a verification key signed the transaction.
pub fn signed_by(self: Transaction, key: VerificationKeyHash) -> Bool {
  list.has(self.extra_signatories, key)
}

/// Whether a script runs in this transaction: by a withdrawal from its
/// stake credential (the withdraw-zero pattern), by minting under it, or by
/// an input it guards.
pub fn script_ran(self: Transaction, script: ScriptHash) -> Bool {
  or {
    pairs.has_key(self.withdrawals, Script(script)),
    dict.has_key(assets.to_dict(self.mint), script),
    list.any(self.inputs, fn(input) { is_at(input.output.address, script) }),
  }
}

/// Whether a credential authorises the transaction: a key signs, a script
/// runs.
pub fn authorised_by(self: Transaction, credential: Credential) -> Bool {
  when credential is {
    VerificationKey(key) -> signed_by(self, key)
    Script(script) -> script_ran(self, script)
  }
}

/// Whether the withdrawal that runs `verifier` is in the transaction.
pub fn verifier_ran(self: Transaction, verifier: ScriptHash) -> Bool {
  pairs.has_key(self.redeemers, Withdraw(Script(verifier)))
}

/// The parameter datum, from the reference input that holds the
/// deployment's token.
pub fn parameters(self: Transaction, deployment: PolicyId) -> Parameters {
  expect Some(input) =
    list.find(
      self.reference_inputs,
      fn(input) {
        assets.quantity_of(
          input.output.value,
          deployment,
          parameter_token_name,
        ) == 1
      },
    )
  expect params: Parameters = inline_datum(input.output)
  params
}

// ---------------------------------------------------------------------
// Time

/// The slot a POSIX time (milliseconds) falls in.
pub fn slot_of(clock: SlotClock, time: Int) -> Int {
  clock.zero_slot + ( time - clock.zero_time ) / clock.slot_length
}

/// The POSIX time (milliseconds) a slot starts at.
pub fn time_of(clock: SlotClock, slot: Int) -> Int {
  clock.zero_time + ( slot - clock.zero_slot ) * clock.slot_length
}

/// The first slot of a dissemination epoch, with an announced change of
/// length taking effect from its epoch.
pub fn epoch_start(params: Parameters, epoch: Int) -> Int {
  let base = fn(e) { params.anchor_slot + ( e - params.anchor_epoch ) * params.t_epoch }
  when params.pending is {
    Change { t_epoch, effective_from } ->
      if epoch >= effective_from {
        base(effective_from) + ( epoch - effective_from ) * t_epoch
      } else {
        base(epoch)
      }
    NoChange -> base(epoch)
  }
}

/// The dissemination epoch a slot falls in. Slots before the anchor fall
/// in the anchor epoch or earlier, by the same arithmetic.
pub fn epoch_of(params: Parameters, slot: Int) -> Int {
  let base =
    fn(s) { params.anchor_epoch + floor_div(s - params.anchor_slot, params.t_epoch) }
  when params.pending is {
    Change { t_epoch, effective_from } -> {
      let from = epoch_start(params, effective_from)
      if slot >= from {
        effective_from + ( slot - from ) / t_epoch
      } else {
        base(slot)
      }
    }
    NoChange -> base(slot)
  }
}

/// Division rounding towards minus infinity.
fn floor_div(a: Int, b: Int) -> Int {
  // Aiken's `/` truncates towards minus infinity already (Plutus
  // `divideInteger`); kept as a named step for the reader.
  a / b
}

// ---------------------------------------------------------------------
// Admission

/// Whether the deployment's admission rule lets this transaction register
/// a node.
pub fn admitted(self: Transaction, admission: Admission) -> Bool {
  when admission is {
    OpenAdmission -> True
    Admitters { signers, required, opens_at } -> {
      let opened =
        when opens_at is {
          Never -> False
          OpensAt { at } ->
            when self.validity_range.lower_bound.bound_type is {
              Finite(lower) -> lower >= at
              _ -> False
            }
        }
      opened || count_signers(self, signers) >= required
    }
  }
}

fn count_signers(self: Transaction, signers: List<VerificationKeyHash>) -> Int {
  list.count(list.unique(signers), fn(key) { signed_by(self, key) })
}
