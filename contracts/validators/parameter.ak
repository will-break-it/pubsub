//// The parameter output: the deployment record (CIP, "The parameter
//// output"; contract-requirements P1 to P5).
////
//// One script, two handlers. Its one-shot minting policy mints the single
//// token that marks the parameter output; its hash is the deployment's
//// identifier. The spending validator lets the authority announce, cancel
//// and promote a change of the epoch length, with notice, and nothing
//// else.

use aiken/collection/dict
use aiken/collection/list
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{Output, OutputReference, Transaction}
use pubsub/ledger.{
  authorised_by, epoch_start, inline_datum, lower_bound, outputs_at,
  parameter_token_name, slot_of, upper_bound,
}
use pubsub/rules.{is_u64, only_token}
use pubsub/types.{
  Announce, Authorised, Cancel, Change, Immutable, NoChange,
  ParameterMint, Parameters, ParametersRedeemer, Promote, SlotClock,
}

/// `seed`: the output whose spending makes the token one-shot. `clock`:
/// the network's slot clock.
validator parameter(seed: OutputReference, clock: SlotClock) {
  mint(_redeemer: ParameterMint, own: PolicyId, self: Transaction) {
    expect [Pair(name, 1)] = dict.to_pairs(assets.tokens(self.mint, own))
    expect [output] = outputs_at(self, own)
    expect params: Parameters = inline_datum(output)
    and {
      name == parameter_token_name,
      list.any(self.inputs, fn(input) { input.output_reference == seed }),
      only_token(output.value, own, name),
      output.reference_script == None,
      well_formed(params),
      params.pending == NoChange,
    }
  }

  spend(
    datum: Option<Parameters>,
    redeemer: ParametersRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(old) = datum
    expect Some(input) =
      list.find(self.inputs, fn(input) { input.output_reference == own_ref })
    expect Script(own) = input.output.address.payment_credential
    // P1: the token stays in the single continuing output.
    expect [output] = outputs_at(self, own)
    expect new: Parameters = inline_datum(output)
    // P3: only the authority spends; with none, nothing does.
    let authorised =
      when old.authority is {
        Immutable -> False
        Authorised { credential } -> authorised_by(self, credential)
      }
    let deadline = slot_of(clock, upper_bound(self)) + old.min_notice
    let noticed = fn(epoch) { epoch_start(old, epoch) >= deadline }
    and {
      authorised,
      output.address == input.output.address,
      only_token(output.value, own, parameter_token_name),
      output.reference_script == None,
      dict.is_empty(assets.tokens(self.mint, own)),
      well_formed(new),
      // P2: fixed fields.
      new.registries == old.registries,
      new.authority == old.authority,
      new.cutoff_margin == old.cutoff_margin,
      new.min_notice == old.min_notice,
      new.deposit == old.deposit,
      new.withdrawal_delay == old.withdrawal_delay,
      new.beacon == old.beacon,
      when redeemer is {
        // P4: announce or move later, with notice.
        Announce -> {
          expect Change { effective_from, .. } = new.pending
          and {
            new.t_epoch == old.t_epoch,
            new.anchor_epoch == old.anchor_epoch,
            new.anchor_slot == old.anchor_slot,
            noticed(effective_from),
            when old.pending is {
              NoChange -> True
              Change { effective_from: before, .. } ->
                effective_from >= before && noticed(before)
            },
          }
        }
        Cancel -> {
          expect Change { effective_from, .. } = old.pending
          and {
            new.pending == NoChange,
            new.t_epoch == old.t_epoch,
            new.anchor_epoch == old.anchor_epoch,
            new.anchor_slot == old.anchor_slot,
            noticed(effective_from),
          }
        }
        // P5: promotion moves no epoch.
        Promote -> {
          expect Change { t_epoch, effective_from } = old.pending
          let start = epoch_start(old, effective_from)
          and {
            slot_of(clock, lower_bound(self)) >= start,
            new.pending == NoChange,
            new.t_epoch == t_epoch,
            new.anchor_epoch == effective_from,
            new.anchor_slot == start,
          }
        }
      },
    }
  }

  else(_) {
    fail
  }
}

/// The ranges nodes hold the datum to (contract-requirements, section 2).
fn well_formed(params: Parameters) -> Bool {
  and {
    params.t_epoch >= 1,
    is_u64(params.t_epoch),
    is_u64(params.anchor_epoch),
    is_u64(params.anchor_slot),
    when params.pending is {
      NoChange -> True
      Change { t_epoch, effective_from } -> and {
          t_epoch >= 1,
          is_u64(t_epoch),
          effective_from > params.anchor_epoch,
          is_u64(effective_from),
        }
    },
    params.cutoff_margin >= 1,
    is_u64(params.cutoff_margin),
    is_u64(params.min_notice),
    is_u64(params.deposit),
    params.withdrawal_delay >= 1,
    is_u64(params.withdrawal_delay),
  }
}
