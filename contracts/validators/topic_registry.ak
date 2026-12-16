//// The topic registry: one entry per topic, with its creation guard.
////
//// One script, two handlers. As a minting policy it is the creation guard:
//// a topic entry counts only if it holds the token this policy minted for
//// it, whose asset name is the topic's identifier. As a spending validator
//// it holds every change to an entry to the rules of contract-requirements
//// section 4 and FR-005 of feature 019.
////
//// The validator verifies no signature. For a post-quantum authority it
//// requires that the verifier script named in the entry ran in the same
//// transaction (withdraw-zero); the verifier rebuilds and checks the event.

use aiken/collection/dict
use aiken/collection/list
use cardano/address.{Script}
use cardano/assets.{PolicyId}
use cardano/transaction.{Output, OutputReference, Transaction}
use pubsub/ledger.{
  epoch_start, inline_datum, inputs_at, lower_bound,
  outputs_at, own_input, parameters, script_ran, signed_by, slot_of,
  upper_bound, verifier_ran,
}
use pubsub/preimage.{topic_id_v1, topic_id_v2}
use pubsub/rules.{authority_ok, continues, fresh, is_u64, policy_ok}
use pubsub/types.{
  AcceptHandOver, Authority, Burn, Create, Ending, GuardRedeemer, HandOver,
  KeyAuthority, Live, MoveEnd, NoHandOver, Parameters, PqAuthority,
  ProposeHandOver, Recover, Remove, ScriptAuthority, SetPolicy, SlotClock,
  SomeCosigner, SomePqKey, TopicAction, TopicRedeemer, TopicRegistration,
  TopicState,
}

/// `deployment`: the parameter script's hash, which is also its token's
/// policy. `clock`: the network's slot clock.
validator topic_registry(deployment: PolicyId, clock: SlotClock) {
  mint(redeemer: GuardRedeemer, own: PolicyId, self: Transaction) {
    when redeemer is {
      Create -> create(own, self)
      Burn ->
        list.all(
          dict.values(assets.tokens(self.mint, own)),
          fn(quantity) { quantity < 0 },
        )
    }
  }

  spend(
    datum: Option<TopicRegistration>,
    redeemer: TopicRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(old) = datum
    let input = own_input(self, own_ref)
    expect Script(own) = input.output.address.payment_credential
    // FR-005: exactly one registry input, at most one registry output.
    expect [_] = inputs_at(self, own)
    let action = redeemer.action
    and {
      upper_bound(self) <= redeemer.not_after,
      authorised(self, old, action),
      when action is {
        Remove { refund } -> {
          expect [] = outputs_at(self, own)
          let params = parameters(self, deployment)
          expect Ending { ends_at } = old.state
          and {
            // The topic has ended.
            slot_of(clock, lower_bound(self)) >= epoch_start(params, ends_at),
            assets.quantity_of(self.mint, own, old.topic_id) == -1,
            list.any(
              self.outputs,
              fn(output: Output) {
                output.address == refund && assets.lovelace_of(output.value) >= assets.lovelace_of(
                  input.output.value,
                )
              },
            ),
          }
        }
        _ -> {
          expect [output] = outputs_at(self, own)
          expect new: TopicRegistration = inline_datum(output)
          and {
            continues(input.output, output, own, old.topic_id),
            new.topic_id == old.topic_id,
            new.retention == old.retention,
            new.seq == old.seq + 1,
            is_u64(new.seq),
            // Nothing may be minted under the policy beside an update.
            dict.is_empty(assets.tokens(self.mint, own)),
            transition(self, deployment, clock, old, new, action),
          }
        }
      },
    }
  }

  else(_) {
    fail
  }
}

// ---------------------------------------------------------------------
// Creation

/// The creation guard: one topic, its identifier derived from the first
/// spending input (version 2 when the authority is post-quantum), sequence
/// 0, live, no hand-over pending, a policy nodes read alike, and the token
/// named by the identifier in the new output.
fn create(own: PolicyId, self: Transaction) -> Bool {
  expect [Pair(name, 1)] = dict.to_pairs(assets.tokens(self.mint, own))
  expect [] = inputs_at(self, own)
  expect [output] = outputs_at(self, own)
  expect [first, ..] = self.inputs
  let data = inline_datum(output)
  expect topic: TopicRegistration = data
  let authority: Data = topic.authority
  let derived =
    when topic.authority is {
      PqAuthority { .. } -> topic_id_v2(first.output_reference, authority)
      _ -> topic_id_v1(first.output_reference)
    }
  and {
    topic.topic_id == derived,
    name == derived,
    topic.seq == 0,
    topic.state == Live,
    topic.pending == NoHandOver,
    topic.retention >= 1,
    is_u64(topic.retention),
    authority_ok(topic.authority),
    policy_ok(topic.policy, topic.authority),
    fresh(output, own, name),
  }
}

// ---------------------------------------------------------------------
// Authorisation

/// Who must agree to a change, by kind.
///
/// - A key authority signs; a script authority runs.
/// - A post-quantum authority's named verifier runs (it checks the event
///   and picks the key by kind), and its co-signer, if any, signs.
/// - Acceptance of a hand-over is authorised by the proposed authority,
///   with the current co-signer.
/// - Recovery needs a post-quantum authority with a recovery key.
fn authorised(
  self: Transaction,
  old: TopicRegistration,
  action: TopicAction,
) -> Bool {
  let cosigned =
    when old.authority is {
      PqAuthority { cosigner: SomeCosigner { cosigner: key }, .. } -> signed_by(self, key)
      _ -> True
    }
  let by =
    when action is {
      AcceptHandOver -> {
        expect HandOver { to, .. } = old.pending
        acts(self, to)
      }
      Recover ->
        when old.authority is {
          PqAuthority { recovery: SomePqKey { .. }, verifier, .. } ->
            verifier_ran(self, verifier)
          _ -> False
        }
      _ -> acts(self, old.authority)
    }
  cosigned && by
}

/// Whether an authority acts in this transaction.
fn acts(self: Transaction, authority: Authority) -> Bool {
  when authority is {
    KeyAuthority { key_hash: key } -> signed_by(self, key)
    ScriptAuthority { script_hash: script } -> script_ran(self, script)
    PqAuthority { verifier, .. } -> verifier_ran(self, verifier)
  }
}

// ---------------------------------------------------------------------
// Transitions

fn transition(
  self: Transaction,
  deployment: PolicyId,
  clock: SlotClock,
  old: TopicRegistration,
  new: TopicRegistration,
  action: TopicAction,
) -> Bool {
  when action is {
    SetPolicy -> and {
        new.authority == old.authority,
        new.state == old.state,
        new.pending == old.pending,
        policy_ok(new.policy, new.authority),
      }
    MoveEnd -> and {
        new.authority == old.authority,
        new.policy == old.policy,
        new.pending == old.pending,
        new.state != old.state,
        end_moved_with_notice(self, deployment, clock, old.state, new.state),
      }
    ProposeHandOver -> and {
        new.authority == old.authority,
        new.policy == old.policy,
        new.state == old.state,
        // A new proposal, or none to withdraw the current one.
        when new.pending is {
          HandOver { to, expires } -> and {
              authority_ok(to),
              expires >= upper_bound(self),
              is_u64(expires),
            }
          NoHandOver -> True
        },
      }
    AcceptHandOver -> {
      expect HandOver { to, expires } = old.pending
      and {
        upper_bound(self) <= expires,
        new.authority == to,
        new.pending == NoHandOver,
        new.policy == old.policy,
        new.state == old.state,
        policy_ok(new.policy, new.authority),
      }
    }
    Recover -> and {
        authority_ok(new.authority),
        new.pending == NoHandOver,
        new.policy == old.policy,
        new.state == old.state,
        policy_ok(new.policy, new.authority),
      }
    Remove { .. } -> False
  }
}

/// T3: the end is set, moved later or cleared only with notice, and never
/// brought forward. Every epoch the change touches starts at least
/// `min_notice` slots after the transaction's upper validity bound.
fn end_moved_with_notice(
  self: Transaction,
  deployment: PolicyId,
  clock: SlotClock,
  old: TopicState,
  new: TopicState,
) -> Bool {
  let params = parameters(self, deployment)
  let deadline = slot_of(clock, upper_bound(self)) + params.min_notice
  let noticed = fn(epoch) { epoch_start(params, epoch) >= deadline }
  when (old, new) is {
    (Live, Ending { ends_at }) -> is_u64(ends_at) && noticed(ends_at)
    (Ending { ends_at: before }, Ending { ends_at: after }) -> and {
        is_u64(after),
        after > before,
        noticed(before),
        noticed(after),
      }
    (Ending { ends_at }, Live) -> noticed(ends_at)
    _ -> False
  }
}
