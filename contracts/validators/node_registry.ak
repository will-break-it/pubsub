//// The node registry: one entry per node, with its creation guard.
////
//// As a minting policy it is the creation guard: a node entry counts only
//// if it holds the token this policy minted for it, whose asset name is
//// the node's identity key. The guard enforces at registration what the
//// reader checks (contract-requirements, section 3) and the deployment's
//// admission rule. As a spending validator it holds every change to an
//// entry to N1 to N6 and, for an entry with a post-quantum root, requires
//// that the root's verifier ran.

use aiken/builtin
use aiken/collection/dict
use aiken/collection/list
use aiken/crypto.{ScriptHash}
use cardano/address.{Script, VerificationKey}
use cardano/assets.{PolicyId}
use cardano/transaction.{Output, OutputReference, Transaction}
use pubsub/ledger.{
  admitted, authorised_by, epoch_of, epoch_start, inline_datum, inputs_at,
  lower_bound, outputs_at, own_input, parameters, signed_by, slot_of,
  upper_bound, verifier_ran,
}
use pubsub/preimage.{registration_v1}
use pubsub/rules.{continues, fresh, node_ok}
use pubsub/types.{
  Active, Admission, Burn, Claim, Create, GuardRedeemer, Live, NoRoot,
  NodeRedeemer, NodeRegistration, Parameters, PqRoot, Retire, Root,
  SlotClock, TopicRegistration, Update, Withdrawing,
}

/// `deployment`: the parameter script's hash and token policy. `clock`:
/// the network's slot clock. `admission`: who may admit a node (fixed in
/// the deployment; see `Admission`).
validator node_registry(
  deployment: PolicyId,
  clock: SlotClock,
  admission: Admission,
) {
  mint(redeemer: GuardRedeemer, own: PolicyId, self: Transaction) {
    when redeemer is {
      Create -> register(own, deployment, admission, self)
      Burn ->
        list.all(
          dict.values(assets.tokens(self.mint, own)),
          fn(quantity) { quantity < 0 },
        )
    }
  }

  spend(
    datum: Option<NodeRegistration>,
    redeemer: NodeRedeemer,
    own_ref: OutputReference,
    self: Transaction,
  ) {
    expect Some(old) = datum
    let input = own_input(self, own_ref)
    expect Script(own) = input.output.address.payment_credential
    expect [_] = inputs_at(self, own)
    let params = parameters(self, deployment)
    and {
      upper_bound(self) <= redeemer.not_after,
      // N1: only the operator spends an entry.
      authorised_by(self, old.operator),
      // With a post-quantum root, every change carries a node event.
      root_acts(self, old.pq_root),
      when redeemer.action is {
        Claim { refund } -> {
          expect [] = outputs_at(self, own)
          expect Withdrawing { claimable_from } = old.state
          and {
            // N5: not before the claimable epoch starts.
            slot_of(clock, lower_bound(self)) >= epoch_start(
              params,
              claimable_from,
            ),
            assets.quantity_of(self.mint, own, old.node_id) == -1,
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
        action -> {
          expect [output] = outputs_at(self, own)
          expect new: NodeRegistration = inline_datum(output)
          and {
            continues(input.output, output, own, old.node_id),
            dict.is_empty(assets.tokens(self.mint, own)),
            node_ok(new),
            new.seq == old.seq + 1,
            // N2: identity, deposit and root unchanged.
            new.node_id == old.node_id,
            new.deposit == old.deposit,
            new.registered_epoch == old.registered_epoch,
            new.pq_root == old.pq_root,
            // N3: the deposit stays locked.
            new.deposit >= params.deposit,
            assets.lovelace_of(output.value) >= new.deposit,
            when action is {
              Update -> and {
                  new.state == old.state,
                  operator_kept_or_handed_over(self, old, new),
                  topics_exist(self, params, list.difference(new.topics, old.topics)),
                }
              Retire -> and {
                  old.state == Active,
                  new.operator == old.operator,
                  new.proof == old.proof,
                  new.topics == old.topics,
                  new.endpoints == old.endpoints,
                  new.state == Withdrawing {
                    claimable_from: claimable_from(self, params, clock),
                  },
                }
              Claim { .. } -> False
            },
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
// Registration (the creation guard)

/// One registration per transaction, admitted by the deployment's rule:
/// a key operator that signs, an active state, sequence 0, the deposit
/// locked, the node key's proof for the operator, listed topics live, and
/// the token named by the node key in the new output.
fn register(
  own: PolicyId,
  deployment: PolicyId,
  admission: Admission,
  self: Transaction,
) -> Bool {
  expect [Pair(name, 1)] = dict.to_pairs(assets.tokens(self.mint, own))
  expect [] = inputs_at(self, own)
  expect [output] = outputs_at(self, own)
  expect node: NodeRegistration = inline_datum(output)
  // A script operator is not yet read by nodes (contract-requirements,
  // section 3); the guard refuses one rather than mint for a non-entry.
  expect VerificationKey(operator) = node.operator
  let params = parameters(self, deployment)
  and {
    admitted(self, admission),
    name == node.node_id,
    node_ok(node),
    node.state == Active,
    node.seq == 0,
    signed_by(self, operator),
    node.deposit >= params.deposit,
    assets.lovelace_of(output.value) >= node.deposit,
    fresh(output, own, name),
    topics_exist(self, params, node.topics),
    // The proof last: it costs the most.
    builtin.verify_ed25519_signature(
      node.node_id,
      registration_v1(node.node_id, operator),
      node.proof,
    ),
  }
}

// ---------------------------------------------------------------------
// Rules

/// With a post-quantum root, the root's verifier runs.
fn root_acts(self: Transaction, root: PqRoot) -> Bool {
  when root is {
    NoRoot -> True
    Root { verifier, .. } -> verifier_ran(self, verifier)
  }
}

/// N2: the operator is unchanged with its proof, or handed to a new key
/// operator that signs too, with the node key's proof for it.
fn operator_kept_or_handed_over(
  self: Transaction,
  old: NodeRegistration,
  new: NodeRegistration,
) -> Bool {
  if new.operator == old.operator {
    new.proof == old.proof
  } else {
    expect VerificationKey(operator) = new.operator
    and {
      signed_by(self, operator),
      builtin.verify_ed25519_signature(
        new.node_id,
        registration_v1(new.node_id, operator),
        new.proof,
      ),
    }
  }
}

/// N6: every topic named has a live entry holding its guard token, given
/// as a reference input or created by the same transaction.
fn topics_exist(
  self: Transaction,
  params: Parameters,
  topics: List<ByteArray>,
) -> Bool {
  let registry = params.registries.topic_registry
  let live =
    list.foldr(
      list.concat(
        list.map(self.reference_inputs, fn(input) { input.output }),
        self.outputs,
      ),
      [],
      fn(output, acc) { live_topic(output, registry, acc) },
    )
  list.all(topics, fn(topic) { list.has(live, topic) })
}

fn live_topic(
  output: Output,
  registry: ScriptHash,
  acc: List<ByteArray>,
) -> List<ByteArray> {
  if output.address.payment_credential == Script(registry) {
    expect entry: TopicRegistration = inline_datum(output)
    if entry.state == Live && assets.quantity_of(
      output.value,
      registry,
      entry.topic_id,
    ) == 1 {
      [entry.topic_id, ..acc]
    } else {
      acc
    }
  } else {
    acc
  }
}

/// N4: the claimable epoch the CIP defines, from the transaction's upper
/// validity bound `u` (the latest the retirement can be):
///
/// - `e_wait`, the first epoch starting at or after `u`;
/// - `e_last`, the epoch holding `u + min_notice`, the last whose snapshot
///   can already include the node (`min_notice` covers the cutoff lead);
/// - `claimable_from = max(e_wait + withdrawal_delay, e_last + 1)`.
fn claimable_from(self: Transaction, params: Parameters, clock: SlotClock) -> Int {
  let u = slot_of(clock, upper_bound(self))
  let e = epoch_of(params, u)
  let e_wait =
    if epoch_start(params, e) == u {
      e
    } else {
      e + 1
    }
  let e_last = epoch_of(params, u + params.min_notice)
  let by_delay = e_wait + params.withdrawal_delay
  if by_delay > e_last + 1 {
    by_delay
  } else {
    e_last + 1
  }
}
