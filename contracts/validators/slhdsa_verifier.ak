//// The SLH-DSA-SHA2-128s verifier script (FR-006).
////
//// A registry names this script in an entry's authority (or node root) and
//// requires that it ran. It runs through the withdraw-zero pattern: it is a
//// registered script stake credential, and a transaction withdraws zero
//// from it. Its redeemer is the 7,856-byte signature.
////
//// It finds the single registry input of the transaction (one of the two
//// registries it is parameterised by), reads that input's spend redeemer
//// for the event kind and `not_after`, rebuilds the event from the input
//// and the registry output, picks the key the kind calls for and verifies
//// the signature. Nodes rebuild the same bytes from the same transaction.
////
//// A new scheme or a fixed verifier is a new script; an authority moves to
//// it with one recover or hand-over event.

use aiken/builtin.{slice_bytearray}
use aiken/collection/pairs
use aiken/crypto.{ScriptHash}
use cardano/address.{Credential}
use cardano/certificate.{Certificate, RegisterCredential}
use cardano/transaction.{Input, Spend, Transaction}
use pubsub/ledger.{inline_datum, inputs_at, outputs_at}
use pubsub/preimage.{data_hash, event, node_event_tag, topic_event_tag}
use pubsub/rules.{alg_slh_dsa_sha2_128s}
use pubsub/types.{
  AcceptHandOver, Claim, HandOver, MoveEnd, NoPqKey, NodeAction, NodeRedeemer,
  NodeRegistration, PqAuthority, PqKey, ProposeHandOver, Recover, Remove,
  Retire, Root, SetPolicy, SomePqKey, TopicAction, TopicRedeemer,
  TopicRegistration, Update,
}
use slhdsa/fips

/// `deployment`: the parameter script's hash, signed in every event.
validator slhdsa_verifier(
  deployment: ByteArray,
  topic_registry: ScriptHash,
  node_registry: ScriptHash,
) {
  withdraw(signature: ByteArray, _account: Credential, self: Transaction) {
    when (inputs_at(self, topic_registry), inputs_at(self, node_registry)) is {
      ([input], []) -> topic_event(deployment, topic_registry, input, signature, self)
      ([], [input]) -> node_event(deployment, node_registry, input, signature, self)
      _ -> False
    }
  }

  /// Registering the stake credential is open; nothing else is, so nobody
  /// can deregister it and stop the registries' withdrawals.
  publish(_redeemer: Data, certificate: Certificate, _self: Transaction) {
    when certificate is {
      RegisterCredential { .. } -> True
      _ -> False
    }
  }

  else(_) {
    fail
  }
}

// ---------------------------------------------------------------------

fn topic_event(
  deployment: ByteArray,
  registry: ScriptHash,
  input: Input,
  signature: ByteArray,
  self: Transaction,
) -> Bool {
  expect Some(raw) = pairs.get_first(self.redeemers, Spend(input.output_reference))
  expect redeemer: TopicRedeemer = raw
  let current = inline_datum(input.output)
  expect old: TopicRegistration = current
  expect PqAuthority { signing, recovery, .. } = old.authority
  let kind = topic_kind(redeemer.action)
  let key =
    when redeemer.action is {
      ProposeHandOver | Recover ->
        when recovery is {
          SomePqKey { pq_key: key } -> key
          // Without a recovery key the signing key proposes; nothing
          // recovers.
          NoPqKey -> {
            expect ProposeHandOver = redeemer.action
            signing
          }
        }
      AcceptHandOver -> {
        expect HandOver { to: PqAuthority { signing: next_key, .. }, .. } =
          old.pending
        next_key
      }
      _ -> signing
    }
  let next =
    when redeemer.action is {
      Remove { refund } -> data_hash(refund)
      _ -> {
        expect [output] = outputs_at(self, registry)
        data_hash(inline_datum(output))
      }
    }
  verify(
    key,
    event(
      topic_event_tag,
      deployment,
      old.topic_id,
      old.seq + 1,
      kind,
      redeemer.not_after,
      data_hash(current),
      next,
    ),
    signature,
  )
}

fn node_event(
  deployment: ByteArray,
  registry: ScriptHash,
  input: Input,
  signature: ByteArray,
  self: Transaction,
) -> Bool {
  expect Some(raw) = pairs.get_first(self.redeemers, Spend(input.output_reference))
  expect redeemer: NodeRedeemer = raw
  let current = inline_datum(input.output)
  expect old: NodeRegistration = current
  expect Root { root, .. } = old.pq_root
  let next =
    when redeemer.action is {
      Claim { refund } -> data_hash(refund)
      _ -> {
        expect [output] = outputs_at(self, registry)
        data_hash(inline_datum(output))
      }
    }
  verify(
    root,
    event(
      node_event_tag,
      deployment,
      old.node_id,
      old.seq + 1,
      node_kind(redeemer.action),
      redeemer.not_after,
      data_hash(current),
      next,
    ),
    signature,
  )
}

/// The topic event kind: 1 set policy, 2 move the end, 3 remove, 4 propose
/// hand-over, 5 accept hand-over, 6 recover.
pub fn topic_kind(action: TopicAction) -> Int {
  when action is {
    SetPolicy -> 1
    MoveEnd -> 2
    Remove { .. } -> 3
    ProposeHandOver -> 4
    AcceptHandOver -> 5
    Recover -> 6
  }
}

/// The node event kind: 1 update, 2 retire, 3 claim.
pub fn node_kind(action: NodeAction) -> Int {
  when action is {
    Update -> 1
    Retire -> 2
    Claim { .. } -> 3
  }
}

/// SLH-DSA-SHA2-128s, pure, empty context (FR-010).
fn verify(key: PqKey, message: ByteArray, signature: ByteArray) -> Bool {
  and {
    key.alg_id == alg_slh_dsa_sha2_128s,
    fips.verify(
      message,
      "",
      signature,
      slice_bytearray(0, 16, key.key),
      slice_bytearray(16, 16, key.key),
    ),
  }
}
