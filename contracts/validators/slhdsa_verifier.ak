//// The SLH-DSA-SHA2-128s verifier script (feature 019, FR-006).
////
//// A registry entry names this script in its post-quantum authority (or a
//// node entry in its root), and the registry requires that it ran. It runs
//// through the withdraw-zero pattern: it is a registered script stake
//// credential, and a transaction withdraws zero from it. Its redeemer is
//// the 7,856-byte signature.
////
//// It finds the transaction's single registry input (of either registry it
//// is parameterised by), reads that input's spend redeemer for the event's
//// kind and `not_after`, rebuilds the event from the input and the
//// registry output, picks the key the kind calls for and verifies the
//// signature. A node rebuilds the same bytes from the same transaction.
////
//// A new scheme or a fixed verifier is a new script; an authority moves to
//// it with one recover or hand-over event.

use aiken/collection/list
use aiken/collection/pairs
use aiken/primitive/bytearray
use cardano/address.{Address, Credential}
use cardano/certificate.{Certificate, RegisterCredential}
use cardano/transaction.{InlineDatum, Input, Output, Spend, Transaction}
use pubsub/cip
use pubsub/layout
use pubsub/registry.{at_script}
use pubsub/types.{
  AcceptHandOver, Claim, MoveEnd, NoPqKey, NodeAction, NodeRedeemer,
  NodeRegistration, PqAuthority, PqKey, ProposeHandOver, Proposed, ReclaimNode,
  ReclaimTopic, Recover, RecoverRoot, RemoveTopic, Retire, Root, SetPolicy,
  SomePqKey, TopicAction, TopicRedeemer, TopicRegistration, UpdateNode,
}
use slhdsa/fips

/// `parameter` is the deployment's parameter script, whose hash every
/// event names; the two registries are the only entries it speaks for.
validator slhdsa_verifier(
  parameter: ByteArray,
  topic_registry: ByteArray,
  node_registry: ByteArray,
) {
  withdraw(signature: ByteArray, _account: Credential, self: Transaction) {
    let at = fn(hash) {
      list.filter(self.inputs, fn(i) { at_script(i.output, hash) })
    }
    when (at(topic_registry), at(node_registry)) is {
      ([input], []) ->
        topic_event(parameter, topic_registry, input, signature, self)
      ([], [input]) ->
        node_event(parameter, node_registry, input, signature, self)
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

fn datum_of(output: Output) -> Data {
  expect InlineDatum(data) = output.datum
  data
}

/// The spend redeemer the registry input runs with.
fn spend_redeemer(self: Transaction, input: Input) -> Data {
  expect Some(raw) = pairs.get_first(
    self.redeemers,
    Spend(input.output_reference),
  )
  raw
}

/// The hash of the next state: the registry output's datum, or for a
/// removal or claim (`refund` given) the refund address.
fn next_hash(
  self: Transaction,
  registry: ByteArray,
  refund: Option<Address>,
) -> ByteArray {
  when refund is {
    Some(address) -> cip.data_hash(address)
    None -> {
      expect [output] = list.filter(
        self.outputs,
        fn(o) { at_script(o, registry) },
      )
      cip.data_hash(datum_of(output))
    }
  }
}

fn topic_event(
  parameter: ByteArray,
  registry: ByteArray,
  input: Input,
  signature: ByteArray,
  self: Transaction,
) -> Bool {
  expect redeemer: TopicRedeemer = spend_redeemer(self, input)
  let current = datum_of(input.output)
  expect entry: TopicRegistration = current
  let key = when redeemer.action is {
    // Kind 5: the new signing key, which proves it works. The current
    // authority may be classical: this is how a topic becomes
    // post-quantum.
    AcceptHandOver -> {
      expect Proposed { to: PqAuthority { signing, .. }, .. } = entry.pending
      signing
    }
    action -> {
      expect PqAuthority { signing, recovery, .. } = entry.authority
      when action is {
        // Kinds 4 and 6: the recovery key when there is one. Without one
        // the signing key proposes, and nothing recovers.
        ProposeHandOver |
        Recover ->
          when recovery is {
            SomePqKey { pq_key } -> pq_key
            NoPqKey -> {
              expect ProposeHandOver = action
              signing
            }
          }
        _ -> signing
      }
    }
  }
  let refund = when redeemer.action is {
    RemoveTopic { refund } -> Some(refund)
    _ -> None
  }
  verify(
    key,
    cip.event(
      cip.topic_event_tag,
      parameter,
      entry.topic_id,
      entry.seq + 1,
      topic_kind(redeemer.action),
      redeemer.not_after,
      cip.data_hash(current),
      next_hash(self, registry, refund),
    ),
    signature,
  )
}

fn node_event(
  parameter: ByteArray,
  registry: ByteArray,
  input: Input,
  signature: ByteArray,
  self: Transaction,
) -> Bool {
  expect redeemer: NodeRedeemer = spend_redeemer(self, input)
  let current = datum_of(input.output)
  expect entry: NodeRegistration = current
  expect Root { root, recovery, .. } = entry.pq_root
  // Kind 5 is signed by the recovery key; every other by the root.
  let key = when redeemer.action is {
    RecoverRoot -> {
      expect SomePqKey { pq_key } = recovery
      pq_key
    }
    _ -> root
  }
  let refund = when redeemer.action is {
    Claim { refund } -> Some(refund)
    _ -> None
  }
  verify(
    key,
    cip.event(
      cip.node_event_tag,
      parameter,
      entry.node_id,
      entry.seq + 1,
      node_kind(redeemer.action),
      redeemer.not_after,
      cip.data_hash(current),
      next_hash(self, registry, refund),
    ),
    signature,
  )
}

/// The topic event kind (DESIGN, "Event"): 1 set policy, 2 announce or
/// move the end, 3 remove, 4 propose hand-over, 5 accept, 6 recover, and
/// 7 reclaim an output that is no entry.
pub fn topic_kind(action: TopicAction) -> Int {
  when action is {
    SetPolicy -> 1
    MoveEnd -> 2
    RemoveTopic { .. } -> 3
    ProposeHandOver -> 4
    AcceptHandOver -> 5
    Recover -> 6
    ReclaimTopic { .. } -> 7
  }
}

/// The node event kind: 1 update, 2 retire, 3 claim, 4 reclaim an output
/// that is no entry, 5 recover the root.
pub fn node_kind(action: NodeAction) -> Int {
  when action is {
    UpdateNode -> 1
    Retire -> 2
    Claim { .. } -> 3
    ReclaimNode { .. } -> 4
    RecoverRoot -> 5
  }
}

/// SLH-DSA-SHA2-128s, pure, with the empty context (FR-010).
fn verify(key: PqKey, message: ByteArray, signature: ByteArray) -> Bool {
  and {
    key.alg_id == layout.alg_slh_dsa_sha2_128s,
    fips.verify(
      message,
      "",
      signature,
      bytearray.slice(key.key, 0, 15),
      bytearray.slice(key.key, 16, 31),
    ),
  }
}
