//// The bytes the CIP hashes and signs that a validator recomputes.

use aiken/cbor
use aiken/crypto.{blake2b_256, verify_ed25519_signature}
use aiken/primitive/bytearray
use cardano/transaction.{OutputReference}
use pubsub/types.{Authority, PqAuthority}

/// `LP(x)`: a four-byte big-endian length, then the bytes (CIP, "Canonical
/// encoding and domain separation").
pub fn lp(x: ByteArray) -> ByteArray {
  bytearray.concat(bytearray.from_int_big_endian(bytearray.length(x), 4), x)
}

/// The topic identifier the CIP derives from an output reference (CIP,
/// "Topic identifier derivation"):
/// `BLAKE2b-256(LP("pubsub/topic/v1") ‖ tx_id ‖ uint32be(index))`.
pub fn topic_id(seed: OutputReference) -> ByteArray {
  blake2b_256(
    lp("pubsub/topic/v1")
      |> bytearray.concat(seed.transaction_id)
      |> bytearray.concat(bytearray.from_int_big_endian(seed.output_index, 4)),
  )
}

/// The 90 bytes a registration proof signs:
/// `LP("pubsub/register/v1") ‖ LP(node id) ‖ LP(operator)`.
pub fn proof_preimage(node_id: ByteArray, operator: ByteArray) -> ByteArray {
  lp("pubsub/register/v1")
    |> bytearray.concat(lp(node_id))
    |> bytearray.concat(lp(operator))
}

/// Whether `proof` is the node key's proof binding it to `operator`.
pub fn proof_holds(
  node_id: ByteArray,
  operator: ByteArray,
  proof: ByteArray,
) -> Bool {
  verify_ed25519_signature(node_id, proof_preimage(node_id, operator), proof)
}

/// What a registration proof of version 2 signs (spec 019, ADR 0073):
/// `LP("pubsub/register/v2") ‖ LP(deployment) ‖ LP(node id) ‖ LP(operator)
/// ‖ LP(root)`, `deployment` the parameter script's hash and `root` the
/// node's post-quantum root key, empty for none.
pub fn proof_preimage_v2(
  deployment: ByteArray,
  node_id: ByteArray,
  operator: ByteArray,
  root: ByteArray,
) -> ByteArray {
  lp("pubsub/register/v2")
    |> bytearray.concat(lp(deployment))
    |> bytearray.concat(lp(node_id))
    |> bytearray.concat(lp(operator))
    |> bytearray.concat(lp(root))
}

/// Whether `proof` is the node key's proof of version 2 binding it to
/// `operator` in `deployment` under the root key `root` (empty for none).
pub fn proof_v2_holds(
  deployment: ByteArray,
  node_id: ByteArray,
  operator: ByteArray,
  root: ByteArray,
  proof: ByteArray,
) -> Bool {
  verify_ed25519_signature(
    node_id,
    proof_preimage_v2(deployment, node_id, operator, root),
    proof,
  )
}

/// `BLAKE2b-256(serialiseData(d))`: how a datum, an authority or an
/// address enters an identifier or an event.
pub fn data_hash(d: Data) -> ByteArray {
  blake2b_256(cbor.serialise(d))
}

/// The version 2 topic identifier, for a topic with a post-quantum
/// authority: `BLAKE2b-256(LP("pubsub/topic/v2") ‖ tx_id ‖ uint32be(index)
/// ‖ BLAKE2b-256(serialiseData(authority)))`.
pub fn topic_id_v2(seed: OutputReference, authority: Data) -> ByteArray {
  blake2b_256(
    lp("pubsub/topic/v2")
      |> bytearray.concat(seed.transaction_id)
      |> bytearray.concat(bytearray.from_int_big_endian(seed.output_index, 4))
      |> bytearray.concat(data_hash(authority)),
  )
}

pub const topic_event_tag = "pubsub/topic-event/v1"

pub const node_event_tag = "pubsub/node-event/v1"

/// An authority event (DESIGN, "Event"):
///
/// ```text
/// LP(tag) ‖ deployment (28) ‖ entry id (32) ‖ be64(seq) ‖ kind (1)
///         ‖ be64(not_after) ‖ prev (32) ‖ next (32)
/// ```
pub fn event(
  tag: ByteArray,
  deployment: ByteArray,
  entry_id: ByteArray,
  seq: Int,
  kind: Int,
  not_after: Int,
  prev: ByteArray,
  next: ByteArray,
) -> ByteArray {
  lp(tag)
    |> bytearray.concat(deployment)
    |> bytearray.concat(entry_id)
    |> bytearray.concat(bytearray.from_int_big_endian(seq, 8))
    |> bytearray.concat(bytearray.from_int_big_endian(kind, 1))
    |> bytearray.concat(bytearray.from_int_big_endian(not_after, 8))
    |> bytearray.concat(prev)
    |> bytearray.concat(next)
}

/// The identifier a topic created with `authority` from `seed` has:
/// version 2 for a post-quantum authority, version 1 otherwise.
pub fn topic_id_for(seed: OutputReference, authority: Authority) -> ByteArray {
  when authority is {
    PqAuthority { .. } -> topic_id_v2(seed, authority)
    _ -> topic_id(seed)
  }
}
