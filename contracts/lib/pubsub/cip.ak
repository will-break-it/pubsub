//// The bytes the CIP hashes and signs that a validator recomputes.

use aiken/crypto.{blake2b_256, verify_ed25519_signature}
use aiken/primitive/bytearray
use cardano/transaction.{OutputReference}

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
