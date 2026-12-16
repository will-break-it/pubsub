//// The byte strings pubsub hashes or signs: topic identifiers, the node
//// registration proof, and topic and node authority events (DESIGN,
//// "Identifier and inception", "Event", "Node entries").
////
//// Every preimage starts with `LP(tag)`, where `LP(x)` is the length of `x`
//// as four big-endian bytes followed by `x`.

use aiken/builtin.{
  append_bytearray, blake2b_256, cons_bytearray, integer_to_bytearray,
  length_of_bytearray, serialise_data,
}
use cardano/transaction.{OutputReference}
use pubsub/types

/// `LP(x)`.
pub fn lp(x: ByteArray) -> ByteArray {
  append_bytearray(integer_to_bytearray(True, 4, length_of_bytearray(x)), x)
}

/// An unsigned integer as `n` big-endian bytes.
pub fn be(n: Int, value: Int) -> ByteArray {
  integer_to_bytearray(True, n, value)
}

/// `BLAKE2b-256(serialiseData(d))`: how a datum, an authority or an
/// address enters an identifier or an event.
pub fn data_hash(d: Data) -> ByteArray {
  blake2b_256(serialise_data(d))
}

/// Version 1 topic identifier, for a topic with a classical authority:
/// `BLAKE2b-256(LP("pubsub/topic/v1") ‖ txid ‖ uint32be(index))`.
pub fn topic_id_v1(seed: OutputReference) -> ByteArray {
  blake2b_256(
    append_bytearray(
      lp("pubsub/topic/v1"),
      append_bytearray(seed.transaction_id, be(4, seed.output_index)),
    ),
  )
}

/// Version 2 topic identifier, which binds a post-quantum authority:
/// `BLAKE2b-256(LP("pubsub/topic/v2") ‖ txid ‖ uint32be(index) ‖
/// BLAKE2b-256(serialiseData(authority)))`.
pub fn topic_id_v2(seed: OutputReference, authority: Data) -> ByteArray {
  blake2b_256(
    append_bytearray(
      lp("pubsub/topic/v2"),
      append_bytearray(
        seed.transaction_id,
        append_bytearray(be(4, seed.output_index), data_hash(authority)),
      ),
    ),
  )
}

/// The 90 bytes a registration proof signs: `LP("pubsub/register/v1") ‖
/// LP(node id) ‖ LP(operator)`.
pub fn registration_v1(node_id: ByteArray, operator: ByteArray) -> ByteArray {
  append_bytearray(
    lp("pubsub/register/v1"),
    append_bytearray(lp(node_id), lp(operator)),
  )
}

/// An authority event:
///
/// ```text
/// LP(tag) ‖ deployment (28) ‖ entry id (32) ‖ be64(seq) ‖ kind (1)
///         ‖ be64(not_after) ‖ prev (32) ‖ next (32)
/// ```
///
/// with `tag` "pubsub/topic-event/v1" for topics and
/// "pubsub/node-event/v1" for nodes.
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
  append_bytearray(
    lp(tag),
    append_bytearray(
      deployment,
      append_bytearray(
        entry_id,
        append_bytearray(
          be(8, seq),
          cons_bytearray(
            kind,
            append_bytearray(be(8, not_after), append_bytearray(prev, next)),
          ),
        ),
      ),
    ),
  )
}

pub const topic_event_tag = "pubsub/topic-event/v1"

pub const node_event_tag = "pubsub/node-event/v1"

// ---------------------------------------------------------------------

test lp_of_empty_is_four_zero_bytes() {
  lp("") == #"00000000"
}

/// The CIP's vector (`pubsub-node/src/cip/topic_id.rs`): the seed
/// `00..01#0` derives this identifier.
test topic_id_v1_matches_the_cip_vector() {
  let seed =
    OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
      output_index: 0,
    }
  topic_id_v1(seed) == #"852f36c8c08fd0013031bbb81b7bd5ac397393cd784556adf54c506cad41d37a"
}

test event_has_its_fixed_length() {
  let e =
    event(
      topic_event_tag,
      #"00000000000000000000000000000000000000000000000000000000",
      #"0000000000000000000000000000000000000000000000000000000000000000",
      1,
      1,
      0,
      #"0000000000000000000000000000000000000000000000000000000000000000",
      #"0000000000000000000000000000000000000000000000000000000000000000",
    )
  // 4 + 21 + 28 + 32 + 8 + 1 + 8 + 32 + 32
  length_of_bytearray(e) == 166
}

/// A version 2 identifier, shared with the node's tests
/// (`pubsub-node/src/cip/topic_id.rs`): the seed `00..01#0` and the
/// authority `C2 [ C0 [4, 00{16} 11{16}], C1 [C0 [4, 22{32}]], C0 [], ab{28} ]`.
test topic_id_v2_vector() {
  let authority =
    types.PqAuthority {
      signing: types.PqKey {
        alg_id: 4,
        key: #"0000000000000000000000000000000011111111111111111111111111111111",
      },
      recovery: types.SomePqKey {
        pq_key: types.PqKey {
          alg_id: 4,
          key: #"2222222222222222222222222222222222222222222222222222222222222222",
        },
      },
      cosigner: types.NoCosigner,
      verifier: #"abababababababababababababababababababababababababababab",
    }
  let seed =
    OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
      output_index: 0,
    }
  and {
    serialise_data(authority) == #"d87b9fd8799f0458200000000000000000000000000000000011111111111111111111111111111111ffd87a9fd8799f0458202222222222222222222222222222222222222222222222222222222222222222ffffd87980581cababababababababababababababababababababababababababababff",
    topic_id_v2(seed, authority) == #"4fa991a2bfca88cb7c50d314330e700a532ea6a911bd767c60f7d85ebb530e71",
  }
}
