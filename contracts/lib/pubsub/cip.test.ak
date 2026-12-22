use aiken/cbor
use aiken/primitive/bytearray
use cardano/transaction.{OutputReference}
use pubsub/cip.{
  event, proof_holds, proof_preimage, proof_v2_holds, topic_event_tag, topic_id,
  topic_id_v2,
}
use pubsub/types.{NoCosigner, PqAuthority, PqKey, SomePqKey}

// ---- vectors -----------------------------------------------------------------

// CIP, "Topic identifier derivation": the transaction identifier is 31 zero
// bytes and 01, the index 0.
test the_topic_identifier_vector() {
  topic_id(
    OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
      output_index: 0,
    },
  ) == #"852f36c8c08fd0013031bbb81b7bd5ac397393cd784556adf54c506cad41d37a"
}

// The reference implementation's vector (`src/cip/registration.rs`): the
// node is RFC 8032 test 1's key, the operator e0 e1 … fb.
const vector_node =
  #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

const vector_operator =
  #"e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb"

const vector_proof =
  #"ceabc60d953f93a083c4ee2a7c2ac79d365c273dbac6e23df88da8017315920eaef7108d60678f12eaf6b94942148cab8b3dca6e6cbd09f7feedde01d35d1006"

test the_preimage_vector() {
  proof_preimage(vector_node, vector_operator) == #"000000127075627375622f72656769737465722f763100000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a0000001ce0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb"
}

test the_proof_vector_holds() {
  proof_holds(vector_node, vector_operator, vector_proof)
}

test a_proof_for_another_operator_does_not_hold() {
  !proof_holds(
    vector_node,
    #"e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafa",
    vector_proof,
  )
}

// A version 2 identifier, shared with the node's tests
// (`pubsub-node/src/cip/topic_id.rs`): the seed 00..01#0 and the authority
// C2 [ C0 [4, 00{16} 11{16}], C1 [C0 [4, 22{32}]], C0 [], ab{28} ].
test the_version_2_topic_identifier_vector() {
  let authority = PqAuthority {
    signing: PqKey {
      alg_id: 4,
      key: #"0000000000000000000000000000000011111111111111111111111111111111",
    },
    recovery: SomePqKey {
      pq_key: PqKey {
        alg_id: 4,
        key: #"2222222222222222222222222222222222222222222222222222222222222222",
      },
    },
    cosigner: NoCosigner,
    verifier: #"abababababababababababababababababababababababababababab",
  }
  let seed = OutputReference {
    transaction_id: #"0000000000000000000000000000000000000000000000000000000000000001",
    output_index: 0,
  }
  and {
    cbor.serialise(authority) == #"d87b9fd8799f0458200000000000000000000000000000000011111111111111111111111111111111ffd87a9fd8799f0458202222222222222222222222222222222222222222222222222222222222222222ffffd87980581cababababababababababababababababababababababababababababff",
    topic_id_v2(seed, authority) == #"4fa991a2bfca88cb7c50d314330e700a532ea6a911bd767c60f7d85ebb530e71",
  }
}

test an_event_has_its_fixed_length() {
  let zero28 = #"00000000000000000000000000000000000000000000000000000000"
  let zero32 = #"0000000000000000000000000000000000000000000000000000000000000000"
  // 4 + 21 + 28 + 32 + 8 + 1 + 8 + 32 + 32
  bytearray.length(
    event(topic_event_tag, zero28, zero32, 1, 1, 0, zero32, zero32),
  ) == 166
}

// The version 2 registration proof, shared with the node's tests
// (`pubsub-node/src/cip/registration.rs`, `version_2_vector`): the node key
// from the seed 11 × 32, deployment d0 × 28, operator 0e × 28, root 41 × 32.
const v2_node =
  #"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"

const v2_proof =
  #"937c8168f9bc9b6113f6af2993403c1acfe1f46d7a7f8a04ba7451008740d372155d7a8bf754bdb254dec0227b5c966a76a3b391e6024a151847a1e45d75720e"

const v2_deployment =
  #"d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0"

const v2_operator = #"0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e"

const v2_root =
  #"4141414141414141414141414141414141414141414141414141414141414141"

test registration_proof_v2_vector() {
  proof_v2_holds(v2_deployment, v2_node, v2_operator, v2_root, v2_proof)
}

test a_v2_proof_is_bound_to_its_deployment() {
  !proof_v2_holds(
    #"d1d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0",
    v2_node,
    v2_operator,
    v2_root,
    v2_proof,
  )
}

test a_v2_proof_is_bound_to_its_root() {
  !proof_v2_holds(v2_deployment, v2_node, v2_operator, "", v2_proof)
}
