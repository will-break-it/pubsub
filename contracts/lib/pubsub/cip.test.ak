use cardano/transaction.{OutputReference}
use pubsub/cip.{proof_holds, proof_preimage, topic_id}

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
