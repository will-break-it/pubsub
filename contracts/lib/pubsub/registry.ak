//// What the three validators share: finding the deployment's parameters,
//// the script's own outputs, and the entries of a registry in a
//// transaction.

use aiken/collection/dict
use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Script}
use cardano/assets.{Assets}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction,
}
use pubsub/layout
use pubsub/types.{NodeRegistration, Parameters, TopicRegistration}

/// The asset name of the token that marks the parameter output.
pub const parameter_token = "pubsub/parameters"

/// The input a spending validator runs for. Fails if there is none.
pub fn own_input(self: Transaction, utxo: OutputReference) -> Input {
  expect Some(input) = list.find(
    self.inputs,
    fn(input) { input.output_reference == utxo },
  )
  input
}

/// The script hash an input is locked by. Fails if it is not a script's.
pub fn own_hash(input: Input) -> ByteArray {
  expect Script(hash) = input.output.address.payment_credential
  hash
}

/// Whether `output` is at the script `hash` by its payment credential. The
/// staking part of an address is not read.
pub fn at_script(output: Output, hash: ByteArray) -> Bool {
  output.address.payment_credential == Script(hash)
}

/// The parameter output among `inputs`: at the parameter script `hash`,
/// holding its token.
pub fn find_parameters(inputs: List<Input>, hash: ByteArray) -> Option<Output> {
  list.find(inputs, fn(input) { holds_token(input.output, hash) })
    |> option_output
}

fn option_output(input: Option<Input>) -> Option<Output> {
  when input is {
    Some(Input { output, .. }) -> Some(output)
    None -> None
  }
}

pub fn holds_token(output: Output, hash: ByteArray) -> Bool {
  at_script(output, hash) && assets.quantity_of(
    output.value,
    hash,
    parameter_token,
  ) == 1
}

/// The inline datum of `output` as parameters that a node reads. Fails
/// otherwise.
pub fn expect_parameters(output: Output) -> Parameters {
  expect InlineDatum(data) = output.datum
  expect p: Parameters = data
  expect layout.parameters(p)
  p
}

/// The deployment's parameters, read from the parameter output given as a
/// reference input. Fails if there is none.
pub fn reference_parameters(
  self: Transaction,
  parameter: ByteArray,
) -> Parameters {
  expect Some(output) = find_parameters(self.reference_inputs, parameter)
  expect_parameters(output)
}

/// The node entry an output's inline datum states, if it states one.
pub fn node_datum(output: Output) -> Option<NodeRegistration> {
  when output.datum is {
    InlineDatum(data) ->
      if data is n: NodeRegistration {
        Some(n)
      } else {
        None
      }
    _ -> None
  }
}

/// The topic entry an output's inline datum states, if it states one.
pub fn topic_datum(output: Output) -> Option<TopicRegistration> {
  when output.datum is {
    InlineDatum(data) ->
      if data is t: TopicRegistration {
        Some(t)
      } else {
        None
      }
    _ -> None
  }
}

// ---- entry tokens ------------------------------------------------------------
//
// Every entry of a registry holds one token of the registry's own policy
// (the registry script's hash), named by the entry's identifier: the node
// identity key or the topic identifier. The policy mints one only for an
// output that is an entry by every rule a registration has to meet (the
// creation guard, contract requirements section 6), and burns it when the
// entry leaves the chain; in between the token stays in the entry's one
// continuing output. An output at a registry without its token is no entry,
// to the validators and to the reader.

/// How many tokens named `id` under the policy `hash` the value `value`
/// holds.
pub fn entry_tokens(value: Assets, hash: ByteArray, id: ByteArray) -> Int {
  assets.quantity_of(value, hash, id)
}

/// Whether `output` holds no token of the policy `hash`.
pub fn holds_no_entry_token(output: Output, hash: ByteArray) -> Bool {
  dict.is_empty(assets.tokens(output.value, hash))
}

/// Whether `output` is an entry's output as far as its token goes: at the
/// script `hash`, with an inline datum, holding one token of the policy
/// `hash`, named `id`, and no other token of that policy.
pub fn holds_entry(output: Output, hash: ByteArray, id: ByteArray) -> Bool {
  and {
    at_script(output, hash),
    dict.to_pairs(assets.tokens(output.value, hash)) == [Pair(id, 1)],
    when output.datum is {
      InlineDatum(_) -> True
      _ -> False
    },
  }
}

/// How many of `inputs` hold the token `id` of the policy `hash`, whatever
/// their datum (C2).
pub fn count_entry_inputs(
  inputs: List<Input>,
  hash: ByteArray,
  id: ByteArray,
) -> Int {
  list.count(
    inputs,
    fn(input) { entry_tokens(input.output.value, hash, id) > 0 },
  )
}

/// The one output of a transaction that holds the token `id` of the
/// policy `hash`, which has to be an entry's output (`holds_entry`). Fails
/// if there is none, or more than one.
pub fn entry_output(
  outputs: List<Output>,
  hash: ByteArray,
  id: ByteArray,
) -> Output {
  expect [output] = list.filter(
    outputs,
    fn(output) { entry_tokens(output.value, hash, id) > 0 },
  )
  expect holds_entry(output, hash, id)
  output
}

/// Whether no output of a transaction holds the token `id` of the policy
/// `hash`.
pub fn no_entry_output(
  outputs: List<Output>,
  hash: ByteArray,
  id: ByteArray,
) -> Bool {
  !list.any(outputs, fn(output) { entry_tokens(output.value, hash, id) > 0 })
}

/// The quantity of the token `id` of the policy `hash` the transaction
/// mints, negative if it burns.
pub fn minted(self: Transaction, hash: ByteArray, id: ByteArray) -> Int {
  assets.quantity_of(self.mint, hash, id)
}

/// The names the transaction mints under the policy `hash`. Fails if it
/// mints more than one of a name. Names it burns are left out: a burn needs
/// the token among the inputs, whose spending validator decides.
pub fn minted_names(self: Transaction, hash: ByteArray) -> List<ByteArray> {
  list.foldr(
    dict.to_pairs(assets.tokens(self.mint, hash)),
    [],
    fn(Pair(name, quantity), names) {
      if quantity > 0 {
        expect quantity == 1
        [name, ..names]
      } else {
        names
      }
    },
  )
}

/// The first ordinary spending input of a transaction: the smallest by
/// transaction identifier, then by output index (CIP, "Topic identifier
/// derivation"). The ledger hands a script its inputs in that order; the
/// minimum is taken anyway, so the derivation does not rest on it.
pub fn first_input(self: Transaction) -> OutputReference {
  expect [first, ..rest] = self.inputs
  list.foldl(
    rest,
    first.output_reference,
    fn(input, least) {
      let r = input.output_reference
      if before(r, least) {
        r
      } else {
        least
      }
    },
  )
}

fn before(a: OutputReference, b: OutputReference) -> Bool {
  when bytearray.compare(a.transaction_id, b.transaction_id) is {
    Less -> True
    Greater -> False
    Equal -> a.output_index < b.output_index
  }
}
