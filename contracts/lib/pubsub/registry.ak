//// What the three validators share: finding the deployment's parameters,
//// the script's own outputs, and the entries of a registry in a
//// transaction.

use aiken/collection/dict
use aiken/collection/list
use aiken/interval.{Finite}
use aiken/primitive/bytearray
use cardano/address.{Address, Script}
use cardano/assets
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

/// How many of `inputs` at the script `hash` state a node entry for
/// `node_id` (C2).
pub fn count_node_inputs(
  inputs: List<Input>,
  hash: ByteArray,
  node_id: ByteArray,
) -> Int {
  list.count(
    inputs,
    fn(input) {
      at_script(input.output, hash) && when node_datum(input.output) is {
        Some(n) -> n.node_id == node_id
        None -> False
      }
    },
  )
}

/// How many of `inputs` at the script `hash` state a topic entry for
/// `topic_id` (C2).
pub fn count_topic_inputs(
  inputs: List<Input>,
  hash: ByteArray,
  topic_id: ByteArray,
) -> Int {
  list.count(
    inputs,
    fn(input) {
      at_script(input.output, hash) && when topic_datum(input.output) is {
        Some(t) -> t.topic_id == topic_id
        None -> False
      }
    },
  )
}

/// The outputs at the script `hash` that carry a node entry for `node_id`,
/// or whose datum does not decode as one. An output of the second kind is
/// returned so that the caller refuses it: a continuation the reader
/// cannot read ends the entry (C1).
pub fn node_outputs(
  outputs: List<Output>,
  hash: ByteArray,
  node_id: ByteArray,
) -> List<Output> {
  list.filter(
    outputs,
    fn(output) {
      at_script(output, hash) && when node_datum(output) is {
        Some(n) -> n.node_id == node_id
        None -> True
      }
    },
  )
}

/// As `node_outputs`, for topic entries.
pub fn topic_outputs(
  outputs: List<Output>,
  hash: ByteArray,
  topic_id: ByteArray,
) -> List<Output> {
  list.filter(
    outputs,
    fn(output) {
      at_script(output, hash) && when topic_datum(output) is {
        Some(t) -> t.topic_id == topic_id
        None -> True
      }
    },
  )
}

/// The single continuation of an entry: exactly one output in `outputs`,
/// with an inline datum. Fails otherwise.
pub fn single(outputs: List<Output>) -> Output {
  expect [output] = outputs
  output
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

/// Whether `value` holds lovelace and one token, `policy.name`, and nothing
/// else.
pub fn only_token(value, policy: ByteArray, name: ByteArray) -> Bool {
  assets.flatten(assets.without_lovelace(value)) == [(policy, name, 1)]
}

/// Whether `next` continues the entry `previous` (FR-005): the same address
/// with its staking part, no less lovelace, the entry's guard token and no
/// other, no reference script.
pub fn continues(previous: Output, next: Output, name: ByteArray) -> Bool {
  expect Script(hash) = previous.address.payment_credential
  and {
    next.address == previous.address,
    assets.lovelace_of(next.value) >= assets.lovelace_of(previous.value),
    only_token(next.value, hash, name),
    next.reference_script == None,
  }
}

/// The tokens the transaction mints or burns under `policy`, by name.
pub fn minted(self: Transaction, policy: ByteArray) -> Pairs<ByteArray, Int> {
  dict.to_pairs(assets.tokens(self.mint, policy))
}

/// The upper bound of the validity range in POSIX milliseconds. Fails
/// without one: an event names the latest time it may be used.
pub fn upper_time(self: Transaction) -> Int {
  expect Finite(t) = self.validity_range.upper_bound.bound_type
  t
}

/// Whether `output` pays at least `lovelace` to `address`.
pub fn pays(output: Output, address: Address, lovelace: Int) -> Bool {
  output.address == address && assets.lovelace_of(output.value) >= lovelace
}
