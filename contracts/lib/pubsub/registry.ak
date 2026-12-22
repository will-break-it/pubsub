//// What the three validators share: finding the deployment's parameters,
//// the script's own outputs, and the entries of a registry in a
//// transaction.

use aiken/collection/dict
use aiken/collection/list
use aiken/collection/pairs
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
  // The parameter script holds every output with its token to the layout
  // (P1, P2), so a reader decodes it without checking it again.
  expect InlineDatum(data) = output.datum
  expect p: Parameters = data
  p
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
  assets.without_lovelace(value) == assets.from_asset(policy, name, 1)
}

/// Whether `next` continues the entry `previous` (FR-005): the same address
/// with its staking part, no less lovelace, the entry's guard token and no
/// other, no reference script.
pub fn continues(
  previous: Output,
  next: Output,
  hash: ByteArray,
  name: ByteArray,
) -> Bool {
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

/// The spent registry entry, when it is the transaction's one input at the
/// registry `hash` (C2, FR-005), and the transaction's outputs at it. One
/// pass over the inputs.
pub fn sole_entry(
  self: Transaction,
  utxo: OutputReference,
  hash: ByteArray,
) -> (Input, List<Output>) {
  expect [input] = list.filter(self.inputs, fn(i) { at_script(i.output, hash) })
  expect input.output_reference == utxo
  (input, list.filter(self.outputs, fn(o) { at_script(o, hash) }))
}

/// A creation guard's mint: exactly one token of `own`, into the one new
/// output at `own`, which holds it alone and no reference script, with no
/// entry of `own` spent beside it. Returns the token's name and the output.
pub fn minted_entry(self: Transaction, own: ByteArray) -> (ByteArray, Output) {
  expect [Pair(name, 1)] = minted(self, own)
  expect [output] = list.filter(self.outputs, fn(o) { at_script(o, own) })
  expect !list.any(self.inputs, fn(i) { at_script(i.output, own) })
  expect only_token(output.value, own, name)
  expect output.reference_script == None
  (name, output)
}

/// Whether `output` holds its entry's guard token: one `hash.name`.
pub fn guarded(output: Output, hash: ByteArray, name: ByteArray) -> Bool {
  assets.quantity_of(output.value, hash, name) == 1
}

/// Closing an output at a registry that holds no guard token: one paid
/// there without the creation guard, which is no entry where the guard is
/// counted. Its owner may take it back at any time, with no continuation,
/// nothing minted and its lovelace paid to `refund`.
pub fn stray_closes(
  self: Transaction,
  input: Input,
  continuing: List<Output>,
  hash: ByteArray,
  refund: Address,
) -> Bool {
  and {
    continuing == [],
    minted(self, hash) == [],
    list.any(
      self.outputs,
      fn(o) { pays(o, refund, assets.lovelace_of(input.output.value)) },
    ),
  }
}

/// A guard's `Burn`: only burns under `own`.
pub fn burns_only(self: Transaction, own: ByteArray) -> Bool {
  list.all(pairs.values(minted(self, own)), fn(q) { q < 0 })
}

/// Closing an entry (removal, claim): no continuation, its token burnt and
/// its lovelace paid to `refund`.
pub fn closes(
  self: Transaction,
  input: Input,
  continuing: List<Output>,
  hash: ByteArray,
  name: ByteArray,
  refund: Address,
) -> Bool {
  and {
    continuing == [],
    minted(self, hash) == [Pair(name, -1)],
    list.any(
      self.outputs,
      fn(o) { pays(o, refund, assets.lovelace_of(input.output.value)) },
    ),
  }
}

/// Whether the spent output holds no token of its own script's policy: it
/// is no entry, and no one's to keep.
pub fn swept(self: Transaction, utxo: OutputReference) -> Bool {
  let input = own_input(self, utxo)
  dict.is_empty(assets.tokens(input.output.value, own_hash(input)))
}
