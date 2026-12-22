//// Builders for the validators' tests: one deployment, one node entry and
//// one topic entry, and transactions around them. Nothing here is compiled
//// into a validator.

use aiken/interval.{Finite, Interval, IntervalBound, PositiveInfinity}
use cardano/address.{Address, Inline, Script, VerificationKey, from_script}
use cardano/assets
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, Withdraw,
}
use pubsub/registry.{parameter_token}
use pubsub/types.{
  Active, Authorised, Endpoint, HostName, KeyAuthority, LedgerEpochNonce, Live,
  NoChange, NoCosigner, NoProposal, NoRoot, NodeRegistration, Open, Parameters,
  PqAuthority, PqKey, Registries, SlotClock, SomePqKey, TopicRegistration,
}

/// One slot a second from POSIX time 0.
pub const clock = SlotClock { zero_time: 0, zero_slot: 0, slot_length: 1000 }

pub const parameter_hash =
  #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

pub const node_hash =
  #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

pub const topic_hash =
  #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

pub const authority =
  #"a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"

/// RFC 8032 test 1's key, and its registration proofs of version 2 for two
/// operators in the deployment `parameter_hash`, with no root.
pub const node_key =
  #"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

pub const operator = #"e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb"

pub const proof =
  #"eac5f8f8df6084c905159dd745fd0ec3db00284377655cc9a22da6614f2f380ea958b0073ca30fa1998074dfd6459a94605726283f139d21c787c10592c5530c"

pub const other_operator =
  #"101112131415161718191a1b1c1d1e1f202122232425262728292a2b"

pub const other_proof =
  #"92b1ae2ea4662f2777fb957c08e37b82cb2f2dcb353e9b1553a594fb53cb26248645782df11f818b5d5ebf2c756b4cdcccc30f2f68c42d18e79287f9bd73be0d"

/// The node key's proof for `operator` under the root `signing_key`.
pub const rooted_proof =
  #"b7043f779416efe62992731bdd96cf210d1217ae079705788f0b1432b4bf67b17c7c5592603d0d6e4951874bc756f6d4a04795e626e56a5ac673ceddae467c0d"

/// The node key's proof for `operator` under the root `recovery_key`.
pub const recovered_proof =
  #"481ab6a46d75a0fcdefb6b6d40ec46e077e5c1d371df62b610cb9287f37d5b095642ef81b2b14ebfd96bbee16af4355ff882d3b8189179ba000b9eeb53dde103"

pub const owner = #"01010101010101010101010101010101010101010101010101010101"

pub const topic_a =
  #"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

pub const topic_b =
  #"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"

pub const deposit = 10000000

/// Epochs of 100 slots from slot 1000, a notice of 150 slots, a delay of
/// two epochs, and the ledger's nonce over ledger epochs of 100 slots with a
/// stability window of 6 slots: the margin's floor is 6 - 6 / 4 = 5, and the
/// longest cutoff lead 99 + 6 + 5 = 110 slots.
pub const parameters =
  Parameters {
    registries: Registries {
      node_registry: node_hash,
      topic_registry: topic_hash,
    },
    t_epoch: 100,
    anchor_epoch: 0,
    anchor_slot: 1000,
    pending: NoChange,
    authority: Authorised(VerificationKey(authority)),
    cutoff_margin: 5,
    min_notice: 150,
    deposit,
    withdrawal_delay: 2,
    beacon: LedgerEpochNonce {
      zero_epoch: 0,
      zero_slot: 0,
      epoch_length: 100,
      stabilisation_window: 6,
    },
  }

pub const node_entry =
  NodeRegistration {
    node_id: node_key,
    operator: VerificationKey(operator),
    topics: [topic_a],
    endpoints: [Endpoint { host: HostName("node.example"), port: 3001 }],
    deposit,
    registered_epoch: 3,
    state: Active,
    proof,
    pq_root: NoRoot,
    seq: 0,
  }

pub const topic_entry =
  TopicRegistration {
    topic_id: topic_a,
    authority: KeyAuthority(owner),
    policy: Open,
    retention: 2,
    state: Live,
    pending: NoProposal,
    seq: 0,
  }

/// A verifier script, and two SLH-DSA keys for a post-quantum authority.
pub const verifier = #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

pub const signing_key =
  PqKey {
    alg_id: 4,
    key: #"4444444444444444444444444444444444444444444444444444444444444444",
  }

pub const recovery_key =
  PqKey {
    alg_id: 4,
    key: #"6666666666666666666666666666666666666666666666666666666666666666",
  }

pub const pq_authority =
  PqAuthority {
    signing: signing_key,
    recovery: SomePqKey(recovery_key),
    cosigner: NoCosigner,
    verifier,
  }

pub fn reference(n: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"5555555555555555555555555555555555555555555555555555555555555555",
    output_index: n,
  }
}

pub fn output_at(hash: ByteArray, lovelace: Int, datum: Data) -> Output {
  Output {
    address: from_script(hash),
    value: assets.from_lovelace(lovelace),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

pub fn parameter_output(p: Parameters) -> Output {
  let output = output_at(parameter_hash, 2000000, p)
  Output {
    ..output,
    value: assets.add(output.value, parameter_hash, parameter_token, 1),
  }
}

/// A node entry's output, with its guard token.
pub fn node_output(entry: NodeRegistration) -> Output {
  let output = output_at(node_hash, deposit, entry)
  Output {
    ..output,
    value: assets.add(output.value, node_hash, entry.node_id, 1),
  }
}

/// A topic entry's output, with its guard token.
pub fn topic_output(entry: TopicRegistration) -> Output {
  let output = output_at(topic_hash, 2000000, entry)
  Output {
    ..output,
    value: assets.add(output.value, topic_hash, entry.topic_id, 1),
  }
}

/// `output` with one more token `name` under `policy`.
pub fn with_token(output: Output, policy: ByteArray, name: ByteArray) -> Output {
  Output { ..output, value: assets.add(output.value, policy, name, 1) }
}

/// `output` without the tokens under `policy`.
pub fn without_tokens(output: Output, policy: ByteArray) -> Output {
  Output {
    ..output,
    value: assets.merge(
      output.value,
      assets.negate(assets.restricted_to(output.value, [policy])),
    ),
  }
}

/// `output` with its deposit delegated through `stake`: a base address.
pub fn staked(output: Output, stake: ByteArray) -> Output {
  Output {
    ..output,
    address: Address {
      ..output.address,
      stake_credential: Some(Inline(VerificationKey(stake))),
    },
  }
}

/// A stake key for the deposit.
pub const stake_key =
  #"5151515151515151515151515151515151515151515151515151515151"

/// A wallet's output, to pay fees from.
pub fn fuel(n: Int) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000009",
      output_index: n,
    },
    output: Output {
      address: Address {
        payment_credential: VerificationKey(operator),
        stake_credential: None,
      },
      value: assets.from_lovelace(5000000),
      datum: NoDatum,
      reference_script: None,
    },
  }
}

/// The ledger's validity interval of slots `[from, until)`, as a script
/// sees it.
pub fn slots(from: Int, until: Int) -> Interval {
  Interval {
    lower_bound: IntervalBound(Finite(from * 1000), True),
    upper_bound: IntervalBound(Finite(until * 1000), False),
  }
}

/// From slot `from` on, with no upper bound.
pub fn from_slot(from: Int) -> Interval {
  Interval {
    lower_bound: IntervalBound(Finite(from * 1000), True),
    upper_bound: IntervalBound(PositiveInfinity, True),
  }
}

/// A transaction that spends `spent` (at reference 0), reads the parameter
/// output, creates `outputs` and is signed by `signers`.
pub fn spending(
  spent: Output,
  outputs: List<Output>,
  signers: List<ByteArray>,
  range: Interval,
) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [Input { output_reference: reference(0), output: spent }, fuel(0)],
    reference_inputs: [
      Input {
        output_reference: reference(99),
        output: parameter_output(parameters),
      },
    ],
    outputs,
    extra_signatories: signers,
    validity_range: range,
  }
}

/// The latest upper bound tests allow an event: far after every range.
pub const not_after = 100000000

/// The fee wallet's address, a refund address for removals and claims.
pub const wallet =
  Address {
    payment_credential: VerificationKey(operator),
    stake_credential: None,
  }

/// `self` with the zero withdrawal that runs `script`.
pub fn with_withdrawal(self: Transaction, script: ByteArray) -> Transaction {
  let empty: Data = #""
  Transaction {
    ..self,
    withdrawals: [Pair(Script(script), 0), ..self.withdrawals],
    redeemers: [Pair(Withdraw(Script(script)), empty), ..self.redeemers],
  }
}

/// `self` minting `quantity` of `policy.name`.
pub fn minting(
  self: Transaction,
  policy: ByteArray,
  name: ByteArray,
  quantity: Int,
) -> Transaction {
  Transaction { ..self, mint: assets.add(self.mint, policy, name, quantity) }
}

/// `self` with `output` added.
pub fn paying(self: Transaction, output: Output) -> Transaction {
  Transaction { ..self, outputs: [output, ..self.outputs] }
}

/// A transaction that creates `outputs`, spending only the fee wallet's
/// output and reading the parameter output.
pub fn creating(
  outputs: List<Output>,
  signers: List<ByteArray>,
  range: Interval,
) -> Transaction {
  Transaction {
    ..transaction.placeholder,
    inputs: [fuel(0)],
    reference_inputs: [
      Input {
        output_reference: reference(99),
        output: parameter_output(parameters),
      },
    ],
    outputs,
    extra_signatories: signers,
    validity_range: range,
  }
}
