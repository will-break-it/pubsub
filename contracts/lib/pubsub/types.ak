//// The datum layouts of a deployment, as the reference implementation reads
//// them (`pubsub-node/docs/contract-requirements.md`, section 2).
////
//// Every type here is compiled to Plutus Data in declaration order: the
//// first constructor of a type is constructor 0, and a record is
//// constructor 0 with its fields in order. The byte lengths and integer
//// ranges the layout states are not expressible as types; `layout` checks
//// them.

use cardano/address.{Credential}

/// The node and topic registry a deployment points at: their script hashes
/// (28 bytes each).
pub type Registries {
  node_registry: ByteArray,
  topic_registry: ByteArray,
}

/// An announced change of the epoch length.
pub type PendingChange {
  NoChange
  Change { t_epoch: Int, effective_from: Int }
}

/// Who may spend the parameter output.
pub type Authority {
  Immutable
  Authorised { credential: Credential }
}

/// Where each epoch's randomness comes from.
pub type Beacon {
  /// A devnet's: a seed and a lead in slots. A node on a Cardano network
  /// refuses a deployment that names it, so the minting policy does too.
  Deterministic { seed: ByteArray, lead: Int }
  /// The ledger's epoch nonce. The fields describe ledger epochs.
  LedgerEpochNonce {
    zero_epoch: Int,
    zero_slot: Int,
    epoch_length: Int,
    stabilisation_window: Int,
  }
}

/// The parameter output's datum.
pub type Parameters {
  registries: Registries,
  /// Slots, at least 1.
  t_epoch: Int,
  anchor_epoch: Int,
  anchor_slot: Int,
  pending: PendingChange,
  authority: Authority,
  /// Slots, at least 1.
  cutoff_margin: Int,
  /// Slots.
  min_notice: Int,
  /// Lovelace.
  deposit: Int,
  /// Epochs, at least 1.
  withdrawal_delay: Int,
  beacon: Beacon,
}

/// The host of an endpoint. Plutus Data does not tell text from bytes, so
/// the kind is a constructor.
pub type Host {
  /// 1 to 255 bytes of ASCII letters, digits, '-' and '.'.
  HostName(ByteArray)
  /// 4 bytes.
  Ipv4(ByteArray)
  /// 16 bytes.
  Ipv6(ByteArray)
}

pub type Endpoint {
  host: Host,
  /// 1 to 65535.
  port: Int,
}

pub type NodeState {
  Active
  Withdrawing { claimable_from: Int }
}

/// A node registry entry.
pub type NodeRegistration {
  /// The node identity key, 32 bytes of Ed25519.
  node_id: ByteArray,
  operator: Credential,
  /// Topic identifiers, 32 bytes each, at least one.
  topics: List<ByteArray>,
  endpoints: List<Endpoint>,
  /// Lovelace.
  deposit: Int,
  registered_epoch: Int,
  state: NodeState,
  /// The node key's Ed25519 signature over the registration preimage, 64
  /// bytes.
  proof: ByteArray,
}

/// One key of a restricted topic's publisher list.
pub type PublisherEntry {
  /// 0 for Ed25519, 4 for SLH-DSA-SHA2-128s (CIP-0206); others are skipped
  /// by a node.
  alg_id: Int,
  key: ByteArray,
}

pub type PublicationPolicy {
  Open
  Restricted { publishers: List<PublisherEntry> }
}

pub type TopicState {
  Live
  Ending { ends_at: Int }
}

/// A topic registry entry.
pub type TopicRegistration {
  /// 32 bytes, derived from the creating transaction's first input.
  topic_id: ByteArray,
  owner: Credential,
  policy: PublicationPolicy,
  /// Epochs, at least 1.
  retention: Int,
  state: TopicState,
}

/// How the ledger's slots map to the POSIX time a script sees its validity
/// range in, from a slot on. The ledger's time is linear from the start of
/// the Shelley era, so `zero_slot` is that slot or any later one.
pub type SlotClock {
  /// The POSIX time of `zero_slot`, in milliseconds.
  zero_time: Int,
  zero_slot: Int,
  /// Milliseconds, at least 1.
  slot_length: Int,
}

/// What a spend of the parameter output does. Each names the datum the
/// continuing output must state; every field it does not name stays as it
/// is (P2).
pub type ParameterAction {
  /// Announce a change of the epoch length, with notice (P4).
  Announce { t_epoch: Int, effective_from: Int }
  /// Move an announced change later, or change its length, with notice for
  /// both epochs (P4).
  Move { t_epoch: Int, effective_from: Int }
  /// Cancel an announced change, with notice (P4).
  Cancel
  /// Re-anchor the schedule at the change, from the change's epoch on (P5).
  Promote
  /// Hand the authority to another credential, or give it up.
  HandOver { authority: Authority }
}

/// What a spend of a node entry does.
pub type NodeAction {
  /// Change the topics, the endpoints or the operator (N2, N3, N6).
  UpdateNode
  /// Start withdrawing (N4).
  Retire
  /// Take the deposit back (N5).
  Claim
  /// Take back an output at the registry that is no entry: it holds no
  /// entry token. Only the operator its datum names.
  ReclaimNode
}

/// What a spend of a topic entry does.
pub type TopicAction {
  /// Change the publication policy or the owner (T2, T4, T7).
  UpdateTopic
  /// Announce the end, or move it later, with notice (T3).
  AnnounceEnd { ends_at: Int }
  /// Cancel the end, with notice (T3).
  CancelEnd
  /// Remove the entry once its end has come (CIP, "Step 3", rule 6).
  RemoveTopic
  /// Take back an output at the registry that is no entry: it holds no
  /// entry token. Only the owner its datum names.
  ReclaimTopic
}
