//// The datum layouts of a deployment, as the reference implementation reads
//// them (`pubsub-node/docs/contract-requirements.md`, section 2).
////
//// Every type here is compiled to Plutus Data in declaration order: the
//// first constructor of a type is constructor 0, and a record is
//// constructor 0 with its fields in order. The byte lengths and integer
//// ranges the layout states are not expressible as types; `layout` checks
//// them.

use cardano/address.{Address, Credential}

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
pub type ParameterAuthority {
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
  authority: ParameterAuthority,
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

/// A post-quantum public key: an algorithm id (4 for SLH-DSA-SHA2-128s)
/// and the key, 32 bytes for that scheme (`PK.seed ‖ PK.root`).
pub type PqKey {
  alg_id: Int,
  key: ByteArray,
}

pub type MaybePqKey {
  NoPqKey
  SomePqKey { pq_key: PqKey }
}

pub type MaybeCosigner {
  NoCosigner
  /// An Ed25519 key hash that signs every change as well.
  SomeCosigner { cosigner: ByteArray }
}

/// Who may change a topic entry.
pub type Authority {
  /// A verification key, by its 28-byte hash: it signs.
  KeyAuthority { key_hash: ByteArray }
  /// A script, by its 28-byte hash: it runs.
  ScriptAuthority { script_hash: ByteArray }
  /// A post-quantum authority: every change is an event signed by
  /// `signing` (or `recovery`, by kind), checked by the `verifier` script
  /// that runs as a zero withdrawal.
  PqAuthority {
    signing: PqKey,
    recovery: MaybePqKey,
    cosigner: MaybeCosigner,
    verifier: ByteArray,
  }
}

/// A node entry's post-quantum root.
pub type PqRoot {
  NoRoot
  /// `recovery`, if any, alone may replace the root (`RecoverRoot`), so a
  /// lost root does not lock the deposit.
  Root { root: PqKey, recovery: MaybePqKey, verifier: ByteArray }
}

pub type PendingHandOver {
  NoProposal
  /// To `to`, if accepted by the POSIX time `expires`, in milliseconds.
  Proposed { to: Authority, expires: Int }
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
  /// A post-quantum root key that every later change must be signed by.
  pq_root: PqRoot,
  /// 0 at registration, one more with every change.
  seq: Int,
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
  /// `quorum` is how many listed publishers must sign a message: 1, or
  /// more for a topic of SLH-DSA publishers only.
  Restricted { publishers: List<PublisherEntry>, quorum: Int }
}

pub type TopicState {
  Live
  Ending { ends_at: Int }
}

/// A topic registry entry.
pub type TopicRegistration {
  /// 32 bytes, derived from the creating transaction's first input.
  topic_id: ByteArray,
  authority: Authority,
  policy: PublicationPolicy,
  /// Epochs, at least 1.
  retention: Int,
  state: TopicState,
  /// A hand-over the authority proposed and the new one has not accepted.
  pending: PendingHandOver,
  /// 0 at creation, one more with every change.
  seq: Int,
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
  HandOver { authority: ParameterAuthority }
}

/// What a spend of a node entry does. With a post-quantum root it is
/// the event's kind, its index plus one.
pub type NodeAction {
  /// Change the topics, the endpoints or the operator (N2, N3, N6).
  UpdateNode
  /// Start withdrawing (N4).
  Retire
  /// Take the deposit back to `refund` (N5).
  Claim { refund: Address }
  /// Take back an output at the registry that is no entry: it holds no
  /// entry token. Only the operator its datum names, to `refund`.
  ReclaimNode { refund: Address }
  /// Replace the post-quantum root, by its recovery key's signature: the
  /// way back in when the root is lost.
  RecoverRoot
}

/// A node entry's spend redeemer. `not_after` is the latest upper bound of
/// the validity range, in POSIX milliseconds, that the change may have.
pub type NodeRedeemer {
  action: NodeAction,
  not_after: Int,
}

/// What a spend of a topic entry does. The event kind is its index plus
/// one (DESIGN, "Event").
pub type TopicAction {
  /// Change the publication policy (T2, T4, T7).
  SetPolicy
  /// Announce the end, move it later or cancel it, with notice (T3).
  MoveEnd
  /// Remove the entry once its end has come, returning its value to
  /// `refund`.
  RemoveTopic { refund: Address }
  /// Propose handing the entry over, or withdraw a proposal.
  ProposeHandOver
  /// Accept a proposed hand-over, as the proposed authority.
  AcceptHandOver
  /// Replace a post-quantum authority with its recovery key.
  Recover
  /// Take back an output at the registry that is no entry: it holds no
  /// entry token. Only the authority its datum names, to `refund`.
  ReclaimTopic { refund: Address }
}

pub type TopicRedeemer {
  action: TopicAction,
  not_after: Int,
}

/// A registry's creation guard: mint one entry's token, or burn tokens.
pub type GuardRedeemer {
  Create
  Burn
}

/// Who may create a node entry, fixed per deployment.
pub type Admission {
  OpenAdmission
  /// `required` of `signers` (key hashes) sign the creating transaction;
  /// from `opens_at` on, anyone may.
  Admitters { signers: List<ByteArray>, required: Int, opens_at: OpensAt }
}

pub type OpensAt {
  Never
  /// A POSIX time in milliseconds: the validity range starts at or after it.
  OpensAt { at: Int }
}
