//// Datums, redeemers and deployment parameters of the pubsub contracts.
////
//// The layouts are those of `pubsub-node/docs/contract-requirements.md`,
//// section 2, version 2 (feature 019): every type below encodes as the
//// `C i [..]` form given there, and the node decodes it field by field. A
//// change to any of them is a change to what every node reads, and a new
//// deployment.
////
//// Optional fields use their own two-constructor types rather than
//// `Option`, because the layouts write "none" as `C0 []` and "some" as
//// `C1 [..]`, the reverse of `Option`'s encoding.

use aiken/crypto.{ScriptHash, VerificationKeyHash}
use cardano/address.{Address, Credential}

// ---------------------------------------------------------------------
// Shared

/// A post-quantum public key: `C0 [ alg_id: I, key: Bytes ]`. Version 2
/// authorities use `alg_id` 4 (SLH-DSA-SHA2-128s), whose key is 32 bytes:
/// `PK.seed ‖ PK.root`.
pub type PqKey {
  alg_id: Int,
  key: ByteArray,
}

/// `C0 []` none, `C1 [PqKey]` this key.
pub type MaybePqKey {
  NoPqKey
  SomePqKey { pq_key: PqKey }
}

/// `C0 []` none, `C1 [B28]` this Cardano verification-key hash.
pub type MaybeCosigner {
  NoCosigner
  SomeCosigner { cosigner: VerificationKeyHash }
}

/// Who may change a topic entry (DESIGN, "Topic authority").
///
/// The first two alternatives encode exactly as a `Credential`, so a topic
/// with a classical owner reads as it did before version 2.
pub type Authority {
  /// `C0 [B28]`: a Cardano verification key, which must sign.
  KeyAuthority { key_hash: VerificationKeyHash }
  /// `C1 [B28]`: a script, which must run in the transaction.
  ScriptAuthority { script_hash: ScriptHash }
  /// `C2 [ signing, recovery, cosigner, verifier ]`: a post-quantum
  /// authority. Every change carries an event signed by `signing` (or by
  /// `recovery`, for the kinds it signs), checked on chain by the
  /// `verifier` script and by every node.
  PqAuthority {
    signing: PqKey,
    recovery: MaybePqKey,
    cosigner: MaybeCosigner,
    verifier: ScriptHash,
  }
}

// ---------------------------------------------------------------------
// Topic registry

/// `C0 [ alg_id: I, key: Bytes ]`: 0 Ed25519, 4 SLH-DSA-SHA2-128s, both
/// with 32-byte keys.
pub type PublisherEntry {
  alg_id: Int,
  key: ByteArray,
}

/// `C0 []` open, `C1 [ List<PublisherEntry>, quorum: I ]` restricted. The
/// list is strictly ascending by key bytes. A quorum above 1 makes a quorum
/// topic, whose list holds SLH-DSA entries only.
pub type PublicationPolicy {
  Open
  Restricted { publishers: List<PublisherEntry>, quorum: Int }
}

/// `C0 []` live, `C1 [ ends_at: I ]` ending at that dissemination epoch.
pub type TopicState {
  Live
  Ending { ends_at: Int }
}

/// `C0 []` none, `C1 [ Authority, expires: I ]` a hand-over awaiting
/// acceptance until `expires` (POSIX milliseconds).
pub type PendingHandOver {
  NoHandOver
  HandOver { to: Authority, expires: Int }
}

/// One topic-registry entry.
pub type TopicRegistration {
  topic_id: ByteArray,
  authority: Authority,
  policy: PublicationPolicy,
  retention: Int,
  state: TopicState,
  pending: PendingHandOver,
  seq: Int,
}

/// What a spend of a topic entry does. The event kind is the constructor
/// index plus one (DESIGN, "Event").
pub type TopicAction {
  /// Kind 1: a new publication policy.
  SetPolicy
  /// Kind 2: announce, move or cancel the end.
  MoveEnd
  /// Kind 3: remove an ended topic; its lovelace goes to `refund`.
  Remove { refund: Address }
  /// Kind 4: propose a hand-over to a new authority.
  ProposeHandOver
  /// Kind 5: the proposed authority accepts.
  AcceptHandOver
  /// Kind 6: the recovery key replaces the authority at once.
  Recover
}

/// The spend redeemer of the topic registry. `not_after` is the latest
/// upper validity bound the change may carry (POSIX milliseconds); for a
/// post-quantum authority it is signed in the event.
pub type TopicRedeemer {
  action: TopicAction,
  not_after: Int,
}

// ---------------------------------------------------------------------
// Node registry

/// `C0 [name: Bytes] | C1 [B4] | C2 [B16]`.
pub type Host {
  HostName { name: ByteArray }
  Ipv4 { address: ByteArray }
  Ipv6 { address: ByteArray }
}

/// `C0 [ Host, port: I ]`.
pub type Endpoint {
  host: Host,
  port: Int,
}

/// `C0 []` active, `C1 [ claimable_from: I ]` withdrawing.
pub type NodeState {
  Active
  Withdrawing { claimable_from: Int }
}

/// `C0 []` none, `C1 [ PqKey, verifier: B28 ]` a post-quantum root key and
/// the script that checks its node events on chain.
pub type PqRoot {
  NoRoot
  Root { root: PqKey, verifier: ScriptHash }
}

/// One node-registry entry.
pub type NodeRegistration {
  node_id: ByteArray,
  operator: Credential,
  topics: List<ByteArray>,
  endpoints: List<Endpoint>,
  deposit: Int,
  registered_epoch: Int,
  state: NodeState,
  proof: ByteArray,
  pq_root: PqRoot,
  seq: Int,
}

/// What a spend of a node entry does. The node event kind is the
/// constructor index plus one.
pub type NodeAction {
  /// Kind 1: new topics, endpoints or operator.
  Update
  /// Kind 2: start withdrawing.
  Retire
  /// Kind 3: take the deposit back; it goes to `refund`.
  Claim { refund: Address }
}

/// The spend redeemer of the node registry.
pub type NodeRedeemer {
  action: NodeAction,
  not_after: Int,
}

// ---------------------------------------------------------------------
// Creation guards (minting policies of the registries)

/// The mint redeemer of both registries' creation guards.
pub type GuardRedeemer {
  /// Create one entry and mint its token.
  Create
  /// Burn tokens of entries this transaction removes or claims.
  Burn
}

/// Who may admit a node to the registry. Fixed in the deployment: a
/// change of rule is a new deployment.
pub type Admission {
  /// Anyone who meets the registration rules.
  OpenAdmission
  /// `required` of `signers` co-sign every registration. With
  /// `opens_at = OpensAt(t)` the rule lapses at `t` (POSIX milliseconds):
  /// a registration whose validity interval starts at or after `t` needs
  /// no admitter.
  Admitters {
    signers: List<VerificationKeyHash>,
    required: Int,
    opens_at: OpensAt,
  }
}

/// When a permissioned phase ends.
pub type OpensAt {
  Never
  OpensAt { at: Int }
}

// ---------------------------------------------------------------------
// Parameter output

/// The two registry scripts a deployment points at.
pub type RegistryLocator {
  node_registry: ScriptHash,
  topic_registry: ScriptHash,
}

/// `C0 []` none, `C1 [ t_epoch, effective_from ]` an announced change of
/// the epoch length.
pub type PendingChange {
  NoChange
  Change { t_epoch: Int, effective_from: Int }
}

/// `C0 []` immutable, `C1 [Credential]` this credential may change the
/// epoch length.
pub type ParameterAuthority {
  Immutable
  Authorised { credential: Credential }
}

/// Where epoch randomness comes from. A devnet uses the first; a Cardano
/// network the second.
pub type Beacon {
  Deterministic { seed: ByteArray, lead: Int }
  LedgerNonce {
    zero_epoch: Int,
    zero_slot: Int,
    epoch_length: Int,
    stabilisation_window: Int,
  }
}

/// The deployment record.
pub type Parameters {
  registries: RegistryLocator,
  t_epoch: Int,
  anchor_epoch: Int,
  anchor_slot: Int,
  pending: PendingChange,
  authority: ParameterAuthority,
  cutoff_margin: Int,
  min_notice: Int,
  deposit: Int,
  withdrawal_delay: Int,
  beacon: Beacon,
}

/// The spend redeemer of the parameter script.
pub type ParametersRedeemer {
  /// Announce a change, or move an announced one later.
  Announce
  /// Cancel the announced change.
  Cancel
  /// Make the announced change current, from its first epoch on.
  Promote
}

/// The mint redeemer of the parameter script's one-shot policy.
pub type ParameterMint {
  CreateDeployment
}

/// The network's slot clock: what the ledger's validity intervals (POSIX
/// milliseconds) mean in slots. A script parameter, fixed per network.
pub type SlotClock {
  zero_time: Int,
  zero_slot: Int,
  slot_length: Int,
}
