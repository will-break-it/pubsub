use cardano/address.{Credential, ScriptHash}

/// A node identity public key: raw Ed25519 bytes (32). The identity the gate
/// preimage consumes.
pub type NodeKey = ByteArray

/// A BLAKE2b-256 topic identifier (32 bytes).
pub type TopicId = ByteArray

/// An Ed25519 public key authorised to publish on a restricted topic (32 bytes).
pub type PublisherKey = ByteArray

/// A dissemination epoch index (off-chain notion; see ADR 0048).
pub type EpochNo = Int

/// An absolute slot (ledger time; see ADR 0048).
pub type SlotNo = Int

/// A Lovelace amount.
pub type Coin = Int

/// A network endpoint: host bytes and a port.
pub type Endpoint {
  host: ByteArray,
  port: Int,
}

/// The lifecycle of a node-registry entry.
pub type NodeState {
  Active
  Withdrawing { claimable_from: EpochNo }
}

/// One node-registry entry: the node's identity, operator, topics, deposit and
/// state. `registered_epoch` anchors the participation-fee arithmetic of ADR
/// 0047/0048.
pub type NodeRegistration {
  node_id: NodeKey,
  operator: Credential,
  topics: List<TopicId>,
  endpoints: List<Endpoint>,
  deposit: Coin,
  registered_epoch: EpochNo,
  state: NodeState,
}

pub type NodeRedeemer {
  Update { topics: List<TopicId>, endpoints: List<Endpoint> }
  Retire
  Claim
}

/// Who may publish on a topic.
pub type PublicationPolicy {
  Open
  Restricted { publishers: List<PublisherKey> }
}

pub type TopicState {
  Live
  Ending { ends_at: EpochNo }
}

/// One topic-registry entry.
pub type TopicRegistration {
  topic_id: TopicId,
  owner: Credential,
  publication_policy: PublicationPolicy,
  retention: Int,
  state: TopicState,
}

pub type TopicRedeemer {
  SetPolicy { publication_policy: PublicationPolicy }
  AnnounceEnd { ends_at: EpochNo }
  CancelEnd
  Remove
}

/// The two registry scripts a deployment points at.
pub type RegistryLocator {
  node_registry: ScriptHash,
  topic_registry: ScriptHash,
}

/// Who may change the parameter output (ADR 0045): no one, or one credential.
pub type Authority {
  Immutable
  Authorised { credential: Credential }
}

pub type PendingChange {
  Nothing
  Pending { t_epoch: Int, effective_from: EpochNo }
}

/// The shared deployment record: registry hashes, epoch length, the fixed
/// epoch origin (ADR 0048), a pending change and the authority.
pub type Parameters {
  registries: RegistryLocator,
  t_epoch: Int,
  origin: SlotNo,
  pending: PendingChange,
  authority: Authority,
}

pub type ParametersRedeemer {
  Announce { t_epoch: Int, effective_from: EpochNo }
  Cancel
  Promote
}