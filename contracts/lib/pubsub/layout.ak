//// What section 2 of the contract requirements asks of a datum beyond its
//// shape: byte lengths, integer ranges and the stated values. A datum that
//// decodes into a type of `types` and passes the check here is one the
//// reference implementation reads (C1).

use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Credential, Script, VerificationKey}
use pubsub/types.{
  Active, Authorised, Beacon, Change, Deterministic, Ending, Endpoint, Host,
  HostName, Immutable, Ipv4, Ipv6, LedgerEpochNonce, Live, NoChange,
  NodeRegistration, Open, Parameters, PublisherEntry, Restricted,
  TopicRegistration, Withdrawing,
}

/// 2^64: every integer of a datum is below it.
pub const word = 18446744073709551616

/// The most endpoints a node reads from an entry.
pub const max_endpoints = 8

/// The longest host name.
pub const max_host_name = 255

pub fn unsigned(n: Int) -> Bool {
  n >= 0 && n < word
}

pub fn positive(n: Int) -> Bool {
  n >= 1 && n < word
}

pub fn bytes_of(b: ByteArray, n: Int) -> Bool {
  bytearray.length(b) == n
}

pub fn credential(c: Credential) -> Bool {
  when c is {
    VerificationKey(hash) -> bytes_of(hash, 28)
    Script(hash) -> bytes_of(hash, 28)
  }
}

pub fn beacon(b: Beacon) -> Bool {
  when b is {
    Deterministic { lead, .. } -> unsigned(lead)
    LedgerEpochNonce {
      zero_epoch,
      zero_slot,
      epoch_length,
      stabilisation_window,
    } ->
      unsigned(zero_epoch) && unsigned(zero_slot) && positive(epoch_length) && unsigned(
        stabilisation_window,
      )
  }
}

pub fn parameters(p: Parameters) -> Bool {
  and {
    bytes_of(p.registries.node_registry, 28),
    bytes_of(p.registries.topic_registry, 28),
    positive(p.t_epoch),
    unsigned(p.anchor_epoch),
    unsigned(p.anchor_slot),
    when p.pending is {
      NoChange -> True
      Change { t_epoch, effective_from } ->
        positive(t_epoch) && unsigned(effective_from) && effective_from > p.anchor_epoch
    },
    when p.authority is {
      Immutable -> True
      Authorised { credential: c } -> credential(c)
    },
    positive(p.cutoff_margin),
    unsigned(p.min_notice),
    unsigned(p.deposit),
    positive(p.withdrawal_delay),
    beacon(p.beacon),
  }
}

fn host_name_byte(byte: Int) -> Bool {
  or {
    byte >= 0x30 && byte <= 0x39,
    byte >= 0x41 && byte <= 0x5a,
    byte >= 0x61 && byte <= 0x7a,
    byte == 0x2d,
    byte == 0x2e,
  }
}

pub fn host(h: Host) -> Bool {
  when h is {
    HostName(name) -> {
      let n = bytearray.length(name)
      n >= 1 && n <= max_host_name && bytearray.foldl(
        name,
        True,
        fn(byte, ok) { ok && host_name_byte(byte) },
      )
    }
    Ipv4(address) -> bytes_of(address, 4)
    Ipv6(address) -> bytes_of(address, 16)
  }
}

pub fn endpoint(e: Endpoint) -> Bool {
  host(e.host) && e.port >= 1 && e.port <= 65535
}

/// A node entry a node reads, with every endpoint well formed and no more
/// than it reads. The reader would skip a malformed endpoint; a validator
/// has no reason to let one be written.
pub fn node(n: NodeRegistration) -> Bool {
  and {
    bytes_of(n.node_id, 32),
    credential(n.operator),
    n.topics != [],
    list.all(n.topics, fn(t) { bytes_of(t, 32) }),
    list.length(n.endpoints) <= max_endpoints,
    list.all(n.endpoints, endpoint),
    unsigned(n.deposit),
    unsigned(n.registered_epoch),
    when n.state is {
      Active -> True
      Withdrawing { claimable_from } -> unsigned(claimable_from)
    },
    bytes_of(n.proof, 64),
  }
}

pub fn publisher_entry(e: PublisherEntry) -> Bool {
  unsigned(e.alg_id)
}

pub fn topic(t: TopicRegistration) -> Bool {
  and {
    bytes_of(t.topic_id, 32),
    credential(t.owner),
    when t.policy is {
      Open -> True
      Restricted { publishers } -> list.all(publishers, publisher_entry)
    },
    positive(t.retention),
    when t.state is {
      Live -> True
      Ending { ends_at } -> unsigned(ends_at)
    },
  }
}
