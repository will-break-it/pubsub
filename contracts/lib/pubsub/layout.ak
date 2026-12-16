//// What section 2 of the contract requirements asks of a datum beyond its
//// shape: byte lengths, integer ranges and the stated values. A datum that
//// decodes into a type of `types` and passes the check here is one the
//// reference implementation reads (C1).

use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Credential, Script, VerificationKey}
use aiken/crypto.{blake2b_224}
use pubsub/types.{
  Active, Authorised, Authority, Beacon, Change, Deterministic, Ending, Endpoint,
  Host, HostName, Immutable, Ipv4, Ipv6, KeyAuthority, LedgerEpochNonce, Live,
  NoChange, NoCosigner, NoPqKey, NoProposal, NoRoot, NodeRegistration, Open,
  Parameters, PqAuthority, PqKey, PqRoot, Proposed, PublicationPolicy,
  PublisherEntry, Restricted, Root, ScriptAuthority, SomeCosigner, SomePqKey,
  TopicRegistration, Withdrawing,
}

/// pubsub's algorithm ids (DESIGN, "Signature scheme and algorithm ids"):
/// 0 is Ed25519, 4 is CIP-0206's SLH-DSA-SHA2-128s.
pub const alg_ed25519 = 0

pub const alg_slh_dsa_sha2_128s = 4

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
    root(n.pq_root),
    unsigned(n.seq),
  }
}

/// A post-quantum authority or root key: SLH-DSA-SHA2-128s, 32 bytes.
pub fn pq_key(k: PqKey) -> Bool {
  k.alg_id == alg_slh_dsa_sha2_128s && bytes_of(k.key, 32)
}

pub fn root(r: PqRoot) -> Bool {
  when r is {
    NoRoot -> True
    Root { root: k, verifier } -> pq_key(k) && bytes_of(verifier, 28)
  }
}

pub fn authority(a: Authority) -> Bool {
  when a is {
    KeyAuthority { key_hash } -> bytes_of(key_hash, 28)
    ScriptAuthority { script_hash } -> bytes_of(script_hash, 28)
    PqAuthority { signing, recovery, cosigner, verifier } -> and {
        pq_key(signing),
        when recovery is {
          NoPqKey -> True
          SomePqKey { pq_key: k } -> pq_key(k)
        },
        when cosigner is {
          NoCosigner -> True
          SomeCosigner { cosigner: hash } -> bytes_of(hash, 28)
        },
        bytes_of(verifier, 28),
      }
  }
}

/// An entry a node reads: Ed25519 and SLH-DSA keys are 32 bytes; another
/// scheme's key is kept for later, and a node skips it until it knows it.
pub fn publisher_entry(e: PublisherEntry) -> Bool {
  unsigned(e.alg_id) && if e.alg_id == alg_ed25519 || e.alg_id == alg_slh_dsa_sha2_128s {
    bytes_of(e.key, 32)
  } else {
    bytearray.length(e.key) > 0
  }
}

/// A publication policy every node reads alike, under `authority`:
///
/// - the list is strictly ascending by key, so no key is listed twice,
///   under one scheme or two (T7, checked in one pass);
/// - the quorum is at least 1; above 1, every entry is SLH-DSA and the
///   quorum is at most the list's length (DESIGN, "Quorum topics");
/// - a key authority is not the hash of a listed Ed25519 key (T4).
pub fn policy(p: PublicationPolicy, a: Authority) -> Bool {
  when p is {
    Open -> True
    Restricted { publishers, quorum } -> and {
        positive(quorum),
        ascending(publishers),
        list.all(publishers, publisher_entry),
        quorum == 1 || and {
          quorum <= list.length(publishers),
          list.all(
            publishers,
            fn(e) { e.alg_id == alg_slh_dsa_sha2_128s },
          ),
        },
        when a is {
          KeyAuthority { key_hash } ->
            !list.any(
              publishers,
              fn(e) { e.alg_id == alg_ed25519 && blake2b_224(e.key) == key_hash },
            )
          _ -> True
        },
      }
  }
}

fn ascending(entries: List<PublisherEntry>) -> Bool {
  when entries is {
    [a, b, ..rest] ->
      bytearray.compare(a.key, b.key) == Less && ascending([b, ..rest])
    _ -> True
  }
}

/// A topic entry a node reads, with a policy it reads alike.
pub fn topic(t: TopicRegistration) -> Bool {
  and {
    bytes_of(t.topic_id, 32),
    authority(t.authority),
    policy(t.policy, t.authority),
    positive(t.retention),
    when t.state is {
      Live -> True
      Ending { ends_at } -> unsigned(ends_at)
    },
    when t.pending is {
      NoProposal -> True
      Proposed { to, expires } -> authority(to) && unsigned(expires)
    },
    unsigned(t.seq),
  }
}
