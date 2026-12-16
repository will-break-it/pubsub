//// Rules on datum contents shared by the creation guards and the spending
//// validators: what a node can read (contract-requirements, section 2)
//// and the publication-policy rules (T4, T7, quorum topics).

use aiken/builtin.{blake2b_224, less_than_bytearray, length_of_bytearray}
use aiken/collection/list
use cardano/address.{Credential, Script, VerificationKey}
use cardano/assets.{PolicyId, Value}
use cardano/transaction.{NoDatum, Output}
use pubsub/types.{
  Authority, KeyAuthority, NoCosigner,
  NoPqKey, NoRoot, NodeRegistration, Open, PqAuthority, PqKey, PqRoot,
  PublicationPolicy, PublisherEntry, Restricted, Root, ScriptAuthority,
  SomeCosigner, SomePqKey,
}

/// pubsub's algorithm ids (DESIGN, "Signature scheme and algorithm ids").
pub const alg_ed25519 = 0

pub const alg_slh_dsa_sha2_128s = 4

/// The largest integer a node reads: 2^64 − 1.
const max_u64 = 18446744073709551615

pub fn is_u64(n: Int) -> Bool {
  n >= 0 && n <= max_u64
}

pub fn has_length(bytes: ByteArray, n: Int) -> Bool {
  length_of_bytearray(bytes) == n
}

// ---------------------------------------------------------------------
// Keys and authorities

/// An authority key: SLH-DSA-SHA2-128s, 32 bytes.
pub fn pq_key_ok(key: PqKey) -> Bool {
  key.alg_id == alg_slh_dsa_sha2_128s && has_length(key.key, 32)
}

pub fn credential_ok(credential: Credential) -> Bool {
  when credential is {
    VerificationKey(hash) -> has_length(hash, 28)
    Script(hash) -> has_length(hash, 28)
  }
}

pub fn authority_ok(authority: Authority) -> Bool {
  when authority is {
    KeyAuthority { key_hash: hash } -> has_length(hash, 28)
    ScriptAuthority { script_hash: hash } -> has_length(hash, 28)
    PqAuthority { signing, recovery, cosigner, verifier } -> and {
        pq_key_ok(signing),
        when recovery is {
          NoPqKey -> True
          SomePqKey { pq_key: key } -> pq_key_ok(key)
        },
        when cosigner is {
          NoCosigner -> True
          SomeCosigner { cosigner: hash } -> has_length(hash, 28)
        },
        has_length(verifier, 28),
      }
  }
}

pub fn root_ok(root: PqRoot) -> Bool {
  when root is {
    NoRoot -> True
    Root { root, verifier } -> pq_key_ok(root) && has_length(verifier, 28)
  }
}

// ---------------------------------------------------------------------
// Publication policy

/// A policy every node reads the same way:
///
/// - the list is strictly ascending by key bytes (T7 as a linear check);
/// - Ed25519 and SLH-DSA keys are 32 bytes; other ids are kept for later
///   schemes, which nodes skip until they know them;
/// - the quorum is at least 1; above 1 every entry is SLH-DSA and the
///   quorum is at most the list's length (DESIGN, "Quorum topics", rule 2);
/// - a key authority is not the hash of a listed Ed25519 key (T4).
pub fn policy_ok(policy: PublicationPolicy, authority: Authority) -> Bool {
  when policy is {
    Open -> True
    Restricted { publishers, quorum } -> and {
        is_u64(quorum),
        quorum >= 1,
        ascending(publishers),
        list.all(publishers, entry_ok),
        if quorum > 1 {
          and {
            quorum <= list.length(publishers),
            list.all(
              publishers,
              fn(entry) { entry.alg_id == alg_slh_dsa_sha2_128s },
            ),
          }
        } else {
          True
        },
        when authority is {
          KeyAuthority { key_hash: owner } ->
            !list.any(
              publishers,
              fn(entry) {
                entry.alg_id == alg_ed25519 && blake2b_224(entry.key) == owner
              },
            )
          _ -> True
        },
      }
  }
}

fn entry_ok(entry: PublisherEntry) -> Bool {
  and {
    is_u64(entry.alg_id),
    if entry.alg_id == alg_ed25519 || entry.alg_id == alg_slh_dsa_sha2_128s {
      has_length(entry.key, 32)
    } else {
      length_of_bytearray(entry.key) > 0
    },
  }
}

fn ascending(entries: List<PublisherEntry>) -> Bool {
  when entries is {
    [a, b, ..rest] -> less_than_bytearray(a.key, b.key) && ascending([b, ..rest])
    _ -> True
  }
}

// ---------------------------------------------------------------------
// Node entries

/// A node entry the node reads (contract-requirements, section 2), apart
/// from the endpoints, of which the node drops what it cannot read.
pub fn node_ok(n: NodeRegistration) -> Bool {
  and {
    has_length(n.node_id, 32),
    credential_ok(n.operator),
    n.topics != [],
    list.all(n.topics, fn(topic) { has_length(topic, 32) }),
    is_u64(n.deposit),
    is_u64(n.registered_epoch),
    has_length(n.proof, 64),
    root_ok(n.pq_root),
    is_u64(n.seq),
  }
}

// ---------------------------------------------------------------------
// Outputs

/// Whether a value holds lovelace and exactly one token, `policy.name`.
pub fn only_token(value: Value, policy: PolicyId, name: ByteArray) -> Bool {
  assets.flatten(assets.without_lovelace(value)) == [(policy, name, 1)]
}

/// Whether `next` continues `previous` as an entry: the same address with
/// its staking part, no less lovelace, the entry's token and nothing else,
/// no reference script (FR-005).
pub fn continues(
  previous: Output,
  next: Output,
  policy: PolicyId,
  name: ByteArray,
) -> Bool {
  and {
    next.address == previous.address,
    assets.lovelace_of(next.value) >= assets.lovelace_of(previous.value),
    only_token(next.value, policy, name),
    next.reference_script == None,
  }
}

/// Whether an entry's first output holds its token and nothing else, and
/// no reference script.
pub fn fresh(output: Output, policy: PolicyId, name: ByteArray) -> Bool {
  and {
    only_token(output.value, policy, name),
    output.reference_script == None,
    output.datum != NoDatum,
  }
}
