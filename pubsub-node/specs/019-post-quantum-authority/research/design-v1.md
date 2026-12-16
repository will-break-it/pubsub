# Post-quantum design v1 for pubsub

> **Provenance.** Kept verbatim as a record of how the design was reached (design v1, 2026-12-16, superseded). Paths under `/home/user/pubsub/` are this repository; `/tmp/pqx/repo` is a clone of [input-output-hk/cardano-pq-explorations](https://github.com/input-output-hk/cardano-pq-explorations) at commit 87cfed6; other `/tmp/` paths were working copies in the research environment. The current design is [`../design/DESIGN.md`](../design/DESIGN.md).

**Status**: Superseded by [`../design/DESIGN.md`](../design/DESIGN.md) (v2) · 2026-12-16

Version 1 makes pubsub's authority post-quantum with one scheme, SLH-DSA-SHA2-128s, and three datum changes. Nothing waits on Cardano, and every later step is additive.

What v1 ships:

1. **A post-quantum owner credential.** A topic can be owned by an SLH-DSA key instead of a Cardano key. The topic validator checks that key's signature on every spend, using a verifier that fits in a Plutus V3 transaction today. An attacker who breaks Ed25519 cannot touch such a topic.
2. **A quorum per restricted topic.** A message counts once k distinct listed publishers have published the same payload. This is how a 12-of-16 committee publishes without threshold signatures.
3. **A node identity commitment.** Each node registration commits to a future post-quantum identity key, so handshakes can move to it later without trusting Ed25519 at the worst moment.

What v1 leaves alone: the message format (Ed25519 v1 and SLH-DSA v2 messages stay as built), the link and session handshakes, and node operator credentials. Each has a planned extension with a named trigger.

## Principles

1. **Hash-only for authority.** Anything that decides who may publish or change a registry entry uses SLH-DSA. Lattice schemes may come later for speed or size, never as the only guard of authority.
2. **One signed statement, several enforcement points.** Each authorisation is a fixed byte string. Today the validator checks it; nodes can check the same bytes later, and so can native Cardano builtins.
3. **Agility through algorithm ids.** Every post-quantum key carries CIP-0206's `alg_id`. Adding a scheme means accepting a new id, not changing a layout.
4. **Additive extensions.** v1 fixes the datum shapes before any deployment exists. Every extension below either fills a field v1 already reserves or adds a new constructor alternative.
5. **Nothing for Ed25519-only deployments changes in behaviour.** A topic owned by a Cardano key works exactly as today.

## Signature schemes

v1 accepts two schemes for publishers and one for owners. The ids are CIP-0206's, except 0, which is this implementation's own for Ed25519.

| alg\_id | Scheme | Key / signature | Publishers | Owners | When |
| --- | --- | --- | --- | --- | --- |
| 0 | Ed25519 | 32 B / 64 B | Yes | Through a Cardano credential, as today | Built |
| 4 | SLH-DSA-SHA2-128s | 32 B / 7,856 B | Yes | Yes, through the new credential | Publishers built; owners in v1 |
| 1 to 3 | ML-DSA-44, -65, -87 | 1,312 to 2,592 B / 2,420 to 4,627 B | Not yet | Not yet | Extensions E2 and E3 |

SLH-DSA-SHA2-128s is the conservative choice in IOG's post-quantum research and the only standard scheme Plutus can verify today: 47% of a transaction's memory budget and 36% of its CPU on IOG's test vector, about 66% and 53% in the worst case ([hash-sigs-plutus](https://github.com/input-output-hk/cardano-pq-explorations/tree/main/experiments/hash-sigs-plutus)). ML-DSA-44 does not fit in Plutus without a builtin, so it waits.

## Post-quantum topic ownership

A topic's owner can be an SLH-DSA key, and then every spend of the topic entry needs that key's signature, checked by the topic validator. The topic output sits at a script address, so whoever breaks the Ed25519 key that pays fees still cannot spend it. That removes the attack where a broken owner key rewrites the publisher list.

### Datum

The `Credential` type gains a third alternative. It goes everywhere a credential already appears, so the parameter authority can use it unchanged.

```text
Credential = C0 [B28]                      ; verification key hash (as today)
           | C1 [B28]                      ; script hash (as today)
           | C2 [ alg_id: I, key: Bytes ]  ; post-quantum key; v1 accepts alg_id 4, 32-byte key
```

In v1 the node operator field refuses `C2`: the reader checks an operator's signature at registration, which only a Cardano key can give. Topic owners and the parameter authority accept it.

### Signed statement

The owner signs one statement per spend:

```text
statement = LP("pubsub/registry-auth/v1")
          ‖ deployment            ; 28-byte hash of the parameter script
          ‖ spent_input           ; transaction id (32 B) ‖ output index (2 B, big-endian)
          ‖ action                ; 1 B: the redeemer's constructor index
          ‖ blake2b_256(outputs)  ; the serialised continuing output; for Remove, all outputs
```

Binding the spent input makes every signature single-use and stops replays. Binding the whole continuing output (address, value and datum), not only the datum, stops a fee payer from moving the entry's ada while keeping its datum. The signature travels in the redeemer, so the datum carries only the 32-byte key:

```text
TopicRedeemer = C0 [ action, C0 [] | C1 [ signature: Bytes ] ]   ; signature required when owner is C2
```

### Validator

- If the owner is `C2`, every action (set policy, hand over, announce or move the end, remove) verifies the signature on the statement under the owner key, with IOG's SLH-DSA verifier in Aiken. No Cardano key signature is required; anyone may pay the fee.
- If the owner is `C0` or `C1`, nothing changes.
- Handing over from a Cardano key to a `C2` key is the migration path for existing topics, signed by the old owner as today.
- The validator is deployed as a reference script: the verifier is too large to include in every transaction.

Budget: the signature check takes 36 to 53% of a transaction's CPU and 47 to 66% of its memory, and the signature 7,856 B of the 16,384 B size limit. The registry rules must fit in the rest; measuring that is the first work package.

### Node

The node decodes `C2` owners and otherwise treats the entry as today: it relies on the validator for the owner's authority (reader rule T1). Checking the signature itself, from the redeemer, is extension E1. The statement format above is fixed now so that E1 needs no datum change. Creating a topic still runs no validator, so anyone can create a topic owned by any key, as today.

## Node identity commitment

Each node registration commits, once, to the hash of a post-quantum identity key. v1 only records it; extensions E4 and E6 use it to authorise node entry updates and to authenticate handshakes. Committing now matters because once Ed25519 is broken, the Ed25519-controlled registry can no longer be trusted to introduce new keys.

```text
NodeRegistration = C0 [ ...fields as today...
                      , pq_id: C0 [] | C1 [ alg_id: I, commitment: B32 ] ]

commitment = blake2b_256(0x01 ‖ alg_id as 2 bytes ‖ 0x01 ‖ public key)
           ; the CIP-0206 public key object, so a 1,312-byte ML-DSA key costs the same 32 bytes
```

- The validator keeps `pq_id` unchanged on every update (rule N2). The reader keeps the first value of a lineage and ignores any change.
- `C0 []` (no commitment) stays valid, so a node can register without one. It then cannot use the post-quantum handshake later without registering again.
- `pubsub-node key generate --scheme slh-dsa-sha2-128s` already makes the key. The node keeps it in its key directory and never uses it in v1.

## Committee quorum topics

A restricted topic states how many distinct listed publishers must publish the same payload before it counts. Each committee member signs with its own SLH-DSA key, so no threshold signature scheme is needed and every signer is visible.

```text
TopicRegistration policy = C0 []                                             ; open
                         | C1 [ List<PublisherEntry>, quorum: I ]            ; restricted; 1 <= quorum <= list length
```

- **On the wire nothing changes.** Every member publishes on its own stream; nodes relay each message as today.
- **The node's local subscription applies the quorum.** For a topic with quorum k above 1, it hands the application a payload once k distinct listed keys have published byte-identical payloads within the retention window, together with the keys that signed. With quorum 1 it behaves as today.
- `quorum` is part of the snapshot digest, so every node agrees on k.

### Worked example: a 12-of-16 committee

| Setting | Value |
| --- | --- |
| Publishers | 16 entries, alg\_id 4, one SLH-DSA key per committee operator |
| Quorum | 12 |
| Owner | `C2` with one SLH-DSA governance key, kept offline. Its seed is split 12-of-16 among the operators with Shamir secret sharing, which is information-theoretic and so quantum-safe; it is rebuilt only to sign rare policy changes |
| Retention | 2 epochs |
| Payload | Byte-identical across members: a CBOR array of a domain tag such as `committee/announce/v1`, an announcement id and the body |
| Cost per announcement | 12 × 7,856 B of signatures, about 94 kB; about 0.2 s of signing per member, in parallel |

A settlement receipt, an exit-window notice or a successor-key announcement then counts once 12 operators have published it. The same SLH-DSA operator keys can later approve spends of a post-quantum committee vault on Cardano (extension E5), so each operator keeps one post-quantum key for both.

## Operating rules

- **Cardano key hygiene.** Owners, operators and authorities that still use Cardano keys use a fresh key hash for each handover, never reuse it, and pay fees from separate keys. A key that has never signed stays hidden behind its hash.
- **Parameter authority.** Testnet: a 2-of-3 Cardano multisig held by the team. Mainnet: none (immutable parameters), or a `C2` SLH-DSA key kept offline with its seed shared out as above. A post-quantum multisig authority waits for extension E5.
- **Emergency topic.** Each deployment registers one restricted emergency topic at launch: owner `C2`, publishers the pre-committed SLH-DSA keys of the parties who may name a checkpoint, with a quorum. If Cardano itself can no longer be trusted, the checkpoint for frozen-snapshot mode is announced there. It is also a fit for the hash-based emergency keys in IOG's migration roadmap.
- **Publisher keys.** Topics that carry alerts or governance list SLH-DSA publishers now, so their keys are on record well before any break.

## Planned extensions

Each extension fills a field v1 reserves or adds a constructor alternative; none changes a v1 layout.

| Id | Extension | Trigger |
| --- | --- | --- |
| E1 | Nodes verify the owner's signature themselves, from the redeemer, as a check that does not rely on the ledger | Before mainnet, once the indexer path for redeemers is confirmed |
| E2 | ML-DSA-44 and -87 publisher keys (alg\_id 1 and 3) for high-rate or size-sensitive publishers | A publisher asks; checked by nodes only, no Plutus need |
| E3 | ML-DSA owner keys | Post-quantum Plutus builtins (IOG roadmap: March 2028 to January 2029) |
| E4 | Node entries owned by their `pq_id` key, so endpoint and topic changes need a post-quantum signature | The registry creation guard exists |
| E5 | k-of-n post-quantum owners and authorities: an approval output collects one or two SLH-DSA approvals per transaction and releases the change at k | A committee needs on-chain k-of-n ownership |
| E6 | Session version 2: X25519 + ML-KEM-768 key agreement, Ed25519 + SLH-DSA identity from `pq_id`, the initiator signs first | A quantum computer is near, or X25519 weakens |
| E7 | A quorum certificate message, so relaying nodes refuse partial quorums | Applications cannot be trusted to apply the quorum |
| E8 | A smaller standard SLH-DSA set (NIST SP 800-230, about 3.9 kB) | The standard is final and CIP-0206 gives it an id |
| E9 | Native post-quantum Cardano credentials as owners and operators | Cardano's minimum post-quantum mode (IOG roadmap: Q4 2027) |

## Work packages to ship v1

1. **Budget spike.** Build the topic validator's `C2` path on IOG's Aiken SLH-DSA verifier and measure a full set-policy transaction with a 16-publisher list. This decides whether v1 holds as designed.
2. **Specification.** Update `contract-requirements.md` and the CIP feedback: `Credential` C2, the statement, the redeemer, `quorum`, `pq_id`.
3. **Validators.** Topic registry with the `C2` path, node registry keeping `pq_id`, parameter authority accepting `C2`, all as reference scripts.
4. **Node reader.** Decode the new fields, add them to the snapshot digest under a new digest version, refuse `C2` operators.
5. **Local quorum.** Quorum handling in the node's local subscription, with tests for duplicates, mismatched payloads and expiry.
6. **Tooling.** A command that builds and signs the statement for an owner update; the devnet writes `C2` owners and quorum topics.
7. **Devnet scenarios.** A post-quantum-owned topic updated end to end, and a committee-shaped 12-of-16 topic.
8. **Operating guide.** Key hygiene, the emergency topic and seed sharing for offline owner keys.
