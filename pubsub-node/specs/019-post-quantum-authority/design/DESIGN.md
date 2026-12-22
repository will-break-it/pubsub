# Post-quantum design v2 for pubsub

**Status**: Proposed · **Date**: 2026-12-16 · **Feature**: 019-post-quantum-authority

v2 keeps SLH-DSA-SHA2-128s as the only scheme that decides authority, and builds around it a signed authority log that every node verifies. The chain becomes the bulletin board and the first guard, not the source of truth. It replaces [v1](../research/design-v1.md) after an [adversarial review](../research/design-v1-review.md), which found the primitive right and the construction wrong.

The base design in five parts:

1. **Signed authority events.** Each topic and node entry carries a sequence number. Every change is an event signed with SLH-DSA over protocol fields (topic, sequence, previous and next state, expiry), not over ledger bytes, so nodes, validators and frozen nodes can all check the same bytes.
2. **Nodes verify, normatively.** Every node verifies every event from the transaction it already fetches and refuses a state whose sequence goes backwards. A lying indexer or forged history can then delay an update but not forge one.
3. **The registry holds no cryptography.** A separate verifier script, named in each entry, checks the signature on chain. A new scheme or a verifier fix is a new verifier the owner moves to with one event, not a new deployment.
4. **Every authority has a way back.** A cold recovery key can replace the authority, and an optional classical co-signer (for example a committee's existing 12-of-16 FROST key) covers the years before the post-quantum code is audited.
5. **Quorum topics with explicit rules.** k distinct SLH-DSA members, counted against one policy version, reported through a quorum event with a certificate that cites messages by reference.

What changed from v1: the statement, where verification happens, the owner type, node entries (now guarded from the first deployment instead of only committed), the quorum rules, and the Shamir-held owner key (replaced as the default). The primitive, the per-member streams and the quorum field stay.

## Principles

1. **Hash-only for authority.** Only SLH-DSA decides who may publish or change an entry. Lattice schemes may join later, never as the only guard.
2. **Nodes are the enforcement point that matters.** Nodes act on what they read, and they read through an indexer. The validator is a first guard that keeps the chain clean; the node's own check is what makes the guarantee hold.
3. **Sign protocol events, not ledger bytes.** A signature covers fields pubsub defines, so it is checkable on chain, in a node, in a message and from a file.
4. **Agility by swapping verifiers, not registries.** Registry validators never change for a new scheme; a deployment is a long-lived thing.
5. **Every authority key has a way back.** Recovery keys, two-step hand-over, expiry on every event.
6. **Every preimage a pubsub key signs starts with `LP(tag)`.** One key can then serve several roles without its signatures being confused.
7. **Say what is not protected.** The threat model below is part of the design.

## Threat model

The attacker can recover Ed25519, X25519, ECDSA and VRF keys, and, without any quantum computer, may control the indexer a node reads.

| Target | What the attacker gets under v2 |
| --- | --- |
| A topic or node entry with a post-quantum authority | Nothing it can forge. A lying indexer or forged history can withhold or delay an event; nodes refuse rollbacks below their high-water mark and raise an alarm |
| A topic's creation | Nothing: the identifier binds the authority, and the inception event is signed |
| A node entry without a post-quantum root | Everything a broken operator key gives today: endpoints, topics, retirement, deposit. Deployments for alert topics should require the root |
| Link and session handshakes | Impersonation and eclipse of chosen nodes until session version 2 ships, so messages can be suppressed. Quorum heartbeats turn suppression into a visible outage |
| Ed25519 publishers | Forged messages. Quorum topics therefore count only SLH-DSA members |
| Fee payer and collateral | Denial of service by racing inputs. The ledger requires classical collateral, and an emergency may close the chain to such transactions; frozen-mode events cover that window |
| Parameter output and beacon | Epoch-length griefing if the parameter authority is classical; a biased ledger nonce. Mainnet should use immutable parameters; the beacon is a stated residual risk |

Not protected by v2: message confidentiality (pubsub has none), availability against an attacker who controls the indexer, and anything that depends on Cardano consensus staying classical.

## Signature scheme and algorithm ids

Authority uses SLH-DSA-SHA2-128s in pure mode with an empty context string, signed with the hedged (randomised) variant. Pure mode and an empty context are what CIP-0206 builtins accept, so a later builtin can check the same bytes; hedged signing resists side channels and lets the signing tool re-sign when one signature costs more on chain than the target.

| Decision | Value |
| --- | --- |
| Authority, recovery and node root keys | SLH-DSA-SHA2-128s, pure, empty context, hedged |
| Publisher keys | Ed25519 or SLH-DSA-SHA2-128s, as built; quorum topics count SLH-DSA only |
| Every node verifies SLH-DSA | Yes: SLH-DSA moves into the default build. Node-side checks and a consistent quorum need it |
| Second implementation | Every authority signature is verified with a second implementation (for example OpenSSL 3.5) before it is submitted |
| Algorithm ids | pubsub's own registry: 0 Ed25519, 4 SLH-DSA-SHA2-128s, 1 to 3 reserved for ML-DSA, with a table mapping each to its CIP-0206 identifier. CIP-0206 is Proposed, reserves 0 and has no ids for smaller SLH-DSA sets, so pubsub does not depend on its numbering |
| Key encoding | Raw key bytes in datums, the CIP-0206 object form only where a builtin is called |

On chain, one SLH-DSA verification costs about 50% of mainnet's 16.5 million memory units and 36% of its CPU, measured by IOG against its own test vector and re-based to the current limit. The signature is 8,104 bytes as a redeemer, of a 16,384-byte transaction. So exactly one authority signature fits per transaction; designs below never need two.

## Topic authority

A topic can have a post-quantum authority: a signing key, an optional recovery key, an optional classical co-signer and the verifier script that checks its events on chain. Every change to the topic is a numbered event signed by that authority.

### Datum

The authority is its own type, not a new `Credential` alternative, so operator fields and other credential uses stay as they are.

```text
PqKey     = C0 [ alg_id: I, key: Bytes ]          ; v2: alg_id 4, 32 bytes

Authority = C0 [B28]                              ; Cardano key hash, as today
          | C1 [B28]                              ; script hash; the script must run in the transaction
          | C2 [ signing:  PqKey                  ; signs policy events
               , recovery: C0 [] | C1 [PqKey]     ; if present, only it may replace the authority
               , cosigner: C0 [] | C1 [B28]       ; a Cardano key hash that must also sign the transaction
               , verifier: B28 ]                  ; the script that checks events on chain

TopicRegistration = C0 [ topic_id, authority, policy, retention, state
                       , pending: C0 [] | C1 [ Authority, expires: I ]   ; a hand-over awaiting acceptance
                       , seq: I ]
```

The policy list is strictly ascending by key bytes, so the "key listed once" rule is a linear check.

### Identifier and inception

A topic with a post-quantum authority gets a version 2 identifier that binds the authority:

```text
topic_id = blake2b_256( LP("pubsub/topic/v2") ‖ txid ‖ uint32be(index)
                      ‖ blake2b_256(serialiseData(authority)) )
```

The creating transaction carries an inception event (sequence 0) signed by the signing key, in transaction metadata, because no script runs at creation. A post-quantum topic without a valid inception event is no entry. Anyone holding the identifier can then verify the whole chain of authority from its origin, and nobody can create a topic in someone else's name.

### Event

```text
event = LP("pubsub/topic-event/v1")
      ‖ deployment       ; 28-byte hash of the parameter script
      ‖ topic_id         ; 32 bytes
      ‖ be64(seq)        ; sequence number of the state being created; 0 at creation
      ‖ kind             ; 1 byte: 0 create, 1 set policy, 2 announce or move the end, 3 remove,
                         ;         4 propose hand-over, 5 accept hand-over, 6 recover
      ‖ be64(not_after)  ; latest allowed upper validity bound, POSIX milliseconds; 0 at creation
      ‖ prev             ; blake2b_256(serialiseData(current datum)); zeros at creation
      ‖ next             ; blake2b_256(serialiseData(next datum)); for remove, of the refund address
```

Only datums are hashed, in the one encoding Plutus's `serialiseData` defines. Kinds 1 to 3 are signed by the signing key. Kinds 4 and 6 are signed by the recovery key when there is one, otherwise by the signing key. Kind 5 is signed by the new signing key, which proves it works before it takes over; a proposal expires unaccepted at `expires`. Kind 6 replaces the authority at once and is the answer to a leaked signing key.

### Who checks what

| Check | Node (normative) | Registry validator (no cryptography) | Verifier script (one per scheme, shared) |
| --- | --- | --- | --- |
| Creation | Version 2 identifier matches; inception event verifies | None: no script runs | None |
| Update | Event verifies under the current authority; `seq` is the last plus one; `prev` matches the state it holds | Exactly one registry input and at most one registry output in the transaction (none on remove); same address including staking part; lovelace not reduced; no other tokens or reference script; `topic_id` and `retention` unchanged; `seq` plus one; policy rules; upper validity bound at or before `not_after`; co-signer among required signers; the named verifier ran | Finds the single registry input and output, rebuilds the event, picks the key by kind, verifies the signature in its own redeemer |
| A spend the ledger accepted without a valid event | Keeps the last authorised state and raises an alarm; a later registry output carrying a valid next event in metadata re-anchors the topic | Not applicable | Not applicable |
| Rollback | Refuses a state whose `seq` is below its persisted high-water mark | Not applicable | Not applicable |
| Chain unreadable (frozen mode) | Accepts the same event from a message or a file, on the same rule | Not applicable | Not applicable |

The verifier runs through the withdraw-zero pattern: it is a registered script stake credential, and the transaction withdraws zero from it, which makes the ledger run it. It is parameterised by the registry's script hash, so it can only speak for registry entries, and with exactly one registry input per transaction there is no ambiguity about which entry it checked. A new scheme or a fixed verifier is a new script; the authority moves to it with one recover or hand-over event, and the registry and every `topic_id` stay.

Nodes read the signature from the verifier's redeemer and the inception event from metadata, both in the transaction body they already fetch. A node needs a `serialiseData`-compatible encoder for datums: the node's own encoder writes definite-length lists, while `serialiseData` writes indefinite ones.

## Node entries

A node registration can name a post-quantum root key, proven at registration and required for every later change to the entry. This closes the path where a broken operator key re-points endpoints, retires the entry, claims the deposit or re-registers the node under another root.

```text
NodeRegistration = C0 [ ...fields as today...
                      , pq_root: C0 [] | C1 [ PqKey, recovery: C0 [] | C1 [ PqKey ], verifier: B28 ]
                      , seq: I ]

registration preimage v2 = LP("pubsub/register/v2") ‖ LP(deployment) ‖ LP(node_id)
                         ‖ LP(operator) ‖ LP(pq_root key, empty if none)
```

- **Proof of possession.** The node key signs the v2 preimage as today (the `proof` field). The root key signs the same preimage too; that signature travels in metadata and the node checks it, since no script runs at registration.
- **Guarded changes.** With a root present, update, retirement and claim each need a `pubsub/node-event/v1` event signed by the root, in the same shape as topic events, checked by the verifier and by every node. The operator's signature is still required beside it.
- **Root is sticky.** Nodes remember `node_id → pq_root` across lineages and refuse a re-registration of a known node id under a different root.
- **Root stays offline.** It certifies a hot session key once per epoch when session version 2 arrives, so no root key lives on the node.
- A deployment profile can require a root for every node. Alert and governance deployments should.

## Quorum topics

A restricted topic with `quorum` k above 1 accepts a payload once k distinct SLH-DSA members have published it. Members publish on their own streams as today; the rules below make "k of n" mean one thing on every node.

```text
policy = C0 []                                              ; open
       | C1 [ List<PublisherEntry>, quorum: I ]             ; restricted, list ascending by key bytes

quorum payload = CBOR [ tag, committee_seq: uint, prev: bytes .size 32, body ]
```

1. **One policy version.** Signatures count only against the list of one topic `seq`. A policy change discards partial counts, and results name the version they were counted under. Otherwise a quorum could be assembled from the union of old and new members.
2. **Hash-based members only.** For k above 1 the validator counts distinct SLH-DSA entries; an Ed25519 entry is a vote the attacker can forge.
3. **Two-step rotation.** Replacing more than n − k members at once leaves fewer than k usable keys until the next snapshot, so the tool adds first, waits one epoch, then removes.
4. **Deliver on arrival, report the quorum.** Every verified message is still delivered on arrival, as the CIP requires. When k members have published byte-identical payloads, the node also emits a `QuorumReached` event with the payload hash, the policy version, the signer keys and the k message identifiers.
5. **Certificate by reference.** The quorum certificate is the list of k message identifiers, and nodes serve messages by identifier, so anyone (a wallet, a verifier on another chain) can fetch and check the k signatures. Twelve signatures (94 kB) do not fit one message, whose payload is limited to 65,536 bytes.
6. **Equivocation.** Each payload carries a committee sequence number and the hash of the previous payload. A member that signs two different payloads at one committee sequence counts for neither.
7. **Fail closed on silence.** Committees whose announcements protect funds publish a quorum heartbeat each epoch, and consumers treat a missing heartbeat as an alarm. Suppressing an announcement then causes a visible outage, not a silent loss.

For 12 of 16, two conflicting payloads can both reach quorum only if at least 8 members sign both, so safety holds against up to 7 compromised members and liveness survives up to 4 absent ones.

### Committee profile (example: 12 of 16)

| Setting | Value |
| --- | --- |
| Members | 16 SLH-DSA publisher keys, one per operator, quorum 12 |
| Authority signing key | SLH-DSA, held by the committee's operations under ceremony rules |
| Recovery key | SLH-DSA, cold, used only to replace the authority |
| Co-signer | The committee's existing 12-of-16 FROST Ed25519 key, as a required transaction signer, until classical keys retire |
| Heartbeat | One quorum heartbeat per epoch |
| Successor or retirement of a key | A quorum message, plus an authority event on chain so any chain reader finds it |
| Cost per announcement | 16 messages of about 8 kB of signature each, plus the payload 16 times: about 126 kB before payload |

With the co-signer, a leaked SLH-DSA signing key is useless while Ed25519 stands, and twelve operators are still needed, as with FROST today. Shamir-shared keys are acceptable only for the cold recovery key, under the ceremony rules.

## Operating rules

- **Ceremonies.** Authority and recovery keys are generated offline. Shares of a recovery key, if shared at all, travel physically with published hash commitments and are combined on a single-use air-gapped machine. Every signature is checked by a second implementation and its on-chain cost evaluated before submission.
- **Parameter authority.** Mainnet uses immutable parameters, or a post-quantum authority with a recovery key. A classical authority could shrink the epoch length and stall every topic.
- **Emergency committee.** The keys and quorum of the parties who may name a frozen-mode checkpoint are pinned in node configuration or the release, not only in the registry. The checkpoint message carries deployment, epoch, snapshot digest and a sequence number, and is accepted from any channel, a file included, by its quorum certificate. Revisit once IOG's emergency plan (due March 2027) exists.
- **Classical keys.** Fee payer and collateral stay Cardano keys; that dependency is stated, not hidden. Classical co-signers are dropped by a recover event before Cardano retires classical authorisation (IOG roadmap: December 2029).
- **Cardano key hygiene.** Entries that still use a Cardano key use a fresh key hash per hand-over and pay fees from separate keys.

## Extensions

Thanks to the verifier hook, each extension is a new verifier script or a node-side change, not a new deployment.

| Extension | Trigger |
| --- | --- |
| Smaller SLH-DSA set (NIST SP 800-230, about 3.9 kB, an estimated 7 to 9% of memory) for authority, recovery and root keys | The standard is final with test vectors and a second implementation; start measuring now |
| k-of-n post-quantum authority: one approval per transaction collected in the entry, released at k; nodes verify all k natively | A committee needs on-chain k-of-n authority without a classical co-signer |
| Session version 2: X25519 + ML-KEM key agreement, identity from a root-certified session key, initiator signs first | Target: ready by Cardano's minimum post-quantum mode, Q4 2027 |
| ML-DSA-65 or -87 publishers | A publisher needs smaller or faster signatures; quorum topics only if every node verifies them |
| Builtin-backed verifier | Cardano's post-quantum builtins, planned for March 2028 to January 2029 |
| ML-DSA beside a hash-based key in an authority | The same builtins |
| Native post-quantum Cardano credentials as co-signers, fee payers and script owners | Cardano supports them; v2 already accepts script-hash authorities |

## Work packages

1. **Budget spike, with pass and fail criteria.** Registry validator and verifier on a ledger emulator at protocol version 11, then a public testnet, against 16.5 million memory units and 10 billion CPU steps, with a signature at the 95th percentile of hash-chain work, sweeping the publisher list at 16, 32 and 64 entries and including the withdraw-zero overhead. Fallback if it fails: the FD24 B-10 set (about 26% of memory).
2. **Specification.** Authority type, events, version 2 identifier and registration preimage, normative node rules, quorum rules, algorithm id table, and the threat model's non-protections, in `contract-requirements.md` and the CIP feedback.
3. **Validators.** Registry validators without cryptography, with the MUST rules above; the SLH-DSA verifier script built on IOG's Aiken verifier; script-hash authorities supported.
4. **Node.** SLH-DSA in the default build; a `serialiseData`-compatible encoder; parsing redeemers and metadata from transactions; event verification; persisted high-water marks; alarms; snapshot digest covering authority and `seq`.
5. **Quorum.** `QuorumReached` events, certificates by reference with retrieval by message identifier, the rules above, heartbeats.
6. **Tooling.** Event builder and signer (hedged), second-implementation check, cost check before submission, two-step hand-over, recovery.
7. **Tests.** On the emulator: a hostile wrapper transaction around a valid signature, an expired event, a second registry output. In the node: a lying indexer, a rollback below the high-water mark, a rotation during a count, a frozen-mode event from a file. The devnet has no ledger, so validator cases need the emulator.
8. **Operating guide.** Ceremonies, heartbeats, emergency committee configuration, the date classical co-signers are dropped.
9. **Review.** Use IOG's reviewed script release once it exists (planned from January 2027) or commission a review of the verifier; differential tests against NIST's ACVP vectors.

## Open questions

1. Can a committee's FROST key co-sign Cardano transactions for the topic authority, and is a classical co-signer acceptable to committee publishers until it is dropped?
2. Will the CIP accept node-side signature verification, the version 2 identifier and the event log as normative rules?
3. Does anything on chain need to read the registry, for example a committee's vault reading the committee? That decides how much the validator must enforce beyond a first guard.
4. May an authority consist of publisher keys, given the CIP's rule that the owner is not a publisher?
5. What do consumers of a committee announcement do on silence, and what can verifiers on other chains check?
6. Does Koios return redeemers, witnesses and metadata for every transaction the reader needs? The Koios path has not been checked against a live instance.
7. Should a topic's identifier and authority log be portable to a new deployment?
8. Has the second step of the memory limit increase (16.5 to 17.5 million) been resubmitted?
