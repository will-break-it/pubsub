# Adversarial review: "Post-quantum design v1 for pubsub"

> **Provenance.** Kept verbatim as a record of how the design was reached (adversarial review of v1, 2026-12-16). Paths under `/home/user/pubsub/` are this repository; `/tmp/pqx/repo` is a clone of [input-output-hk/cardano-pq-explorations](https://github.com/input-output-hk/cardano-pq-explorations) at commit 87cfed6; other `/tmp/` paths were working copies in the research environment. The current design is [`../design/DESIGN.md`](../design/DESIGN.md).

Reviewed 16 December 2026. Subject: `/tmp/pqdesign/design-v1.md` (156 lines).

**How to read the evidence.** `D:n` is a line of the design. Other short names:

| Short name | File |
| --- | --- |
| `CR` | `/home/user/pubsub/pubsub-node/docs/contract-requirements.md` |
| `CIP` | `/home/user/pubsub/docs/cip/README.md` |
| `ADR nnnn` | `/home/user/pubsub/pubsub-node/docs/decisions/nnnn-*.md` |
| `PQF` | `/home/user/pubsub/pubsub-node/specs/018-cip-reference-node/design/post-quantum-frozen.md` |
| `SRC/…` | `/home/user/pubsub/pubsub-node/src/…` |
| `HS`, `OFF` | IOG repo `/tmp/pqx/repo` (commit 87cfed6, 11 Dec 2026): `experiments/hash-sigs-plutus/README.md` and `…/offchain/README.md` |
| `PS` | IOG repo, `experiments/pq-sphincs/README.md` |
| `D1.1` | IOG repo, `reports/source/d1.1-pq-primitives/report.md` |
| `D3.1/nn` | IOG repo, `reports/source/d3.1-cardano-pq-roadmap/sections/nn-*.tex` |
| `WEB/…` | Primary sources downloaded today to `/tmp/pqreview/web/` (list at the end) |

**What was and was not checked.** I read the design, the research note, the IOG reports and experiment
notes, the pubsub contract requirements, CIP draft, ADRs and reader source, and I opened the primary
sources listed at the end. I ran no validator, emulator or node: every Plutus cost below is IOG's
measurement re-based to the mainnet limit, or an estimate and marked as one. Koios itself could not be
queried from this environment (host blocked), so the mainnet memory limit rests on IOG's recorded Koios
reading and a governance explorer, not on my own query.

---

## (a) Verdict

1. v1 picks the right primitive (FIPS 205 SLH-DSA, hash-only for authority) but should not ship as specified.
2. Its headline claim (D:9) holds only inside the ledger: nodes read the registry through an indexer, never see a validator run, and so get no post-quantum guarantee until they verify the owner's signature themselves, which v1 defers (E1).
3. The signed statement is bound to one UTxO and to Plutus V3's bytes for a transaction output; that makes the second check costly, rules out in-band and frozen-mode use, and has no expiry or sequence number.
4. "Additive extensions" (D:20, D:133) contradicts the CIP's own versioning rule: E3, E4, E5, E8 and any verifier fix change a validator, and a changed validator is a new deployment.
5. The node layer stays classical, `pq_id` can be replaced by whoever breaks the operator key, the quorum rule leaves its security-relevant cases open, and the Shamir-held owner key is weaker than the committee's present FROST arrangement.
6. The budget is feasible for exactly one SLH-DSA verification per transaction, at about 50% (not 47%) of mainnet's 16.5M memory limit; nothing needing two signatures in one transaction fits.
7. Keep the primitive, the reader-visible key, the quorum field and per-member streams; replace the statement with a sequence-numbered, chain-independent authority event that every node verifies and a separately deployed verifier script checks on chain.
8. Add a recovery key, an optional classical co-signer (a committee's existing FROST key), proof of possession, and node entries guarded by their post-quantum key from the first deployment.

---

## (b) Findings

### What a quantum attacker still achieves under v1

This table is the threat model the findings refer to. "Attacker" means someone who can recover private
keys for Ed25519, ECDSA, RSA, X25519 and BLS; it also covers, without any quantum computer, a
compromised indexer.

| Target | Classical element left in v1 | What the attacker gets |
| --- | --- | --- |
| C2-owned topic entry on the ledger | None for the spend itself | Cannot spend it if the verifier is correct. Can copy a signature out of the mempool and rebuild the transaction around it (H-1). |
| What a node believes about that entry | Indexer over classically authenticated HTTPS; Praos keys; Leios certificates when deployed | A forged or rolled-back snapshot, including the publisher list (C-1). |
| Topic creation | The creator's spending key | Same `topic_id` with the attacker's owner or initial publishers (M-2). |
| Every node entry | Operator key, public from registration; `node_id` is a raw Ed25519 key | Re-point endpoints, rewrite topics, retire, claim deposits, re-register with a new `pq_id` (H-2, H-3). |
| Sessions and links | Ed25519 identity, X25519 | Impersonate any node, displace sessions, eclipse subscribers, suppress messages (H-2). |
| Ed25519 publishers, including those in a quorum list | Ed25519 | Forged messages that count toward the quorum (H-4b). |
| Parameter output with a Cardano authority; ledger-nonce beacon | Ed25519, ECVRF | Epoch-length griefing; biased or predictable topology (M-4). |
| Fee payer and collateral | Ed25519, required by the ledger | Denial of service by racing fee inputs; nothing forged (M-1). |
| Shares of the owner seed in transit | Whatever channel carried them | The seed, if the channel was classical and recorded (H-5). |

---

### Critical

#### C-1. The post-quantum guarantee stops at the ledger, and pubsub nodes do not read the ledger

**Problem.** v1 enforces a C2 owner in the Plutus validator only; the node "relies on the validator for
the owner's authority" (D:80). But a node learns the registry from an indexer: it "does not verify the
chain itself: it asks an indexer", and a lying or compromised indexer "can therefore forge a snapshot
for the nodes that read it: membership, endpoints and who may publish" (ADR 0063:13-20). The reader
"never sees a validator run" (CR:38). Three independent ways to a forged view exist:

- The indexer link is HTTPS (ADR 0063:43) with a classical certificate. An attacker on the path who
  can forge that certificate, or anyone who compromises the indexer today, feeds the node a transaction
  that "spends" the C2 entry and continues it with another publisher list. The node checks that the
  body hashes to the transaction id (`SRC/chain/koios.rs:1629-1653`), not that the chain contains it.
- Praos keys are classical. A CRQC-capable attacker "can recover pools' past VRF or cold keys and
  construct a parallel history" (D3.1/04:94-100). Scripts still run on such a history, so it cannot
  contain a forged spend, but it can omit a revocation: a rollback of the policy.
- Under Leios, "nodes apply the certified transactions without signature checks or script execution.
  A forged certificate can therefore enable unauthorised spending even when the transaction signature
  schemes remain secure" (D1.1:764-766). IOG's roadmap says the same in general terms: "PQ account
  authorization does not protect a still-classical consensus mechanism" (D3.1/06:1002-1003).

**Why it matters.** "An attacker who breaks Ed25519 cannot touch such a topic" (D:9) is false for the
thing nodes act on. The attacker installs its own SLH-DSA publisher keys for the committee topic and
then passes the quorum honestly. All of v1's on-chain cost closes one path only: submitting a
transaction with a broken owner key.

**Fix.** Make verification by the node normative in v1; it is not an extension.

1. Every node verifies the owner's signature on each authority transition from the transaction CBOR it
   already fetches (`SRC/chain/koios.rs:28-37`), and verifies an inception signature at creation (M-2).
2. Every node persists a per-topic high-water mark (sequence number and state hash) and refuses a
   snapshot in which it goes backwards. That turns the rollback case into a detectable fault.
3. SLH-DSA verification is built into every node. Today it is behind a non-default cargo feature
   (PQF:83-84, PQF:287) and a node without it only logs `scheme_not_built` (ADR 0065:204-205).

With that, a bad indexer, a forged history or a forged certificate can withhold or delay an update; it
cannot forge one.

#### C-2. The statement is welded to one UTxO and to Plutus V3's bytes for an output, so it cannot be the "one statement, several enforcement points" of principle 2

**Problem.** The statement signs `spent_input ‖ action ‖ blake2b_256(serialised continuing output)`, and
all outputs for Remove (D:56-61). Is that feasible and canonical in Plutus V3? Feasible, yes:
`serialiseData` plus `blake2b_256` over a ~900-byte output is roughly 1% of the CPU budget (estimate).
Deterministic, yes. But the bytes are Plutus's own re-encoding of the ledger's `TxOut` value, not the
bytes on the wire, and that has four consequences.

- **Nodes.** To check the same bytes a node must port the ledger's translation of an output to Plutus
  Data: address with its staking part, the value map, the datum, the reference-script hash; for Remove,
  of every output in the transaction, including a stranger's change output. The reader's `ChainTx`
  holds only watched outputs with payment hash, lovelace, tokens and inline datum
  (`SRC/chain/types.rs:69-96`). The node's Plutus Data encoder writes definite-length arrays
  (`SRC/chain/plutus_data.rs:34-36`), while `serialiseData` writes indefinite-length lists for any
  non-empty list, definite maps and 64-byte chunks (`WEB/plutus_Data.hs:146-166, 185-190`; IOG hit the
  same trap: "Lucid's default and fully canonical encodings each differ from it", OFF:55-57). A
  work-package-6 tool that reuses the node's encoder will produce signatures the validator rejects.
- **Off chain.** There is no UTxO in a frozen node or in an in-band message, so the statement cannot
  carry a revocation there. In-band revocation while frozen is "not built" (PQF:290) and revocations
  at the tip "do not reach a node that cannot read the tip" (ADR 0066:81-83). A second statement
  format would be needed later.
- **Later ledger languages.** The representation belongs to the Plutus V3 script context. CIP-0153
  (Proposed) adds a `Value` constructor to `Data` "for Plutus V4 onwards" (`WEB/cip0153.md:123`). If
  the V4 script context uses it, an output's value, and so its bytes, are represented differently.
  That is a risk, not a certainty; but "native Cardano builtins can check the same bytes later" (D:18)
  is only assured for a V3 script.
- **No expiry, no sequence.** A signed statement stays usable for as long as the entry is unspent,
  which for a rarely changed topic is months. IOG's vault binds the validity interval for this reason
  (OFF:28). Nothing in the statement lets a node order two states or detect a rollback.

**Why it matters.** D:80 fixes the statement "now so that E1 needs no datum change". A format that
makes E1 a consensus-critical port of ledger code in every CIP implementation, and that cannot leave
the chain, is the wrong thing to freeze.

**Fix.** Sign a protocol-level event instead (full layout in section c.3):

```text
event = LP("pubsub/topic-event/v1") ‖ deployment ‖ topic_id ‖ be64(seq) ‖ kind ‖ be64(not_after)
      ‖ prev   ; blake2b_256(serialiseData(current datum))
      ‖ next   ; blake2b_256(serialiseData(next datum))
```

The datum gains `seq`. Only datums are hashed, in the one encoding `serialiseData` defines, which a
node that already decodes Plutus Data can write. The validator enforces what the signature no longer
covers: same address, lovelace not reduced, no tokens, no reference script, `seq + 1`, and the
transaction's upper validity bound at or before `not_after`.

#### C-3. "Additive extensions" is not true under the CIP's versioning rule, and v1 bakes an unaudited verifier into an immutable registry

**Problem.** D:20 and D:133 promise that no extension changes a v1 layout. The CIP says what a
validator change costs: "Changing a schema means new validators, and so a new parameter output: the
`registries` pair is immutable" and "a deployment therefore migrates by standing up a second one"
(CIP:813-815; CR:201-205). Each of these changes validator code:

| Extension | Why the registry validator changes |
| --- | --- |
| E3 ML-DSA owners | New verification path |
| E4 node entries owned by `pq_id` | New rule in the node registry |
| E5 k-of-n owners | New owner shape and approval logic |
| E8 smaller SLH-DSA set | New verifier |
| E9 native post-quantum credentials | New credential alternative, unless the ledger presents them as ordinary key hashes |
| Any bug fix in the SLH-DSA verifier | New script hash |

A new deployment means every node registers again and moves its deposit, and every topic is created
again under a new `topic_id`, because the identifier is derived from the creating transaction's input
(CIP:619). Subscribers must learn the new identifiers. Meanwhile the verifier v1 embeds is, in IOG's
words, "a proof-of-concept implementation that has not undergone security auditing"
(`/tmp/pqx/repo/README.md:12`) and "node and public-testnet deployment have not been tested" (HS:92).

**Why it matters.** The reason to fix shapes before any deployment exists is to avoid migrations. As
specified, the first verifier bug forces one, at the worst time.

**Fix.** Separate "who is authorised" from "how the registry behaves".

1. The registry validator contains no cryptography. For a post-quantum authority it requires that the
   verifier script named in the entry ran in the transaction, by the withdraw-zero pattern. CIP-0112
   observers are still Proposed with no implementors (`WEB/cip0112.md:5-8`); the Conway rule that a
   withdrawal needs DRep delegation applies to key-hash accounts only
   (`WEB/conway_Ledger.hs:495-510`), so a registered script account works without one.
2. The entry names its verifier by hash. A new scheme or a fixed verifier is a new script that an owner
   moves to with one signed event. The registry does not change.
3. The same hook is in the v1 node registry (H-3), so E4 needs no redeployment.
4. Implement script credentials as owners now. The CIP allows them and the scaffold rejects them
   (`/home/user/pubsub/contracts/lib/authorisation.ak:12-14`). This is the route for native-script
   post-quantum multisig and native post-quantum credentials later (E9).

With C-1 in place a faulty verifier costs availability, not integrity: nodes ignore a transition whose
signature they cannot verify.

---

### High

#### H-1. A signature in the redeemer with an open fee payer makes the transaction builder an adversary; the reader's rules assumed the builder was the owner

**Problem.** "No Cardano key signature is required; anyone may pay the fee" (D:71), and the signature
covers one output (D:60). Under a Cardano-key owner the owner signs the whole body, so nobody else can
add to it. Under v1 anyone holding a valid signature (from the mempool, a failed submission, or a
ceremony transcript) can rebuild the transaction around it. The reader's tie-break then matters: "of
several continuing outputs the one with the lowest output reference is the entry" (CR:181-183). That
rule sits under validator rule "C2. One continuing output for one spent output", which the document
presents as something the reader "stays deterministic without" (CR:178-190). The scaffold validators
check nothing but `signed_by` (`/home/user/pubsub/contracts/validators/topic_registry.ak:14-20`).

**Attack.** Lift the owner's signature, build a transaction that spends the entry, includes the signed
output, and adds a second registry output at a lower index with the same `topic_id` and the attacker's
publisher list. If the validator checks only that an output with the signed hash exists, the ledger
accepts it and every node takes the attacker's output as the entry. No key is broken.

**Comparison.** IOG's vault signs all inputs, the complete outputs, the fee and the validity interval,
accepts exactly one script input, and rejects reference inputs, minting, withdrawals and certificates
(OFF:16-28, OFF:40-46). v1 is right not to bind the other inputs and the fee, since that keeps a
signature usable with any fee payer (M-1). What v1 lacks is the list of things the validator must then
constrain.

**Double satisfaction with several registry inputs.** Two C2-owned inputs cannot share a transaction
today: two signatures are 16,208 bytes after the 64-byte chunking Plutus Data requires, and two
verifications are 16.48M of 16.5M memory units. A C2 entry together with a Cardano-key entry, or with a
copy output someone paid to the registry, is possible. The signed hash protects the C2 entry's own
continuation in that case; the exposure is the extra output above. Builtins or a smaller parameter set
will remove the physical limit, so the validator must not lean on it.

**Fix.** Make these MUST rules for a post-quantum authority, in `contract-requirements.md` and in
ledger-emulator tests with a hostile wrapper transaction (the devnet has no ledger, ADR 0054:22):

1. Exactly one input from the registry and at most one output to it in the whole transaction (none on
   Remove). The continuing output is that output, not an index from the redeemer.
2. Same address including the staking part, lovelace not reduced, no other tokens, no reference script.
3. The transaction's upper validity bound is at or before the signed `not_after`.
4. For Remove, bind a refund address in the event. v1 binds "all outputs" (D:60), which forces the
   signer to fix the fee payer's change and the fee in advance and so contradicts D:71.

#### H-2. The delivery path stays classical, and for announcement topics suppression is the attack

**Problem.** v1 leaves handshakes and operator credentials alone (D:13). Every key at the node layer is
public by construction:

- `node_id` is the raw Ed25519 key (CR:78; ADR 0057:26, 63-64).
- A registration must list the operator's key hash as a required signer (CR:132, CR:308-313), so the
  operator's public key is on chain from the first transaction. The hygiene rule "a key that has never
  signed stays hidden behind its hash" (D:126) can never apply to an operator.
- Only the operator's signature guards update, retirement and claim (CR:230-267), and "the deposit is
  the whole of the protocol's Sybil resistance" (CR:264-265).
- A registration proof "names no deployment and does not expire" (CR:320-328).
- Of two sessions between the same pair "the session initiated by the smaller raw key survives"
  (ADR 0057:188-189).

**Attack.** With the operator and identity keys an attacker re-points endpoints, retires entries and
later claims the deposits, registers identities with the stolen deposits, impersonates any node in a
handshake and eclipses chosen subscribers. It cannot forge an SLH-DSA message. It can withhold one. A
"stop trusting custody key K, the successor is X" announcement is exactly what the attacker who has
just broken K needs to suppress.

**Why it matters.** The use case that motivates v1 is not protected against the adversary that
motivates v1.

**Fix.**

1. Fail closed on silence: a quorum-signed heartbeat each epoch, and a consumer contract that treats a
   missing heartbeat as "the key is retired". Suppression then causes an outage, not a theft.
2. Make the evidence transferable (H-4e), so the announcement can travel by any channel.
3. Put durable facts on chain as owner-signed events (a successor or notice field), where any reader
   of the chain finds them without the overlay.
4. Guard node entries with their post-quantum key from the first deployment (H-3), and give session
   version 2 (E6) a date instead of "a quantum computer is near" (D:142). A long-exposure attack gives
   no warning.
5. State in the design what v1 does not protect.

#### H-3. `pq_id` protects nothing as specified

**Problem.** D:84-96 commits once to the hash of a key that is never used, and the reader "keeps the
first value of a lineage" (D:94).

- **It can be replaced.** A lineage ends at the claim. An entry is a registration only if "no earlier
  valid registration of the same `node_id` is still unspent" (CR:132), and whoever holds an operator
  key a node key once signed for "can register that node key again, with that proof" once the entry
  was claimed (CR:320-328). So: break the operator key, retire, claim, register the same `node_id` with
  another `pq_id`. Simpler still, the attacker never needs the handshake: it updates the endpoints.
- **No proof of possession.** A wrong commitment, for example over a wrongly encoded key object, is
  write-once and is discovered when E6 arrives.
- **The hash hides nothing.** An SLH-DSA-SHA2-128s public key is 32 bytes, the size of the commitment.
  Hiding helps against Shor, which does not apply. Principle 1 already excludes a lattice key as the
  only guard of authority, so the "1,312-byte key for 32 bytes" argument (D:91) has no user.
- **A hot key as a permanent root.** The key sits in the node's key directory (D:96) and cannot be
  rotated without registering again.
- **Not bound by the proof.** The registration preimage is `LP("pubsub/register/v1") ‖ LP(node id) ‖
  LP(operator)` (`SRC/cip/registration.rs:28-31`).

**Fix.** Either drop `pq_id` from v1 and reserve the field, or make it real:

1. Register the key itself: `pq_root: C0 [] | C1 [ alg_id, key ]`.
2. A version 2 registration preimage that adds the deployment and the root key, signed by the node key
   as today and by the root key as proof of possession. The second signature travels in transaction
   metadata and the reader checks it, since no validator runs at registration.
3. If `pq_root` is present, update, retirement and claim need its signature as well as the
   operator's, checked by the same verifier hook as topics. That is E4, built in rather than deferred.
4. Nodes remember `node_id → pq_root` across lineages and refuse a different root for a known identity.
5. The root stays offline and certifies a hot session key, so E6 needs no root key on the node.

#### H-4. The quorum rule leaves its security-relevant cases open

D:100-109 gives the rule in three lines. Each gap below changes what "12 of 16" means.

**(a) Which list?** If keys from the list before and after a change both count within the retention
window, a "quorum" can be assembled from the union. Two conflicting payloads can both reach k unless
their signer sets overlap in at least `2k − n` members: 8 for 12 of 16, but only 3 across a union of
21 keys after replacing five members. *Fix:* count against one policy version only (its `seq`),
discard partial counts when the policy changes, and report the version with the result.

**(b) Usable entries, and classical ones.** The validator checks `quorum <= list length` (D:104).
Nodes skip an entry whose `alg_id` they do not know (CR:111-118), and a build without the SLH-DSA
feature cannot verify `alg_id` 4. Two honest nodes can then disagree on whether a quorum is reachable,
and E2 (D:138, "checked by nodes only") is not additive for a quorum topic. An Ed25519 entry in the
list is a vote the attacker can forge. *Fix:* the validator counts distinct entries of schemes the
deployment requires every node to verify; for `quorum > 1` either forbid `alg_id` 0 or count only
hash-based entries.

**(c) Rotation gap.** Grants wait for the next snapshot and revocations act at the tip (CIP:589,
CIP:593). Replacing more than `n − k` members in one update (five, for 12 of 16) leaves fewer than k
usable keys until the next epoch, which is five days if the beacon is the ledger nonce (CIP:677).
*Fix:* a two-step rotation (add, wait one epoch, remove) and a tool that refuses the one-step form.

**(d) Conflict with the CIP.** "A node MUST deliver each new verified message to its subscribed
application on arrival" (CIP:455). v1 withholds until the quorum (D:108). *Fix:* deliver individual
messages as today and add a `QuorumReached` event carrying the payload hash, the k message
identifiers, the signer keys and the policy version.

**(e) Not transferable, not durable.** The node hands over "the keys that signed" (D:108), not the
signatures. Retention runs from "first local acceptance" (CIP:481), so a node that joins later may
never see k copies, and a third party (a wallet, a contract on another chain) cannot check anything.
E7's "quorum certificate message" (D:143) cannot hold the signatures: 12 × 7,856 = 94,272 bytes
against a message limit of 73,522 (ADR 0065:110); nine fit. *Fix:* a certificate by reference (k
message identifiers) with retrieval by identifier, moved into v1's scope; durable facts go on chain as
owner events (H-2).

**(f) Conflicts and equivocation.** A node cannot tell that two payloads conflict. Safety needs fewer
than 8 colluding members and liveness at most 4 absent ones; the design should say so. *Fix:* the
payload schema carries a committee sequence number and the hash of the previous payload; a key that
equivocates at one stream position (ADR 0058:24-25) counts for neither payload.

**(g) Cost.** "About 94 kB" (D:120) counts 12 signatures. All 16 members publish, so an announcement
is 16 messages of about 8 kB plus 16 copies of the payload, about 126 kB before payload (arithmetic).
Partial sets are stored for the whole retention window.

**Is the node's local subscription the right layer?** As a first layer, yes: the node already holds
the list and verifies every signature. As the only layer, no: the result depends on what one node
happened to receive, and it cannot be shown to anyone else. Items (d) and (e) repair that.

#### H-5. The Shamir-held owner key is a step down from the committee's present trust model

**Problem.** D:117 rebuilds a single SLH-DSA seed from 12 of 16 shares "only to sign rare policy
changes". Shamir sharing is information-theoretic; the ceremony around it is not.

- The dealer sees the whole seed once and the combiner sees it at every signing. After the first
  ceremony, 12-of-16 is 1-of-1 with whoever ran the combiner, undetectably. In FROST, which the example committee
  uses today, no party ever holds the key.
- Shares that travel over a classically encrypted channel can be recorded now and decrypted later.
- Plain Shamir has no share verification; one wrong share blocks the ceremony without naming its
  holder.
- An emergency revocation needs twelve people.
- v1's statement signs exact output bytes, so an error in the lovelace or the address means another
  reconstruction.

There is no drop-in replacement: IOG lists "no PQ threshold signatures for MPC wallets and custodians"
as a risk with "native-script multisig with PQ keys as interim" (D3.1/07:104-108), and NIST's
threshold construction for hash-based signatures needs a trusted dealer, a stateful scheme and a
reference value of "up to a few GiB" per key (NIST, Kelsey, Lang and Lucks, 2025; link at the end).

**Fix.**

1. **Now: a classical co-signer.** The authority requires The committee's existing 12-of-16 FROST Ed25519
   signature on the transaction, as an ordinary required signer, and the SLH-DSA signature on the
   event. Until Ed25519 falls, a leaked SLH-DSA seed is useless without twelve operators, and nothing
   is reconstructed for the classical half. The hybrid shape is the one D1.1 describes (D1.1:137-150).
2. **A recovery key** (H-6), cold and used only to replace the authority, so a combiner leak of the
   signing key is recoverable.
3. **Ceremony rules** in work package 8: offline dealer, published hash commitments to the shares,
   physical transport of shares, a single-use air-gapped combiner.
4. **Later: a real k-of-n** of individual keys, verified by every node at 0.3 ms a signature
   (ADR 0065:164-165). On chain that is one approval per transaction with 128s and an estimated three
   with the SP 800-230 set (H-7).

#### H-6. No recovery from a compromised or lost owner key, and hand-over cannot be made safe in one transaction

**Problem.** Hand-over is "signed by the old owner as today" (D:73). The new key proves nothing. A
mistyped 32-byte key, or a key in another encoding of `PK.seed ‖ PK.root`, ends the topic for good.
Whoever obtains the owner key once hands the topic to themselves and it is gone; v1 has no revocation
and no second key. A proof of possession in the same transaction is impossible, because two 128s
signatures fit neither the size limit nor the memory budget (H-7).

**Fix.** A two-tier authority: a signing key for policy events and an optional recovery key which alone
can replace the authority. Hand-over to another party in two steps: the old authority proposes with an
expiry; the new key accepts with its own signature in a second transaction. The signing tool verifies
a test signature from the new key before it builds the proposal.

#### H-7. The budget is quoted against a limit mainnet does not have, was never measured with registry logic, and allows one verification per transaction

**The limit.** D:33 and D:76 quote 47% and 66% of memory. IOG's notes compute against "17,500,000
memory units" (HS:16-18; D1.1:346). IOG's roadmap records 16.5 million from Koios at epoch 668, 16
November 2026 (D3.1/05:116, 154). The governance record agrees: part 1 (14M to 16.5M) was enacted on
18 February 2026; part 2 (16.5M to 17.5M) was submitted on 30 July 2026 and expired on 1 September
2026 (explorer pages listed at the end). Two searches found no later resubmission, which is not proof
that there is none.

| Quantity | IOG figure | Against 16.5M memory |
| --- | --- | --- |
| Standalone 128s verification, test vector | 8,239,802 (47.08% of 17.5M) | 49.9% |
| Complete vault transaction, recorded 29 Oct 2026 (OFF:121-123) | 8,350,322 | 50.6% |
| Conservative bound, 3,675 chain steps (HS:57-64) | about 66% of 17.5M | about 70% |
| Typical headroom for registry rules | | about 8.1M units (49%) |
| CPU (limit unchanged at 10 billion) | 35.6%; bound about 53% | same |

My estimate of the realistic spread is 48% to 54% of 16.5M. It assumes uniform Winternitz digits
(standard deviation about 72 chain steps across the seven layers) and IOG's own slope of about 1,780
memory units per chain step; the 70% bound needs every digit to be zero and does not occur in
practice. This is an estimate, not a measurement.

**Not measured.** The registry validators are scaffolds that never compiled
(`/home/user/pubsub/contracts/README.md:10-15`), "nothing here has been run against a validator"
(CR:14-16), and the Koios path has not "been checked against a live instance"
(`SRC/chain/koios.rs:7`). The devnet is "an append-only log file" with no ledger and "no signatures on
transactions" (ADR 0054:22, 52, 276), so work package 7's "post-quantum-owned topic updated end to
end" (D:155) cannot exercise the validator at all. Rule T7 (a key is listed once, CR:292-296) is
quadratic in the list length if written naively.

**One verification per transaction.** Size: 7,856 bytes become 8,104 in a redeemer (64-byte chunks);
two are 16,208 of 16,384 before the body. Memory: two are 99.9% of the limit. So:

- no proof of possession at hand-over (H-6);
- E5's "one or two SLH-DSA approvals per transaction" (D:141) is one, and a 12-of-16 approval on
  chain is 12 transactions plus a release, about 18 ada in fees (estimate).

**Smaller points.** "The verifier is too large to include in every transaction" (D:74) is inaccurate:
IOG's whole parameterised vault script is 2,543 bytes and their transaction with the script inline is
10,995 bytes (OFF:121). A reference script is still right, for the fee. My estimate for a set-policy
transaction with a 16-publisher list and a reference script is about 9.4 kB, a fee of about 1.5 ada
and about 4 ada of minimum lovelace in the entry (estimates). Collateral has to be an ada-only output
at a key address (`WEB/alonzo_Utxo.hs:282-334`), and a script failure forfeits it.

**Fix.** Work package 1 gets pass and fail criteria:

1. Measure the complete transaction on real ledger rules (an emulator at protocol version 11 and then
   a public testnet) against 16.5M and 10 billion, with a signature at the 95th percentile of chain
   steps, and sweep the list length (16, 32, 64).
2. Require the publisher list to be strictly ascending by key bytes, which makes T7 linear.
3. Measure the withdraw-zero overhead of C-3 and one reduced set (B-10 or the SP 800-230 128-24 set)
   as the fallback.
4. The signing tool evaluates execution units before submitting and re-signs with fresh randomness if
   the cost is above target. Deterministic signing (ADR 0065:152-155) cannot do that, which is one
   more reason to use the hedged variant for authority keys (M-5).

---

### Medium

#### M-1. Fee payer and collateral remain Ed25519, and an emergency may close the chain to such transactions

**Problem.** The ledger requires collateral "only of VKey addresses" (`WEB/alonzo_Utxo.hs:282-334`),
so every owner update travels in an Ed25519-signed envelope. Racing the fee input is denial of
service only, and v1's statement survives a change of fee payer without a new ceremony, which is a
property to keep. The larger issue is the emergency itself. IOG's example emergency mode offers
"restricted validation of transactions, such as moving funds to PQ-ready addresses only"
(D3.1/06:570), and the defence against short-exposure forgery is "classical spending disabled at
Sunset, or earlier by emergency trigger" (D3.1/04:44). Between such a trigger and native
post-quantum credentials no Plutus transaction with classical fee and collateral inputs may be
possible.

**Why it matters.** The on-chain enforcement point can be unavailable at the moment the owner must
revoke a publisher or announce a successor.

**Fix.** The chain-independent event of C-2: a node accepts the same signed event in band or from a
file when it runs frozen. Record the dependency on fee and collateral keys as a stated limit.

#### M-2. Topic creation carries no authorisation by the owner, and the identifier does not bind the owner

**Problem.** "Anyone can create a topic owned by any key" (D:80; CR:41-43, CR:133). The identifier is
`BLAKE2b-256(LP("pubsub/topic/v1") ‖ txid ‖ uint32be(index))` (CIP:619) and "is known before
submission" (CIP:583).

- *Creation front-run.* An attacker who can sign for the creator's first input (short-exposure attack
  on its key) submits a creation that spends the same input with its own owner or publishers. It gets
  the identifier the creator announced.
- *Impersonation.* Topics that name a well-known post-quantum key as owner, with an attacker's
  publisher list, cost only a transaction.

**Fix.** A version 2 derivation that also binds the hash of the initial authority, and an inception
event (sequence 0) signed by the authority key, carried in transaction metadata and checked by the
reader. A topic with a post-quantum authority and no valid inception signature is no entry. A
subscriber who holds the identifier can then verify the whole chain of authority from its origin.

#### M-3. The emergency topic is circular and not wired to anything

**Problem.** D:128 announces the frozen-mode checkpoint on a registered topic.

- Its publisher list reaches a node through the same untrusted path (C-1).
- Who names a checkpoint is "the operator's configuration; nothing in the protocol" (PQF:288;
  ADR 0066:46-49). v1 has no work package that connects a message to the pin; package 8 is a guide.
- Nothing obliges a node to carry the topic: a node lists the topics it serves (CR:78).
- When nodes disagree about the chain, "links between frozen and returned nodes fail the gate"
  (ADR 0066:83-85), so the overlay may be partitioned when the announcement must flow.
- The payload is undefined, there is no rule against replaying an old checkpoint, and an imported
  snapshot is "protected by a check sum, not by a signature" (ADR 0066:131-137). The analysis of
  frozen randomness "against a chosen stopping moment" is "not done" (PQF:289).
- "A fit for the hash-based emergency keys in IOG's migration roadmap" (D:128) is ahead of the facts:
  those keys are "one candidate to assess" in a plan due March 2027 (D3.1/06:564-567, 616).

**Fix.** Pin the emergency committee's keys and quorum in node configuration or the release, not only
in the registry. Define the payload as deployment, epoch, snapshot digest and a sequence number.
Require the transferable certificate of H-4e so that operators can verify it from any channel. Make
carriage mandatory or accept the certificate from a file. Revisit when IOG's emergency plan and
decision procedure (SE-3, SE-4) exist.

#### M-4. Parameter authority and beacon

**Problem.** A Cardano-key authority (testnet: a 2-of-3 multisig, D:127) can announce a `t_epoch` of
one slot, which stops every topic including post-quantum ones; hygiene cannot hide a key that must
sign. A C2 authority puts the verifier inside the parameter script, so the deployment identifier
depends on verifier code (C-3). The beacon candidate is the ledger's epoch nonce
(`SRC/chain/datum.rs:123`; CIP:677), which comes from a classical VRF; whoever holds pool keys can
bias it, and frozen randomness is a public hash chain (ADR 0066:32) that anyone can compute ahead.
Combined with identities bought from stolen deposits (H-2) this is the eclipse the cutoff rule is
meant to prevent (CIP:748).

**Fix.** Mainnet: immutable parameters, or a post-quantum authority with a recovery key. List the
beacon as a residual risk in the design, and do the analysis PQF:289 leaves open before relying on
frozen mode for an emergency.

#### M-5. The trust root rests on unaudited code at both ends, with signing choices worth a second look

**Problem.** Off chain, `fips205` 0.5.0 is "treated as unaudited" (ADR 0065:136-143). On chain, the
Aiken verifier is an unaudited proof of concept (C-3). Signing uses "the deterministic variant"
(ADR 0065:152-155), while FIPS 205 section 9.2 says "the hedged variant is the default and should be
used on platforms where side-channel attacks are a concern". v1 does not say which FIPS 205 mode the
statement uses.

**Fix.**

1. State it: pure SLH-DSA, empty context string. CIP-0206 builtins accept nothing else
   (`WEB/cip0206.md:34-42`), so this is what keeps "the same bytes" verifiable by a builtin later.
2. Hedged signing for authority, recovery and node root keys.
3. Verify every authority signature with a second implementation before submitting (OpenSSL 3.5 or
   later ships SLH-DSA, per `WEB/cip0206.md:94`).
4. Differential tests of the Aiken verifier against the NIST ACVP vectors, including malformed and
   wrong-length inputs.
5. The classical co-signer of H-5 as insurance until both ends are reviewed.

#### M-6. Gaps against CIP-0206

**Problem.**

- CIP-0206 is Proposed, has no implementors and was created on 15 October 2026
  (`WEB/cip0206.md:5-13`); the problem statement it answers, CPS-0027, is still Open. Its identifiers
  can change, and IOG's own builtin work (SA-5) may choose differently. v1 writes them into datums.
- Identifier 0 is reserved and must be rejected (`WEB/cip0206.md:88`); pubsub uses it for Ed25519
  (CR:363-365).
- There are no identifiers for the SP 800-230 sets and no private-use range. E8's trigger, "CIP-0206
  gives it an id" (D:144), may never fire, and a Plutus-script verifier does not need a builtin
  identifier anyway.
- A builtin takes versioned objects (`01 ‖ algId ‖ kind ‖ body`) and "fails evaluation on a malformed
  object" instead of returning false (`WEB/cip0206.md:67, 84`). v1 stores split fields and a raw
  signature and hashes the object form for `pq_id`: two encodings of one key.
- Only the empty context string is in scope, so domain separation must stay in the message prefix.

**Fix.** Treat `alg_id` as pubsub's own registry with a mapping table to CIP-0206. Ask in the CIP-0206
discussion for a private-use range and for SP 800-230 identifiers. Specify the object wrapping and the
length checks a validator does before calling a builtin. Decouple E8 from CIP-0206.

#### M-7. Gaps against IOG's roadmap (D3.1)

| Roadmap item | Evidence | Gap in v1 |
| --- | --- | --- |
| Early script releases "from January 2027 after their own CP2 review" | D3.1/06:242, 277, 681 | v1 would deploy the same proof-of-concept verifier on its own, unreviewed. Reuse the reviewed release or commission an equivalent review. |
| Emergency plan, decision procedure, rehearsal: March, April, May 2027 | D3.1/06:544-545, 616-618 | The emergency topic is designed before the plan it claims to fit (M-3). |
| Minimum mode in Q4 2027, its scope set by an assessment due May 2027 | D3.1/06:572-576, 619, 721 | E9 assumes native post-quantum credentials usable as owners and operators at "Q4 2027" (D:145). The roadmap does not say the minimum scope contains them; broader activation is March 2028 to January 2029 (D3.1/02:70-76). |
| New builtins March 2028 to January 2029 | D3.1/06:837 | E3 agrees. |
| Classical authorisation retired December 2029 | D3.1/06:975 | A hybrid authority (H-5) must drop its classical half before then. Put it in the operating guide. |
| Checkpoints against a forged parallel history | D3.1/04:94-100 | Nodes need the high-water marks of C-1. |
| Leios certificates | D1.1:752-766, 1023 | Validator-only enforcement loses its meaning when Leios ships with classical certificates (C-1). |
| "Highest security level the application can support" for lattice schemes | D1.1:35, 103-107, 474 | E2 names ML-DSA-44 and E6 ML-KEM-768. Prefer ML-DSA-65 or -87 and ML-KEM-1024, or argue the choice. |

---

### Low

- **L-1. Names and types.** "C2" is already validator rule C2 (CR:178) and an `Endpoint` alternative
  (CR:75). Adding the key to the general `Credential` type "everywhere a credential already appears"
  (D:41) and then refusing it for operators (D:49) makes every use of the type a special case. Use a
  separate authority type.
- **L-2. Index width.** The statement uses a 2-byte output index (D:58); the identifier derivation
  uses four (CIP:619-621). Choose one.
- **L-3. Owner is not a publisher.** Rule T4 compares a key hash with publisher keys (CR:289-291). For
  a post-quantum owner compare key bytes. E5 owners drawn from the publisher keys (D:122, D:141)
  conflict with "that credential MUST NOT be a publisher key" (CIP:587); the CIP needs a position.
- **L-4. One key, several roles.** The same operator key is meant to sign messages, approvals and
  vault spends (D:122). The three preimages cannot collide today (a tagged statement, a tagged message
  preimage, a 32-byte vault digest), but only by accident of their shapes. Write the rule down: every
  preimage a pubsub key signs starts with `LP(tag)`.
- **L-5. Snapshot digest.** It covers neither owner nor operator
  (`SRC/chain/snapshot.rs:17-30`), and it "is not sent between nodes" (`SRC/chain/snapshot.rs:13`).
  The new digest version in work package 4 should cover the authority and its sequence number.
- **L-6. Wording of `action`.** "The redeemer's constructor index" (D:59) reads as the outer
  constructor, which is always 0 in `TopicRedeemer = C0 [ action, … ]` (D:66). Say "the action's".
- **L-7. Cost line.** D:120 omits four of the sixteen messages and the payload copies (H-4g).

### Reader rules and where a C2 owner meets them

| Reader or validator rule | Interaction with a C2 owner | Finding |
| --- | --- | --- |
| Creation runs no validator (CR:41-43) | The owner key authorises neither the topic nor its first publisher list | M-2 |
| Lineage: lowest output reference wins (CR:181-183) | A third party can add outputs to a transaction that carries the owner's signature | H-1 |
| T1: the reader takes the owner's authority as enforced (CR:276-279) | The reader's source for "enforced" is an indexer | C-1 |
| T2 hand-over (CR:280-282) | No proof of possession by the new key; no recovery | H-6 |
| T3 notice, measured on the validity interval (CR:283-288) | The submitter, not the owner, chooses the interval; harmless for notice, but the signature never expires | C-2, H-1 |
| T4 owner is not a publisher (CR:289-291) | Must compare key bytes; k-of-n owners from publisher keys contradict it | L-3 |
| T7 a key is listed once (CR:292-296) | Quadratic cost beside a 50% verification; quorum counts distinct usable keys, the validator counts entries | H-7, H-4b |
| Deposits (CR:246-267) | Topic entries hold none; the entry's lovelace is covered by the signed output. Node deposits stay under the operator's Ed25519 key | H-1, H-2, H-3 |
| "A script cannot be an operator" (CR:159-162) | The same limit makes v1 refuse C2 operators, which is why the node layer stays classical | H-2 |

---

## (c) Alternatives and recommended base design

### c.1 Comparison

Memory percentages are IOG's measurements (HS:24-35) re-based to 16.5M; CPU is against 10 billion.
"Redeemer bytes" is the signature after 64-byte chunking. Rows without a measurement say so.

| # | Option | Rests on | Signature / redeemer bytes | Plutus cost per verification | State risk | Standard | Effort | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | v1: SLH-DSA-SHA2-128s key in the datum, UTxO-bound statement, verifier inside the registry | Hash functions | 7,856 / 8,104 | 49.9% memory, 35.6% CPU | None | FIPS 205 | Planned | Change (below) |
| 1 | Chain-independent signed event log, verified by every node; validator as first guard | Same | Same | Same on chain; 0.3 ms in a node | None for the signer; a counter in the datum | Layout is ours | Medium: reader verification, one encoder, high-water marks | **Adopt as the base** |
| 2 | Verifier as a separate script (withdraw-zero); script credentials as owners | Same | Same | Same plus a second small script (unmeasured) | None | CIP-0112 still Proposed; the pattern needs no new ledger feature | Small | **Adopt** (agility; removes C-3). A bare script owner would hide the key from the reader, so keep the key in the datum and name the verifier beside it. |
| 3 | Two-tier keys in the manner of KERI pre-rotation: signing key plus recovery key | Hash functions | One signature per event | Same | None | KERI is a Trust over IP specification, not a ledger standard | Small | **Adopt** (recovery; H-6). With hash-based keys the next key need not hide behind a digest: publish it. |
| 4 | Hybrid: Ed25519 on the transaction and SLH-DSA on the event, both required | Either suffices until Ed25519 falls | +64 bytes and one key witness | Negligible extra | None | Hybrids per D1.1 section 2.3 | Small | **Adopt as an option**; default for the committee profile (H-5) |
| 5 | SP 800-230 SLH-DSA-128-24 | Hash functions; 2^24 signatures per key | 3,856 / 3,980 | Not measured; my estimate 7% to 9% memory from 284 hash calls | None, but a hard budget | NIST initial public draft of 13 April 2026, comments closed 12 June 2026, not final; no known-answer vectors (PS:104-111) | Medium | **Complement later** for keys that sign rarely. Signing takes about two minutes uncached (PS:167), so not for publishers. Measure now. |
| 6 | FD24 B-10 | Hash functions; 2^20 budget | 4,368 / 4,508 | 26.3% memory, 19.0% CPU | None, budget | Not standardised | Small (IOG verifier exists) | Fallback only, if 128s fails work package 1 |
| 7 | SPHINCS+C, PORS+FP | Hash functions plus newer constructions | 3,340 / 3,116 | 18.4% / 26.6% memory | None, budget | Experimental (HS:83) | Small | Reject for authority |
| 8 | One-time keys (WOTS+, LM-OTS) with the next key committed at each use | Hash functions | 2,144 to 2,176 / about 2,250 | 16% to 25% memory | **High**: a second signature under one key "risks forgery" (D1.1:390), and a corrected or expired statement is exactly that | Components of RFC 8554 and 8391, not approved alone | Medium | Reject for a single-key authority. Possible later for members of an on-chain k-of-n, where one member's failure stays below the threshold. |
| 9 | LMS or XMSS with the leaf index kept in the datum | Hash functions | about 2,500 / 2,580 | 18.4% / 29.3% memory | Medium: the chain cannot see signatures that never landed; D1.1:308-312 advises against them for general use | SP 800-208, RFC 8554, RFC 8391 | Medium | Reject for v1; row 5 gives most of the saving without state |
| 10 | A Merkle tree of one-time keys built by hand | Hash functions | Similar to row 9 | Similar | As row 9 | None | Medium | Reject: it is row 9 without the standard |
| 11 | ML-DSA through future builtins | Structured lattices | 2,420 to 4,627 | Small, unpriced | None | FIPS 204; CIP-0206 Proposed; builtins March 2028 to January 2029 | Waits on a hard fork | Publishers and sessions only; for authority only together with a hash-based key (principle 1) |
| 12 | SLH-DSA through a future builtin | Hash functions | 7,856 | Small, unpriced | None | As row 11 | Waits | Later optimisation. Works on the same bytes only if the event is pure SLH-DSA with an empty context. Two signatures still exceed the transaction size. |
| 13 | STARK or lattice aggregation of k signatures | Varies | IOG's aggregates are 81 to 103 KiB for 500 to 1,000 Falcon signatures (`experiments/aerie-falcon-aggregation/README.md:26-33`) | No Plutus verifier exists | None | Research | Large | Reject: at k = 12 the raw signatures are the same size as an aggregate |
| 14 | Authority checked by readers only, no validator | Same as row 1 | Same, carried in metadata or a datum | None | None | Ours | Smaller than v1 on chain | Not alone: without a guard anyone can spend the entry, and other contracts cannot rely on the registry. Rows 1 and 2 together give both. |
| 15 | Threshold hash-based signatures (NIST, 2025) | Hash functions | LMS or XMSS sized | As row 9 | Stateful; trusted dealer; reference value of up to a few GiB | Research | Large | Reject for now |
| 16 | Committee as one composite publisher (one message with k signatures) | Same | k × 7,856 | Not applicable | None | Ours | Medium (new message version, coordinator) | Not for v1: twelve signatures exceed the 73,522-byte message limit. Keep per-member streams. |

### c.2 What the base design is

**A signed authority log per topic. Every node verifies it. The ledger is the bulletin board and the
first guard, not the source of truth.**

The primitive stays SLH-DSA-SHA2-128s in pure mode with an empty context and hedged signing. It is the
only primitive that decides authority. Everything below is a proposal; no part of it has been built or
measured.

**Is there a better base on a different set of primitives?** No. One-time and stateful hash-based
schemes are cheaper on chain but put a forgery risk on a ceremony that will sometimes sign twice.
Lattice schemes wait for a hard fork and rest on the assumption principle 1 rightly keeps away from
authority. Aggregation does not pay at twelve signatures. The standard track's own answer to "signs
rarely, verified often" is the SP 800-230 set, which becomes the second scheme when it is final. What
is better than v1 is not another primitive but another construction around the same one: where the
signature is checked, what it covers, and what happens when a key or a verifier fails.

### c.3 Formats

```text
PqKey     = C0 [ alg_id: I, key: Bytes ]                  ; v1: alg_id 4, 32 bytes

Authority = C0 [B28]                                      ; Cardano key hash, as today
          | C1 [B28]                                      ; script hash: the script must run in the transaction
          | C2 [ signing:  PqKey                          ; signs policy events
               , recovery: C0 [] | C1 [PqKey]             ; if present, it alone may replace the authority
               , cosigner: C0 [] | C1 [B28]               ; a Cardano key hash that must also sign the transaction
               , verifier: B28 ]                          ; the script that checks the event on chain

TopicRegistration = C0 [ topic_id, authority, policy, retention, state, seq: I ]

topic_id (post-quantum authority)
          = blake2b_256( LP("pubsub/topic/v2") ‖ txid ‖ uint32be(index)
                       ‖ blake2b_256(serialiseData(authority)) )

event     = LP("pubsub/topic-event/v1")
          ‖ deployment (28) ‖ topic_id (32)
          ‖ be64(seq)            ; of the state being created; creation is 0
          ‖ kind (1)             ; 0 create, 1 set policy, 2 announce or move the end,
                                 ; 3 remove, 4 hand over, 5 recover
          ‖ be64(not_after)      ; latest upper validity bound of the applying transaction, in the
                                 ; unit a Plutus script sees (POSIX milliseconds); 0 at creation
          ‖ prev (32)            ; blake2b_256(serialiseData(current datum)); zeros at creation
          ‖ next (32)            ; blake2b_256(serialiseData(next datum));
                                 ; for remove, of the refund address

signature = SLH-DSA-SHA2-128s.sign(key, event), pure, empty context, hedged   ; 7,856 bytes
```

Kinds 1 to 3 are signed by the signing key. Kinds 4 and 5 are signed by the recovery key when there is
one, otherwise by the signing key. The creation event is signed by the signing key and travels in
transaction metadata, because no script runs at creation.

### c.4 Who checks what

| Check | Node (normative, in the CIP) | Registry validator (no cryptography) | Verifier script (one per scheme, shared) |
| --- | --- | --- | --- |
| Creation | `topic_id` matches the version 2 derivation; the creation event verifies | None (no script runs) | None |
| Update | The event verifies under the current authority; `seq` is the last plus one; `prev` matches the state it holds | One registry input, at most one registry output; layout; `topic_id` and `retention` unchanged; `seq + 1`; rules T2, T3, T4, T7 on a sorted list; same address; lovelace not reduced; upper validity bound at or before `not_after`; co-signer among the required signers; the verifier among the transaction's script withdrawals | Finds the single registry input and output, rebuilds the event, picks the key by kind, verifies the signature from its own redeemer |
| Unauthorised spend that the ledger accepted | The topic keeps its last authorised state and the node raises an alarm. A later registry output carrying a valid next event (signature in metadata, as at creation) re-anchors it. | Not applicable | Not applicable |
| Rollback | Refuses a state whose `seq` is below the persisted high-water mark | Not applicable | Not applicable |
| Chain unreadable (frozen mode) | Accepts the same event from a message or a file on the same rule | Not applicable | Not applicable |

**The verifier must be tied to the entry it speaks for.** If the registry only checks "the verifier
ran", a verifier pointed at another script's input in the same transaction would satisfy it. Either
parameterise the verifier by the registry's script hash, or have the registry validator check that the
verifier's redeemer names the spent entry's output reference and have the verifier check that the
entry it reads names the verifier's own hash. This is the one place where the split costs care.

Node entries follow the same pattern: `pq_root` as a registered key with proof of possession, a
`pubsub/node-event/v1` signed by it for update, retirement and claim when it is present, and the same
verifier hook (H-3).

Quorum topics keep v1's datum field and per-member streams, with the rules of H-4: one policy
version, hash-based entries only, a `QuorumReached` event with a certificate by reference, and
heartbeats where silence must fail closed.

**Committee profile.** Signing key: SLH-DSA. Recovery key: SLH-DSA, cold, under ceremony rules.
Co-signer: the existing 12-of-16 FROST key hash. Publishers: 16 keys of `alg_id` 4, quorum 12.
Successor and retirement: an owner event on chain plus a quorum message. Each epoch: a quorum
heartbeat.

**Cost relative to v1.** Added: one datum field, the authority sub-fields, a second small script,
signature verification and metadata parsing in the reader, a `serialiseData`-compatible encoder,
persisted high-water marks. Removed: the port of the ledger's output translation that E1 would need,
the "all outputs" case for Remove, and a redeployment for every later scheme.

### c.5 Keep, change or replace

| v1 element | Decision | What to do |
| --- | --- | --- |
| C2 credential | **Change** | Keep a reader-visible post-quantum key in the datum. Make it a separate authority type with signing key, optional recovery key, optional classical co-signer and verifier hash. Do not add it to the general `Credential` type. |
| Signed statement | **Replace** | The chain-independent event of c.3: sequence number, previous and next state hash, expiry. |
| Redeemer | **Change** | Kind, `not_after` and signature go to the verifier script's redeemer; the registry redeemer carries the kind. State pure mode, empty context, hedged signing, and the CIP-0206 object wrapping for a later builtin. |
| Quorum | **Keep the field and the per-member streams; change the rule** | H-4 (a) to (g): one policy version, usable hash-based entries, two-step rotation, delivery consistent with the CIP, certificate by reference. |
| `pq_id` | **Replace** | A registered root key with proof of possession, bound in a version 2 registration preimage, guarding the entry from the first deployment. Otherwise remove it from v1. |
| Shamir-held owner key | **Replace as the default** | Classical FROST co-signer now, cold recovery key, ceremony rules. Shamir remains acceptable for the recovery key under those rules. |
| E1 node-side verification | **Move into v1** | Normative reader rule (C-1). |
| E2 ML-DSA publishers | **Keep, change** | Not "nodes only" for quorum topics (H-4b). Prefer ML-DSA-65 or -87 (M-7). |
| E3 ML-DSA owners | **Keep, change** | Only together with a hash-based key. Becomes a new verifier script, not a new deployment. |
| E4 node entries owned by the post-quantum key | **Move into v1** | H-3. |
| E5 k-of-n owners | **Change** | One approval per transaction with 128s; about three with the SP 800-230 set (estimate). Nodes verify the k signatures natively. Resolve the owner-is-not-a-publisher rule first (L-3). |
| E6 session version 2 | **Keep, bring forward** | Give it a date. Consider one root signature per epoch over a KEM key instead of a 7.9 kB signature in every handshake. |
| E7 quorum certificate | **Change, move into v1** | By reference; twelve 128s signatures do not fit a message (H-4e). |
| E8 smaller SLH-DSA set | **Keep, change the trigger** | Final SP 800-230 with test vectors and a second implementation; not a CIP-0206 identifier. For authority, recovery and root keys, not publishers. Start measuring now. |
| E9 native post-quantum credentials | **Keep, correct the trigger** | The roadmap does not place them in the Q4 2027 minimum mode. The script-credential rule of C-3 is what lets them in. |
| WP1 budget spike | **Change** | The criteria of H-7. |
| WP2 specification | **Change** | Event, reader rules, quorum rule, registration preimage version 2, statement of what v1 does not protect. |
| WP3 validators | **Change** | Registry without cryptography; verifier script; node registry with the root-key hook; the MUST rules of H-1. |
| WP4 node reader | **Change** | Signature verification, metadata and redeemer parsing, the second encoder, high-water marks, SLH-DSA in the default build. |
| WP5 local quorum | **Change** | H-4. |
| WP6 tooling | **Keep, extend** | Execution-unit check before submitting, expiry, cross-check with a second SLH-DSA implementation, two-step hand-over. |
| WP7 devnet scenarios | **Extend** | Hostile wrapper transaction; expired event; lying indexer; rollback below the high-water mark; rotation during a count; frozen-mode event from a file. The devnet runs no Plutus, so the validator cases need an emulator. |
| WP8 operating guide | **Change** | Ceremony rules, heartbeat contract, emergency keys in configuration, the date by which a classical co-signer is dropped. |
| New: review | **Add** | Align with IOG's reviewed script releases or commission a review of the verifier and of `fips205`. |

---

## (d) Open questions

1. Can a committee's FROST key co-sign Cardano transactions for the topic authority, and is a classical key
   hash in the entry acceptable to them until it is dropped?
2. Will every node be required to verify SLH-DSA? Without that, neither node-side authority checks nor
   a consistent quorum are possible (PQF:287 currently says no).
3. Does the CIP accept reader-side signature verification, the version 2 identifier and an event log
   as normative rules, or must these stay implementation choices?
4. Does anything on chain need to read the registry (a committee's vault reading the committee from a
   reference input)? That decides how much the validator must enforce beyond a first guard.
5. May a k-of-n owner consist of the publisher keys, given CIP:587?
6. What do consumers of a committee announcement do on silence, and what can verifiers on other
   chains check? They cannot run a pubsub node, so they need the transferable certificate.
7. Who holds the emergency keys, where are they pinned, and how does this relate to IOG's emergency
   plan due in March 2027?
8. Is the SP 800-230 initial draft acceptable for a recovery key before the final text, and when is
   the final text expected? NIST's page gives no date.
9. When does Leios reach mainnet relative to post-quantum certificates? From that point validator-only
   enforcement gives nodes nothing.
10. Does the indexer return the complete witness set and auxiliary data for every transaction? The
    reader's Koios path is unverified against a live instance (`SRC/chain/koios.rs:7`).
11. Should a topic's identifier and authority log be portable to a new deployment, so that a future
    validator change does not rename every topic?
12. With a five-day epoch under the ledger-nonce beacon, are the rotation gap of H-4c and a two-epoch
    retention acceptable for a committee?
13. What is the measured cost of the complete transaction at 16.5M, and what is the largest publisher
    list v1 will support?
14. Has part 2 of the memory increase been resubmitted? I found no sign of it; a direct query of
    current protocol parameters settles it.

---

## Sources opened

Primary sources fetched on 16 December 2026 (copies of the downloaded files are in `/tmp/pqreview/web/`):

- CIP-0206, "ML-DSA and SLH-DSA Signature Verification Builtins": <https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CIP-0206/README.md>
- CIP-0112 (observe script type): <https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CIP-0112/README.md>
- CIP-0153 (builtin `Value` type): <https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CIP-0153/README.md>
- CPS-0027: <https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CPS-0027/README.md>
- Plutus `PlutusCore/Data.hs` (`encodeData`): <https://raw.githubusercontent.com/IntersectMBO/plutus/master/plutus-core/plutus-core/src/PlutusCore/Data.hs>
- cardano-ledger, Alonzo `Rules/Utxo.hs` (collateral): <https://raw.githubusercontent.com/IntersectMBO/cardano-ledger/master/eras/alonzo/impl/src/Cardano/Ledger/Alonzo/Rules/Utxo.hs>
- cardano-ledger, Conway `Rules/Ledger.hs` (withdrawals and DRep delegation): <https://raw.githubusercontent.com/IntersectMBO/cardano-ledger/master/eras/conway/impl/src/Cardano/Ledger/Conway/Rules/Ledger.hs>
- cardano-ledger, Conway `Tx.hs` (reference-script fee): <https://raw.githubusercontent.com/IntersectMBO/cardano-ledger/master/eras/conway/impl/src/Cardano/Ledger/Conway/Tx.hs>
- NIST SP 800-230 initial public draft: <https://csrc.nist.gov/pubs/sp/800/230/ipd>
- FIPS 205: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
- NIST, "Turning Hash-Based Signatures into Distributed Signatures and Threshold Signatures": <https://csrc.nist.gov/pubs/journal/2025/07/turning-hash-based-signatures-into-distributed-sig/final>
- KERI specification (Trust over IP): <https://trustoverip.github.io/tswg-keri-specification>
- Intersect, part 2 of the memory increase (proposal): <https://intersectmbo.org/news/lowering-minpoolcost-and-completing-smart-contract-capacity-increases>
- Governance action, part 1, enacted 18 February 2026: <https://www.cardanocube.com/governance/gov_actions/gov_action1cgdsp7g0rr7wgqp7maptpvx525fxuqwfgm5qe3f5r20ew5x2772sq0m5y83>
- Governance action, part 2, expired 1 September 2026: <https://www.cardanocube.com/governance/gov_actions/gov_action14dr5yg75pchr2sz42djtuflpvx5qnsek29qg7s7cft8lzrqt5vrqqtqntpk?tally=live>
- DRep vote record for part 1: <https://brolloks.github.io/rcada-drep-votes/votes/2026/Increase%20Transaction%20and%20Block%20Memory%20Units%20(Part%201%20of%202).html>

Not reachable from this environment: `api.koios.rest` (blocked by the session's network settings).
