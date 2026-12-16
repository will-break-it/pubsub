# Post-quantum design options for pubsub: the three open gaps

> **Provenance.** Kept verbatim as a record of how the design was reached (research, 2026-12-15). Paths under `/home/user/pubsub/` are this repository; `/tmp/pqx/repo` is a clone of [input-output-hk/cardano-pq-explorations](https://github.com/input-output-hk/cardano-pq-explorations) at commit 87cfed6; other `/tmp/` paths were working copies in the research environment. The current design is [`../design/DESIGN.md`](../design/DESIGN.md).

Research date: 2026-12-15. Scope: the three gaps left by Appendix F / ADR 0065 / ADR 0066. Nothing under `/home/user/pubsub` was changed.

## Summary

- **Gap 1 (on-chain authority is Ed25519).** It can be closed without waiting for Cardano. Recommended: a *reader-enforced SLH-DSA authorisation chain* on the topic entry (every policy update carries a signature by the previously listed PQ owner key; every node checks it off chain), plus the zero-cost habit of never-exposed, single-use owner key hashes today. A hash-based one-time signature (WOTS+) checked inside Plutus V3 looks affordable by my estimate (about 5% of the per-transaction CPU budget) but is unmeasured and has no audited implementation.
- **Gap 2 (handshakes).** Session v1 does not encrypt payloads, so harvest-now-decrypt-later does not apply; forged authentication is not retroactive. The handshake change can wait. What cannot wait is a *write-once hash commitment to a PQ node identity key* in the node registration, because after a break the Ed25519-controlled registry can no longer be trusted to introduce one.
- **Gap 3 (threshold).** Threshold SLH-DSA is not practical and a 2026 result shows it cannot be made cheap in a black-box way. For a 12-of-16 committee the hash-only answer is simply **k distinct SLH-DSA signatures** (about 94 kB for 12): no new cryptography, and for the first step no wire or CIP change. Threshold ML-DSA now exists in papers (2026) but is unstandardised and lattice-based.
- **Hash-only vs lattice.** The conservative (Bitcoin-style) position holds up well for pubsub: sizes are tolerable for alert/governance traffic, and the one thing hash-based schemes cannot do (compact threshold signatures) pubsub can do at protocol level. Lattice is reasonable only where a later break is not retroactive and it runs in hybrid with today's curves (link key agreement).
- **Deadline that matters:** the datum layouts. They are "not final and no deployment exists"; the fields below should go in before mainnet.
- Cardano's own path: CIP-0206 is `Proposed` with no implementors; the December 2026 migration roadmap is an unpublished draft with no dates. Do not depend on either.

## How to read the hash-only vs lattice question

The owner's observation is accurate. The Bitcoin work I read argues for hash-based signatures because they "rely solely on the security of hash functions", which Bitcoin already depends on (Kudinov and Nick, ePrint 2025/2203; bitcoindev thread, December 2025). The SHRINCS draft (August 2026, a BIP pull request announced 2026-12-10) is hash-only. BIP-360 (P2MR, Draft, v0.12.1) deliberately adds no signature scheme and only removes the exposed key path. The opposing voices in the same threads want lattice or isogeny schemes for exactly the features hashes lack: key derivation, aggregation, multisignatures. Ethereum's consensus work points the same way as Bitcoin (hash-based leanXMSS/leanSPHINCS with SNARK aggregation), while, according to CIP-0206's rationale, its execution layer is also getting ML-DSA precompiles (EIP-8355; I did not open the EIP itself).

Applied to pubsub:

| Property | Hash-based (SLH-DSA, WOTS+, XMSS) | Lattice (ML-DSA, ML-KEM, Raccoon-style) |
| --- | --- | --- |
| Assumption | Hash preimage/collision resistance only; pubsub and Cardano already need it for message hashes, key hashes, transaction ids | Module-LWE/SIS; standardised 2024, younger and more structured |
| Sizes | 32 B key, 7,856 B signature (128s); 3 to 4 kB with limited-use parameter sets (NIST SP 800-230 draft, Bitcoin variants) | 1.3 kB key + 2.4 kB signature (ML-DSA-44) |
| Signing cost | 0.28 s measured in this repo (ADR 0065) | Sub-millisecond |
| Threshold / aggregation | No efficient threshold (impossibility result, ePrint 2026/2194); aggregation only via STARKs | Threshold schemes exist in papers; none standardised |
| Key exchange | Not possible | ML-KEM |

Conclusion used in the rest of this report: **hash-only for everything that anchors authority or must stay verifiable for years** (publisher signatures, authority chain, registry commitments, node identity root); **lattice only in hybrid with X25519/Ed25519 and only for ephemeral link security**, where a later lattice break costs nothing retroactively and leaves the system no worse than today.

## Gap 1: on-chain authority is Ed25519

### What the attacker gets

A topic `owner`, a node `operator` and the parameter `authority` are Cardano credentials. A key hash hides the key until its first witness; after that the public key is on chain forever. An attacker who recovers an owner key can spend the topic entry and write its own SLH-DSA key into the publisher list. The validators cannot stop it (they see a valid witness) and the reader "takes it as enforced" (contract-requirements, T1).

Two attacker strengths are worth separating. Babbush et al. (Google, March 2026) estimate under 500,000 physical qubits and "minutes" on fast-clock hardware for 256-bit ECDLP, which makes *on-spend* attacks on mempool transactions conceivable, not only attacks on long-exposed keys. And a machine that breaks one long-lived key per day cannot yet take over Cardano consensus (many pool keys, rotating KES), so an application-level defence has real value in that early window. Against a machine that can break consensus keys at will, only measures that do not trust the ledger help.

### Options

| Option | Security assumption | Size / cost | Maturity | What changes |
| --- | --- | --- | --- | --- |
| A. Never-exposed, single-use owner key hashes: hand `owner` to a fresh key hash in every update; fund fees from unrelated keys; parameter `authority` = none | Blake2b-224 preimage, plus the attacker not winning the mempool race (short-exposure) | None | Practice, usable today; same idea as BIP-360 and Buterin's 2024 emergency plan | Nothing in pubsub. Documentation only. Does not work for node operators as specified: the operator key hash must be a required signer at registration and at handover, so it is exposed at once |
| B. Reader-enforced PQ authorisation chain: datum carries `pq_owner` (alg_id, key) and, on each update, `(seq, SLH-DSA signature by the previous pq_owner over deployment ‖ topic_id ‖ seq ‖ new policy ‖ next pq_owner)`; every node verifies; an update without it is ignored and the last authorised state stands | Hash-only. Independent of Cardano witnesses, validators and builtins | +7.9 kB datum per PQ-owned topic: about 35 ADA extra min-UTxO locked (my computation from `utxoCostPerByte` 4310) and about 0.35 ADA fee per update. One 0.3 to 0.9 ms verification per update per node | Design only. Primitives already shipped (`fips205`). Conceptually KERI's key event log; Kiayias (IOG, 2026-12-04) recommends exactly a separate conservative key for authorising updates | Topic datum layout; new reader rule (call it T8); snapshot digest covers `pq_owner` and `seq`; nodes persist a per-topic high-water `seq` (rollback protection); CIP registry schema and reader rules; contract requirement "validator preserves the fields, cannot check them". No Cardano change |
| C. Hash commitment to the next key (pre-rotation) enforced by the validator: every spend must rotate `owner` to a new commitment | Hash preimage + short-exposure race | 28 to 32 B | Simple; KERI v1.1 specifies the pattern | Validator rule T2 strengthened; otherwise as A. Formalises A |
| D. Owner is a script credential that verifies a WOTS+ one-time signature in Plutus V3 with existing hash builtins; datum commits to the next one-time key | Hash-only for the authorisation, plus trust that the ledger executes scripts (Cardano consensus is still Ed25519/KES/VRF) | My estimate from the published cost model: n = 32, w = 16, Blake2b-256: about 500 hashes, 0.4 to 0.7 × 10⁹ CPU steps (limit 10 × 10⁹), 1.3 to 3 M memory units (limit 16.5 M), 2,144 B signature, roughly 0.2 to 0.3 ADA extra fee. **Approximate, not measured** | No Cardano implementation found. Precedents elsewhere: Solana Winternitz Vault (January 2025), WOTS via OP_CAT in Bitcoin script (2025, about 7.2 kB witness), SPHINCS-style verifiers on the EVM (94k to 276k gas). One-time keys carry a reuse risk | No reader change for topics (the reader never checks the owner's signature). The script must sign a statement built from the spent output reference and the continuing datum, not the transaction id (the redeemer is inside the id's commitment, so signing the id is circular). Node operators as scripts need the creation guard of contract-requirements section 6 |
| E. Verify SLH-DSA-SHA2-128s itself in Plutus V3 today (no builtin) | As D, stateless, so no one-time-key risk | My estimate: about 2,100 SHA-256 calls, 2.3 to 3.5 × 10⁹ CPU steps, 5 to 13 M memory units (the upper end is close to the 16.5 M limit), 7,856 B redeemer in a 16,384 B transaction, about 1 ADA. **Approximate, not measured** | Unproven. Needs a prototype before any claim | As D |
| F. CIP-0206 builtins (`verifySlhDsaSignature`, `verifyMlDsaSignature`) | Hash-only or lattice, plus ledger trust | One builtin call | CIP-0206 is on the CIPs master branch with status Proposed and `Implementors: []`; needs a hard fork; reviewers raised size, costing and "quantum agility" doubts; no Plutus-team review visible | Validators check the statement of option B on chain; proof of possession for publisher keys becomes possible |
| G. Ledger-level PQ witnesses (Cardano migration, "verify old, sign new") | Whatever Cardano picks | Unknown | 50-page draft circulated to core developers and Intersect, not public, no cutoff date (reports of 2026-12-03); CPS-0030 open; an ML-DSA-44 KES leaf proposal (PR 1341) in triage with objections | Credentials become PQ natively; pubsub follows |
| H. Frozen snapshot / pinned checkpoint (ADR 0066, built) | Social agreement on a digest | None | Built, opt-in | Already there. Fallback when the chain itself cannot be trusted; F-D4 (who names the checkpoint) is still open |
| I. No authority: immutable parameter output; topics whose owner cannot be spent, with key succession signed in-band by the publisher | Hash-only | None | Simple, loses revocation | CIP would need an in-band succession message for immutable topics |

Lamport signatures are a poor fit: at 256-bit digests a signature plus the unrevealed half of the public key is about 16 kB, the whole transaction limit. WOTS+ is the right one-time scheme on Cardano.

### Recommendation

1. **Now:** adopt A as written practice (fresh owner key hash per update, no reuse, parameter authority none or a never-used key hash).
2. **Before mainnet:** specify B as an optional per-topic mode and put its fields into the datum layout. It is the only option that holds whether or not Cardano's own keys, scripts or history can still be trusted, it uses only the scheme the node already ships, and it has no one-time-key state. Define the signed statement once so that a validator can check the *same bytes* later (D, E or F): one statement, two enforcement points.
3. Treat D/E as an experiment: write the Aiken verifier, measure, then decide. Until measured, my budgets are estimates.
4. Keep H for chain-level failure.

Limits of B, stated plainly: an attacker with the Ed25519 owner key can still spend or destroy the entry's output. Integrity holds (nodes keep the last authorised policy) but the legitimate owner loses the UTxO. So B needs a re-anchoring rule: for a PQ-owned topic, lineage is the signature chain, and a new output carrying `topic_id` with a valid `seq + 1` authorisation continues the topic wherever it sits; the earliest on chain wins. That is a real change to how the reader identifies an entry and needs its own design pass.

## Gap 2: node handshakes are Ed25519 / X25519

### What actually matters

- **Confidentiality: nothing to protect.** ADR 0057: "Payloads are not encrypted in session version 1", and the CIP provides no confidentiality. Harvest-now-decrypt-later does not apply.
- **Authentication: no retroactive harm.** A recorded handshake cannot be forged into after the fact. Cloudflare's 2025 survey makes the general point: key agreement is urgent, signatures are less urgent but take longer to migrate. Signal's PQXDH made the same split (PQ secrecy, classical authentication).
- **What an attacker with a node key gains:** impersonation of a registered node, hence eclipse, censorship and withheld messages. It cannot forge messages of SLH-DSA publishers. With X25519 broken in real time it could also inject frames into a live session.
- **The dependency on gap 1:** the node entry (endpoints, topics) is controlled by an Ed25519 operator key. PQ handshakes alone do not stop an attacker from re-pointing a node's endpoints.

### Sizes and CPU

Current handshake: 129 + 96 + 64 = 289 bytes, two Ed25519 signatures, one X25519 exchange.

| Building block | Bytes | CPU | Source |
| --- | --- | --- | --- |
| X25519 | 32 + 32 | 19,000 ops/s | Cloudflare, 2024 |
| ML-KEM-768 | 1,184 key + 1,088 ciphertext | 29,000 (client) / 45,000 (server) ops/s | Cloudflare, 2024 |
| X25519MLKEM768 (TLS) | 1,216 + 1,120 | as above | IETF; the datatracker shows the draft became RFC 10024 |
| Ed25519 | 32 key, 64 signature | baseline 1 / 1 | Cloudflare, 2024 |
| ML-DSA-44 | 1,312 key, 2,420 signature | sign 4.8×, verify 0.5× Ed25519; about 0.84 ms reference verify | Cloudflare, 2024; CIP-0206 |
| FN-DSA-512 (Falcon) | 897 key, 666 signature | sign 8×, verify 0.5× | Cloudflare, 2024. FIPS 206 draft still unpublished in April 2026 (NIST pqc-forum) |
| SLH-DSA-128s | 32 key, 7,856 signature | sign 8,000×, verify 2.8× Ed25519; 0.28 s sign and 0.3 ms verify measured in this repo | Cloudflare, 2024; ADR 0065 |
| SLH-DSA-128f | 32 key, 17,088 signature | sign 550×, verify 7× | Cloudflare, 2024 |

### Options

| Option | Security assumption | Handshake size / cost | Maturity | What changes |
| --- | --- | --- | --- | --- |
| A. Wait; change nothing until a break is near | Ed25519 / X25519 | 289 B | Today | Nothing. Risk: no trustworthy way to introduce PQ identities once Ed25519 is broken |
| B. Write-once commitment to a PQ identity key in the node registration (`pq_id`: alg_id + 32 B) | Hash-only | 34 B on chain, about 0.15 ADA min-UTxO | Trivial | Node datum; validator rule N2 ("unchanged"); reader keeps the first value of a lineage; CIP schema. No handshake change |
| C. Hybrid key agreement X25519 + ML-KEM-768 | Secure if either holds | +2,272 B (total about 2.6 kB); CPU lower than X25519 itself | Standard in TLS; PQ Noise (CCS 2022) gives the Noise-pattern treatment | Session version 2; new dependency (an ML-KEM crate). Alone it adds little, since payloads are public and Ed25519 still authenticates |
| D. Hybrid signatures Ed25519 + ML-DSA-44 | Lattice (plus Ed25519 until broken) | +4,840 B signatures; keys via registry or a certificate | FIPS 204 final | 1,312 B key per node on chain (about 5.7 ADA) or a commitment plus in-band key |
| E. Hybrid signatures Ed25519 + SLH-DSA-128s by the PQ identity key | Hash-only | +15,712 B (total about 18.3 kB with C); 0.28 s signing per side per handshake | FIPS 205 final; crate already in the tree | Session version 2. The responder must stop signing for an unauthenticated peer: today `Responder::reply` signs before the initiator has proven anything (ADR 0057, step 3), which at 0.28 s per signature is a CPU-exhaustion lever. Initiator signs first |
| F. Per-epoch certificate: the SLH-DSA identity key signs once per epoch a short-lived handshake key (ML-DSA-44 key, or an ML-KEM key used KEMTLS-style, or a Merkle root of one-time WOTS+ keys held only in memory) | Root hash-only; per-handshake key lattice (first two) or hash-only (third) | One 7,856 B certificate per peer and epoch, cacheable; per handshake 2.4 kB (ML-DSA) or 1.1 kB (KEM) or about 2.2 kB + path (WOTS+) | KEMTLS is published (CCS 2020: under half the bandwidth, almost 90% less server CPU than signed PQ TLS). The WOTS+ variant is a custom construction and would need review | Session version 2 plus a certificate message |

### Recommendation

- **It can wait, with one exception.** Do B before the datum layout freezes. It costs 34 bytes, uses only a hash, and turns a later handshake migration from "trust the Ed25519 registry at the worst possible moment" into "reveal the key that was committed years earlier". Let the same PQ key authorise updates to the node entry (the node-registry analogue of gap 1, option B), which closes the endpoint re-pointing hole.
- **Design session version 2 now, activate later:** C for key agreement (hybrid, no regret, needed because no hash-only key exchange exists and frame keys must survive a real-time X25519 break) and E for identity (hash-only, nothing new to trust). pubsub opens tens of links per epoch, not thousands per second, so 18 kB and 0.3 s per handshake are affordable; the constraint is the signing order, not the size. Move to F only if handshake rates grow.
- D (ML-DSA) is the pragmatic alternative if the owner accepts lattice for ephemeral authentication; in hybrid it is never weaker than today.
- The Hello already carries a `session_version` byte; make sure an unknown version is refused cleanly so version 2 can be introduced beside version 1.

## Gap 3: no practical threshold SLH-DSA

### State of the art (December 2026)

- **Threshold SLH-DSA.** Kondi and Kumar (ePrint 2026/2194, presented at NIST MPTS 2026) prove that threshold signing of standard hash-based signatures (XMSS, SLH-DSA; Winternitz even for two parties) cannot treat the hash as a black box: the parties must evaluate the hash circuit inside MPC. Reported costs: about 85 minutes per SPHINCS+ signature under general MPC (estimate quoted by Kudinov on bitcoindev); one-round threshold XMSS from threshold FHE at 0.69 s online, with SPHINCS+ about 100 times slower (ePrint 2026/2360; note that threshold FHE brings a lattice assumption for key secrecy during signing); two-party SLH-DSA-128f in 2.09 s with a GPU per party and stateful signers (Aker, ePrint 2026/2899); PRAWNS (ePrint 2026/2142) thresholdises WOTS/XMSS/FORS via threshold PRFs but has no efficient DKG and does not apply to SLH-DSA. All 2026 preprints.
- **Threshold ML-DSA.** Output verifies under unmodified FIPS 204. Celi et al., "Efficient Threshold ML-DSA" (USENIX Security 2026): up to 6 parties. Quorus (USENIX 2026) and Quorus 2.0 (preprint, November 2026): any number of parties, honest majority (t < n/2), 4 online rounds, under a second across continents for tens of parties. My reading is that the honest-majority bound does not cover a 12-of-16 policy, which must stay safe against 11 colluders. A single-author arXiv preprint (2601.20917) claims arbitrary thresholds up to 17 signers; unreviewed.
- **Other lattice threshold schemes (own verifier).** Threshold Raccoon (Eurocrypt 2024): 13 KiB signatures, up to 1,024 signers. Ringtail (IEEE S&P 2025): two rounds, 13.4 kB, t ≤ 1,024, plain LWE.
- **Standards.** NIST IR 8214C (January 2026) is a call for reference material, not a standardisation: complete packages were due 2026-10-19, an initial report is expected around 2027, and NIST commits to no standard. Categories exist for ML-DSA (N1.4) and hash-based signatures (N1.5).

### Options

| Option | Security assumption | Size / cost | Maturity | What pubsub has to change |
| --- | --- | --- | --- | --- |
| A. k-of-n distinct SLH-DSA publishers, quorum counted by subscribers: each member is an ordinary listed publisher with its own stream; an application accepts a payload once k listed members have published it | Hash-only; each signer identifiable | k × (7,856 B + payload); 12 of 16 is about 94 kB of signatures; signing in parallel, 0.28 s each | Usable today | **Nothing on the wire.** "One signature per message" holds. A subscriber-library convention (payload digest, member set, k). Optional: a `quorum` number in the restricted policy so k is authenticated by the registry (datum and CIP schema) |
| B. Quorum-certificate message: one message, k (member index, signature) pairs, verified by every relaying node | Hash-only | About 94 kB + payload per message for k = 12; 12 verifications (about 4 to 11 ms) before relay | Design only | Message version 3; "one signature per message" becomes "one per signer, k signers"; stream identity (topic, committee) in place of (topic, key); a committee entry in the publisher list; `MAX_ENCODED_LEN` roughly doubles (frame limit of 1 MiB still holds); rate limits before verification; CIP change |
| C. Threshold ML-DSA (Quorus-style or successor) | Lattice | One 2,420 to 3,309 B signature; interactive signing | Papers and preprints, 2026; unaudited; no standard | Small for pubsub: accept `alg_id` 1 or 2 from CIP-0206 for publishers under message version 2. All complexity sits with the committee |
| D. MPC / FHE threshold SLH-DSA | Hash-only for verifiers (FHE adds lattice for key secrecy) | Seconds to hours per signature; GPUs or heavy MPC | Research | None (standard signature) |
| E. Stateful XMSS / LMS (optionally thresholdised: Kelsey-Lang-Lucks with a trusted dealer, PRAWNS, FHE-XMSS) | Hash-only | About 1 to 2.5 kB signatures | LMS/XMSS standardised (SP 800-208, hardware modules, no key export; revision pending); RFC 10033 (September 2026) on state and backup; threshold variants are research | New `alg_id` (CIP-0206 excludes stateful schemes). The node's local publication path re-signs on conflict "because SLH-DSA is stateless" (ADR 0065, W42-1) and would need a true reservation. Reuse of one state forges signatures |
| F. STARK aggregating k signatures into one proof | Hash-only (proof soundness partly conjectured depending on parameters) | leanMultisig: 1,400 leanXMSS signatures in 1.15 s on an M4 Max, proof about 360 KiB; earlier work 100 to 200 kB for thousands of signatures | "Not (yet) production ready", unaudited; uses SNARK-friendly signatures, not FIPS 205 | New proof-carrying message type and a verifier in every node. **For k = 12 the proof is larger than the 12 raw signatures**; it pays only for hundreds of signers |
| G. One committee key in an HSM, with backup and operator quorum on the device | Hash-only, plus trust in the device and its administrators | One 7,856 B signature | Operational; SLH-DSA support in certified modules is recent (unsourced, approximate) | Nothing. Not a threshold: whoever controls the device signs |
| H. Classical threshold in series with PQ: the FROST Ed25519 signature rides in the payload, a single SLH-DSA key signs the message | Threshold only while Ed25519 stands; single key afterwards | +64 B | Usable today (suggested for Bitcoin by Maxwell) | Nothing; application convention |

### Recommendation

- **Use A.** It keeps hash-only assumptions, needs no new cryptography, gives accountability (each signer is visible), and its cost is irrelevant for the traffic it is meant for. For a committee's successor/retirement announcement, a message sent perhaps once, 12 signatures of 7.9 kB are a non-issue. Each of the 16 operators holds its own SLH-DSA key, listed on the topic; the announcement counts when 12 have published the same payload. The member keys should be listed (or committed) well before any break.
- Add the optional `quorum` field to the restricted policy before mainnet so k is part of the authenticated registry state and not an out-of-band convention.
- Consider B only if nodes, not applications, must refuse to relay sub-quorum content.
- Do not build C into the protocol now. Allowing ML-DSA `alg_id`s later is a small change if a publisher explicitly wants a lattice threshold key; the publisher bears the risk.
- Reject F for committees of this size and E unless a publisher has a hardware module that manages state.

The dependency on gap 1 is direct: the 16 member keys live in the publisher list, so the committee is only as strong as the authority that edits the list. With gap 1 option B, the committee itself can be the `pq_owner` quorum.

## Phased path forward

**Now (no CIP change)**
- Write down the key-hygiene rule: single-use, never-exposed owner key hashes; parameter authority none.
- Document the k-of-n quorum convention for committee publishers and try it with a committee-shaped 12-of-16 test topic.
- Prototype WOTS+ and SLH-DSA-128s verification in Aiken to replace my budget estimates with measurements.
- Record the session-version negotiation behaviour; move the responder's signature after the initiator's in the version 2 sketch.

**Before mainnet (datum layouts freeze; CIP change PRs)**
- Topic entry: `pq_owner`, `seq`, authorisation signature; reader rule T8 with sticky last-authorised state, high-water mark and re-anchoring.
- Node entry: write-once `pq_id` commitment; the same key authorises node-entry updates.
- Restricted policy: optional `quorum`.
- Specify session version 2 (X25519 + ML-KEM-768, Ed25519 + SLH-DSA identity), built behind a feature, off by default.
- Decide how frozen mode treats authorised updates (they are self-authenticating and could travel in band; F-D6).

**When Cardano adds PQ builtins (CIP-0206 or a successor, hard fork)**
- Registry validators check the same authorisation statement on chain; the reader rule stays as defence in depth.
- Proof of possession for publisher keys at listing.
- Optionally accept ML-DSA `alg_id`s for publishers that ask for them.
- When ledger witnesses themselves become PQ, operators and owners migrate credentials and the single-use-key practice can be relaxed.

**CRQC-near (trigger to be agreed: for example the NIST IR 8547 dates of 2030 deprecation and 2035 disallowance cited in CIP-0206, or a credible demonstration)**
- Make session version 2 mandatory; refuse version 1.
- Ignore Ed25519-only authority changes on PQ-owned topics (already the rule) and warn on topics still listing Ed25519 publishers.
- Rehearse the pinned-checkpoint procedure; settle who names a checkpoint (F-D4).
- A committee publisher publishes its successor announcement under the k-of-n SLH-DSA quorum.

## Open questions

1. Re-anchoring for PQ-owned topics changes entry identity from UTxO lineage to signature chain. Is that acceptable to the CIP's "one script output per topic" model, and how are competing outputs ordered and garbage-collected?
2. Where should the 7,856-byte authorisation live: in the datum (simple, about 35 ADA locked) or elsewhere the reader can see (metadata needs indexer support)? Would a limited-use SLH-DSA parameter set (SP 800-230 draft, 2²⁴ signatures) be acceptable once final, given CIP-0206 names only 128s?
3. Real Plutus V3 budgets for WOTS+ and SLH-DSA verification. My figures are estimates from the cost model in the Plutus repository, assuming 25 to 60 machine steps per hash iteration; mainnet's cost model may differ.
4. Does Quorus-style honest-majority threshold ML-DSA really exclude 12-of-16, as I read it? Relevant only if the lattice route is ever wanted.
5. Node operators: the operator key is exposed at registration by design. Is a script or PQ-authorised operator wanted, and does the creation guard (contract-requirements section 6) come first?
6. Quorum semantics for option A: exact payload equality or a digest field; what a subscriber does with a split committee; how membership changes interact with the retention window.
7. Governance: the trigger for the CRQC-near phase and the checkpoint authority (F-D4) remain undecided.
8. I could not read the 50-page Cardano migration draft (not public) or confirm whether PR 1300 was formally merged; the CIP text is on master with status Proposed, while a news report of early December called it unmerged.

## Sources

Only pages opened during this research. Repository documents read: `specs/018-cip-reference-node/design/post-quantum-frozen.md`, ADRs 0057, 0065, 0066, `docs/contract-requirements.md`, `docs/cip-feedback.md`, `docs/cip/README.md` (relevant sections).

Cardano
- CIP-0206, ML-DSA and SLH-DSA Signature Verification Builtins: https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CIP-0206/README.md
- CPS-0027, Approaches to post-quantum signatures: https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CPS-0027/README.md
- CPS-0030, Quantum-secure settlement layer: https://raw.githubusercontent.com/cardano-foundation/CIPs/master/CPS-0030/README.md
- CIPs PR 1300: https://github.com/cardano-foundation/CIPs/pull/1300
- CIPs PR 1341 (ML-DSA-44 KES leaf): https://github.com/cardano-foundation/CIPs/pull/1341
- Roadmap reports: https://altcoinbuzz.io/cardano-post-quantum-roadmap-draft and https://crypto.news/cardano-post-quantum-migration-roadmap/
- IOG, Cardano Vision 2026 research programme: https://www.iog.io/news/cardano-vision-2026-the-research-program-securing-cardano
- Kiayias, Threats against cryptography and the case for agility: https://www.iog.io/news/threats-against-cryptography-and-the-case-for-agility
- Plutus builtin cost model: https://raw.githubusercontent.com/IntersectMBO/plutus/master/plutus-core/cost-model/data/builtinCostModelC.json and CEK machine costs: https://raw.githubusercontent.com/IntersectMBO/plutus/master/plutus-core/cost-model/data/cekMachineCostsC.json
- Protocol parameters: https://cardano-course.gitbook.io/cardano-course/handbook/protocol-parameters-and-configuration-files/protocol-parameters ; memory limit changes: https://www.intersectmbo.org/news/improving-smart-contract-capacity-parameter-updates-enter-cardano-testnet and https://intersectmbo.org/news/lowering-minpoolcost-and-completing-smart-contract-capacity-increases ; (a third page, https://www.lidonation.com/en/posts/max-tx-ex-steps, gave 1 billion steps, which contradicts the 10 billion in the `cardano-cli` output above; I used 10 billion)

Bitcoin
- BIP-360 (P2MR): https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- Kudinov and Nick, Hash-based Signature Schemes for Bitcoin: https://eprint.iacr.org/2025/2203
- bitcoindev, Hash-Based Signatures for Bitcoin's Post-Quantum Future: https://groups.google.com/g/bitcoindev/c/gOfL5ag_bDU
- bitcoindev, SHRINCS first draft: https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8
- Blockstream, SHRINCS: https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/
- bitcoindev, P2MR + PQ opcode prototype: https://groups.google.com/g/bitcoindev/c/Zq8d4cpe_-k
- bitcoindev, OP_CAT Enables Winternitz Signatures: https://groups.google.com/g/bitcoindev/c/Zx_NMqZH65Y

Ethereum, Solana, other chains
- Ethereum PQ updates: https://pq.ethereum.org/blog/snark-aggregation/
- leanMultisig: https://github.com/leanEthereum/leanMultisig
- SPHINCS- on the EVM: https://ethresear.ch/t/sphincs-minus-efficient-stateless-post-quantum-signature-verification-on-the-evm/25165
- Buterin, quantum emergency hard fork: https://ethresear.ch/t/how-to-hard-fork-to-save-most-users-funds-in-a-quantum-emergency/18901
- Solana Winternitz Vault: https://thequantuminsider.com/2025/01/04/solana-takes-a-step-toward-pqc-era-with-quantum-resistant-vault/

Threshold and aggregation
- Efficient Threshold ML-DSA: https://eprint.iacr.org/2026/013
- Quorus: https://eprint.iacr.org/2025/1163 ; Quorus 2.0: https://eprint.iacr.org/2026/3044
- FIPS 204-Compatible Threshold ML-DSA via Shamir Nonce DKG: https://arxiv.org/abs/2601.20917
- Ringtail: https://eprint.iacr.org/2024/1113 ; Threshold Raccoon: https://eprint.iacr.org/2024/184
- Black-box impossibility for threshold hash-based signatures: https://eprint.iacr.org/2026/2194 and https://csrc.nist.gov/presentations/2026/mpts2026-4b4
- One-Round Threshold XMSS and SPHINCS+ from FHE: https://eprint.iacr.org/2026/2360
- Aker, two-party SLH-DSA: https://eprint.iacr.org/2026/2899
- PRAWNS: https://eprint.iacr.org/2026/2142
- Coalition and Threshold Hash-Based Signatures: https://eprint.iacr.org/2022/241
- Aggregating and thresholdizing hash-based signatures using STARKs: https://eprint.iacr.org/2021/1048
- NIST IR 8214C: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8214C.pdf and https://csrc.nist.gov/news/2026/nist-and-multi-party-threshold-schemes

Standards, handshakes, general
- X25519MLKEM768 for TLS 1.3: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/05/
- Cloudflare: https://blog.cloudflare.com/pq-2024/ , https://blog.cloudflare.com/pq-2025 , https://blog.cloudflare.com/another-look-at-pq-signatures/
- Post Quantum Noise: https://eprint.iacr.org/2022/539 ; KEMTLS: https://eprint.iacr.org/2020/534
- Signal PQXDH: https://signal.org/docs/specifications/pqxdh/
- NIST SP 800-230 draft announcement: https://csrc.nist.gov/news/2026/nist-releases-draft-sp-800-230
- NIST stateful hash-based signatures: https://csrc.nist.gov/projects/stateful-hash-based-signatures ; RFC 10033: https://www.rfc-editor.org/rfc/rfc10033
- FIPS 206 status thread: https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/1HXzjlMUU6Y/m/KNSPqC02BgAJ
- KERI v1.1: https://trustoverip.org/wp-content/uploads/KERI-V1.1-2026-01-21.pdf
- Babbush et al., resource estimates: https://arxiv.org/abs/2603.28846
