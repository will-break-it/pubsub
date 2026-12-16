# How the design was reached

**Feature**: 019-post-quantum-authority

| Date | Step | Outcome | Record |
| --- | --- | --- | --- |
| 2026-12-09 | Post-quantum assessment for feature 018 | SLH-DSA publisher signatures, one per message; handshakes stay classical; frozen-snapshot mode (appendix F, ADRs 0065, 0066) | `../../018-cip-reference-node/design/post-quantum-frozen.md` |
| 2026-12-15 | Research on the three gaps appendix F left | Options per gap; hash-only line confirmed; k separate signatures for committees | [`../research/pq-gaps-research-2026-12-15.md`](../research/pq-gaps-research-2026-12-15.md) |
| 2026-12-16 | Comparison with IOG's cardano-pq-explorations | SLH-DSA verifies in Plutus today (measured); ML-DSA does not fit without a builtin; no final Cardano scheme before late 2027 | [`../research.md`](../research.md), R1 and the roadmap table |
| 2026-12-16 | Design v1 | A post-quantum owner credential checked by the validator; a quorum field; a node key commitment | [`../research/design-v1.md`](../research/design-v1.md) |
| 2026-12-16 | Adversarial review of v1 | Right primitive, wrong construction: 3 critical and 7 high findings | [`../research/design-v1-review.md`](../research/design-v1-review.md) |
| 2026-12-16 | Design v2 | Signed authority log verified by every node; verifier scripts; recovery and co-signer; guarded node entries; quorum rules | [`DESIGN.md`](DESIGN.md), ADRs 0067 to 0071 |

## What changed from v1 to v2

| v1 element | v2 | Why (review finding) |
| --- | --- | --- |
| Post-quantum key as a third `Credential` alternative | A separate `Authority` type with signing key, recovery key, co-signer and verifier | Credential uses would all become special cases (L-1); no recovery (H-6) |
| Statement over the spent input and the serialised continuing output | Event over protocol fields with sequence, previous and next datum hash, expiry | Not checkable by nodes without porting ledger code, unusable off chain, no order or expiry (C-2) |
| Validator enforces, nodes trust it | Nodes verify every event and keep high-water marks | Nodes read through an indexer and never see a validator run (C-1) |
| SLH-DSA verifier inside the registry validator | Separate verifier script, withdraw-zero | A validator change is a new deployment with new topic ids (C-3) |
| Anyone may build the transaction around a signature | Exactly one registry input and at most one output, and further MUST rules | A second registry output could hijack the entry (H-1) |
| Write-once `pq_id` commitment | Registered root key with proof of possession guarding every change | The commitment could be replaced and was never proven (H-3) |
| Quorum counted on byte-identical payloads | Per policy version, SLH-DSA members only, equivocation rule, delivery on arrival, certificate by reference, heartbeats | Union attacks, forgeable Ed25519 votes, CIP delivery rule, size limit (H-4) |
| Shamir-shared offline owner key | Signing key plus cold recovery key plus optional classical threshold co-signer | Rebuilding exposes the seed; weaker than FROST today (H-5) |
| Budget at 17.5M memory | 16.5M; one authority signature per transaction | The increase to 17.5M expired (H-7) |
| Extensions said to be additive | Extensions are new verifier scripts or node changes | Same as C-3 |

## Kept from v1

SLH-DSA-SHA2-128s as the authority primitive; a reader-visible post-quantum
key in the datum; the quorum field; per-member publisher streams.
