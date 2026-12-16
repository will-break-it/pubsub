# On-chain contracts

Aiken validators for the shared services CIP-0201 specifies, with the
post-quantum authority of spec 019 (`pubsub-node/specs/019-post-quantum-authority/`)
built in from the start.

| Validator | Parameters | Role |
|---|---|---|
| `parameter` | one-shot seed output, slot clock | mints the deployment's parameter token once; guards the parameter output (announce, cancel, promote a change with notice) |
| `topic_registry` | deployment, slot clock | mint: the topic creation guard; spend: topic changes |
| `node_registry` | deployment, slot clock, admission | mint: the node creation guard; spend: node update, retire, claim |
| `slhdsa_verifier` | deployment, both registry hashes | withdraw-zero: verifies one SLH-DSA-SHA2-128s signature over the event the registry spend describes |

Each registry is a multi-validator, so the guard token's policy id is the
registry's script hash. An entry's output holds one token named by its
identifier; the node counts only entries that hold it.

`lib/pubsub/` holds the datum and redeemer types (`types.ak`), the event
and identifier preimages (`preimage.ak`), ledger helpers (`ledger.ak`) and
the datum rules (`rules.ak`). The layouts are written out in
`pubsub-node/docs/contract-requirements.md`, section 2.

## Who may create a node registration

The node registry takes an `Admission` parameter, so the choice is made
once per deployment and is part of the script hash:

- `OpenAdmission`: anyone.
- `Admitters { signers, required, opens_at }`: `required` of `signers`
  must sign the creating transaction; with `opens_at: OpensAt { at }`,
  creation is open to anyone once the validity range starts at or after
  slot-time `at`; with `Never` it stays permissioned.

Which of these the first deployment uses is not decided here.

## Post-quantum authority

A topic's `authority` is a key hash, a script hash, or a post-quantum
authority: an SLH-DSA signing key, an optional recovery key, an optional
Ed25519 co-signer and the verifier script's hash. Every change to such a
topic (and to a node with a post-quantum root) is a signed event: the
registry spend checks the event's rules and `seq`, and the verifier,
run as a zero withdrawal in the same transaction, checks the signature
over the event the registry input and its continuation describe.

Budget, measured on the emulator with mainnet limits (16.5M memory, 10B
steps, 16,384 bytes) and a 95th-percentile signature: a set-policy
transaction with 16 publishers uses 58.8% of the memory limit, with 64
publishers 69.4%. The full record is in
`pubsub-node/specs/019-post-quantum-authority/analysis.md`.

## Building

Aiken v1.1.21 with stdlib v2.2.0.

```sh
aiken check   # unit tests: preimages and identifier vectors
aiken build   # writes plutus.json
```

In a session without a terminal, `aiken` can exit with no output; run it
under `script -qec "aiken build" /dev/null`.

## Emulator suite

`emulator/` runs every validator on the Scalus ledger emulator (phase 1
and phase 2) with the preview slot clock and mainnet execution limits:
acceptance cases, the refusal cases of spec 019 (hostile wrapper, second
registry output, expired event, wrong key, missing co-signer and more)
and the budget spike.

```sh
aiken build
cd emulator && npm ci && node suite.mjs   # writes results/results.json
```

`SPIKE_ONLY=1` runs only the budget measurements; `SKIP_SPIKE=1` skips them.
Signing needs Python 3.

## Third-party code

- `lib/slhdsa/fips.ak`, `emulator/slhdsa.py` and
  `emulator/plutus-encoding.mjs` are vendored from IOG's
  cardano-pq-explorations (`experiments/hash-sigs-plutus/`, commit
  87cfed6, Apache License 2.0). The verifier has had no independent
  review yet (spec 019, PQ09.1).
