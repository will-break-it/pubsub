# pubsub-node

Rust implementation of the Cardano PubSub node: the reference implementation of [CIP-0201](../docs/cip/README.md), and the prototype behind its experiments. It runs the protocol-core state machine deterministically (prototype node and simulator share the same pure transitions), configures the five evaluated dissemination models, and drives the experiment sweeps. The protocol design itself lives in the parent repo under `docs/` and `formal_spec/`.

## Status

The node has two protocol profiles, chosen at construction.

- **The CIP profile** is the reference implementation of CIP-0201 (feature 018). Keys are Ed25519, and a publisher may also sign with SLH-DSA-SHA2-128s in a build with the `pq-signatures` feature. The registries and each epoch's randomness are read from a chain: a local devnet, or an indexer in a build with the `indexer` feature. The node speaks the CIP's link handshake over TCP, recovers missing messages from its peers, and runs as a process with a local interface. How it meets each MUST of the CIP is in [`correspondence.md`](specs/018-cip-reference-node/correspondence.md), and what it found missing or ambiguous in the CIP is in [`cip-feedback.md`](docs/cip-feedback.md). The contracts are not written: what the node asks of them is in [`contract-requirements.md`](docs/contract-requirements.md).
- **The prototype profile** is the one the experiments run. Signing is a mock scheme and both registries are held in memory; its rule-by-rule correspondence, at an earlier commit, is in [`cip-correspondence.md`](docs/cip-correspondence.md).

To run nodes, read [`running-a-devnet.md`](docs/running-a-devnet.md), [`configuration.md`](docs/configuration.md) and [`local-interface.md`](docs/local-interface.md). The spec-driven feature list lives in [`specs/`](specs/).

## For contributors

1. Read the [project constitution](.specify/memory/constitution.md) — five principles governing implementation work in this directory. Read this before authoring code or specs.
2. Read [`CLAUDE.md`](CLAUDE.md) for the Spec Kit feature-development workflow and the manual branch step required in this layout.
3. Background on the protocol: [`docs/`](../docs/) holds the design synthesis, gap analysis, and extension proposals; [`formal_spec/`](../formal_spec/) holds the Quint and PRISM models.

## Spec Kit workflow

Features flow through:

    /speckit-specify  →  /speckit-plan  →  /speckit-tasks  →  /speckit-implement

Before each `/speckit-specify`, cut the feature branch manually (Spec Kit can't auto-create it in this nested layout — see [`CLAUDE.md`](CLAUDE.md) for the rationale):

    ls specs/                              # peek at the next available number
    git checkout -b NNN-<short-name>       # e.g. 001-minimal-node-scaffold
