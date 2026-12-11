# ADR 0061: Local devnet and process tests

**Status**: Accepted
**Date**: 2026-12-11
**Feature**: 018-cip-reference-node (work package WP29, which builds the devnet's tooling: `devnet init | tx | tick | show` and `ctl`; WP30 adds `devnet up` and the process tests, WP36 the recovery scenarios)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 16 and 19; `design/runtime-devnet.md` (appendix E) sections E10, E11, 2.2 and 2.8; `specs/018-cip-reference-node/deviations.md`, WP29

## Context

A node of the CIP profile takes everything it does from a chain: who is
registered, on which topics, who may publish, and when an epoch begins.
To run several nodes on one machine, for an operator who tries the node
and for tests that start real processes, there has to be a chain that
needs no Cardano network, and someone has to act as the operator of its
registries.

On Cardano the registries' validators refuse a transaction that breaks a
rule of `docs/contract-requirements.md`. A local chain has no validators.
Whatever writes to it must keep the rules itself, or the nodes on it are
tested against registries no real deployment could have.

And a test that starts processes has to say when something happens. A
test that waits for real time to pass is slow, and fails when the machine
is slow: what it asserts is a race.

## Decision

1. **A devnet is a directory.** `pubsub-node devnet init --dir D --nodes
   N` writes, into a new or empty directory, the manifest `devnet.toml`,
   the file chain of ADR 0054 under `chain/`, the keys of ghosts and
   publishers under `keys/`, and for each node a directory with its key
   file and its `node.toml`. Every written configuration is checked by
   the same code that reads one (`config::parse`), and a deployment the
   node would refuse (ADR 0063, item 5) is never written. With `--seed`
   every key and the devnet's identifier are derived from the seed, and
   two runs at the same time give the same bytes.
2. **The genesis is the whole deployment, at one slot.** The parameter
   output, one entry for each topic and one for each node and ghost are
   appended at the slot the clock reads when `init` runs. The first
   epoch begins four slots later and its registration cutoff is the slot
   after the genesis, so every entry is in the first snapshot.
3. **The devnet's operator is one credential.** It is every node's
   operator, every topic's owner and the parameters' authority. A
   transaction names it among its signers; the devnet verifies no
   signature and runs no script, so the signer is a claim the builders
   check, not one the chain proves.
4. **The builders keep the validators' rules.** `devnet::tx` builds each
   registry transaction (`register_node`, `update_node`, `retire_node`,
   `claim_node`, `create_topic`, `set_policy`, `announce_end`,
   `cancel_end`) or says which rule it would break (`TxError`): the
   operator among the signers, the notice period, an end only moved
   later, at least one topic, a retention of at least one epoch, a claim
   no earlier than its epoch, a datum that fits. `devnet tx` refuses such
   a transaction with exit code 2 and writes nothing. A property test
   holds the builders to the reader: after any sequence of transactions,
   the operator's view of the registries is the view the node's index
   reads from the same chain.
5. **The time of a devnet can be its log.** With `--clock chain-log`, a
   node's wall clock (`LogClock`) is the slot of the last record of
   `chain.log`, and never goes back. Time passes only when a record with
   a later slot is appended: `devnet tick --slots n`, or a test. A
   transaction is written at the slot of the last record, so the
   operator's transactions do not move the time. Every timer of the
   node that is counted in ticks is counted in slots, so a test drives
   the whole node, its epochs and its recovery, by ticks, and waits on
   what the node reports rather than on time.
6. **`ctl` talks to a running node.** It is a client of the local
   interface (ADR 0060): `status [--watch]`, `wait`, `publish`,
   `publish-signed`, `subscribe`, `gaps` and `shutdown`. It exits 0 when
   done, 1 when there is no node to talk to, 2 for a command it cannot
   use, 3 when the node refused (the refusal's code is printed), and 4
   when the deadline of `wait` or of `publish --retry-ms` passed. A
   publication refused because time has not yet allowed it
   (`catch_up_pending`, `not_participating`) is tried again at every
   change of the node's status, so a test that ticks the log does not
   poll.
7. **Process tests assert on what the nodes report.** They start
   `pubsub-node run` as separate processes and read the status and the
   notification streams; never a log, never a fixed sleep (WP30).

## As built by WP29

`deviations.md`, W29-1 to W29-10, records where the build differs from
the design documents; in short:

- `devnet up` is WP30's, with the process harness it serves (below).
- A retirement makes the deposit claimable from `max(e_wait + delay,
  e_last + 1)`: after the next epoch to start plus the delay, and after
  every epoch whose snapshot may already hold the node active, as the CIP
  has it (W29-3). DESIGN 16.2's "current epoch plus the delay" let a
  deposit go during an epoch the node still served.
- The genesis is written at slot 0, the slot of its start, however long
  it takes to write (W29-4).
- Every `devnet tx` reads the manifest and the registries, builds, and
  writes the transaction and the manifest while it holds the chain's lock
  (`DevnetChain::hold`, `devnet::transact`), so operators that run at once
  are written one after the other, and a transaction is written at the
  slot its rules were checked at (W29-7).
- `devnet tx claim-node` is added; `ctl` takes `--token-file` beside
  `--socket`; `ctl wait` waits for a node that does not listen yet; a key
  file and a token file are exit code 2 (W29-2).
- A publisher key is one per `--publisher alias=<node>`; an alias is 1 to
  32 letters, digits, `-` and `_` (W29-5).
- The chain-log clock, refused by `run` until this package (ADR 0060,
  W28-2), is built (W29-9).

## As built by WP30

`deviations.md`, W30-1 to W30-7, records where the build differs from
the design documents; in short:

- The harness writes to the chain only through WP29's library
  (`devnet::tick`, `devnet::transact`), under the chain's lock, and a
  started node counts once its first status is read (W30-1).
- Thirteen scenarios: the nine of Appendix E 4.4 that are not recovery's,
  `kill_and_restart` and `two_devnets_do_not_mix`; the three recovery
  scenarios are WP36's, and `koios_configuration` is not built (W30-2).
- The gate scenario asserts links sound, and delivery within the
  component of a node that can number its stream: a node whose own picks
  are all ghosts cannot (W30-3).
- Two devnets: a node of one is reached at the address of the other's
  node of the same identity, with both devnets registering the dialling
  nodes, so that only the deployment sets them apart (W30-4).
- `devnet up` runs its children in a process group of their own; a second
  signal kills at once; it ends with 1 once every node has stopped by
  itself (W30-5).
- `tests/devnet_process.rs` runs in 8.6 to 8.9 s on this machine with the
  default parallelism (40 s asked); no scenario takes 3 s alone (W30-6).

## Consequences

- The devnet's registries are as sound as its builders: a transaction
  written by hand to `chain.log`, or by a tool that does not use them, can
  hold an entry no validator would accept, and the nodes read it.
- On a chain-log devnet nothing happens until someone ticks: a lone node
  ends its first catch-up round only when the slots the round is given
  have passed, and publishes only then.
- The tests that start processes are as fast as the nodes, not as slow as
  the slots.
- A devnet is for one machine: its nodes listen on the loopback address,
  every one of them is one source to every other, and the limits of the
  transport are raised in the written files for that.

## Alternatives considered

- **A Cardano testnet or a local Cardano node for the tests.** Rejected:
  it needs a network or a node, real funds or a faucet, and minutes per
  epoch, and the tests could not drive its time.
- **A mock chain inside the test process.** Kept for the in-process tests
  (`MemoryChain`); rejected for the process tests, which test the files a
  node reads and the processes it runs as.
- **Signing the devnet's transactions.** Rejected: nothing on the devnet
  would verify the signatures, and a check nothing performs proves
  nothing. The rules a validator keeps are kept by the builders instead.
- **Ticking the chain-log clock by real time.** Rejected: it would bring
  back the race the chain-log clock exists to remove.
