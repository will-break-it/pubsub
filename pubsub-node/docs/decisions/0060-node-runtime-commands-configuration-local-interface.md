# ADR 0060: Node runtime: commands, configuration and the local interface

**Status**: Accepted
**Date**: 2026-12-10
**Feature**: 018-cip-reference-node (work package WP25; the local publish path and the status were built by WP26; the local interface is built by WP27, the runtime and `run` by WP28, the devnet commands by WP29 and `ctl` by WP30, each of which amends this record with what it built)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 15, 18 and 19; `design/runtime-devnet.md` decisions E1 to E5 and E14, sections 2.2 and 2.3; `design/PLAN.md`, WP25
**Supersedes**: ADR 0037 on one point: `serde_json` is no longer an optional dependency tied to the `experiments` feature (see "Dependencies and features" below)
**Related**: ADR 0049 (two profiles), ADR 0050 (key files and text forms), ADR 0054 (the chain sources, `check_base_url`), ADR 0059 (the settings of recovery), ADR 0062 (how a node enters the CIP profile), ADR 0064 (the experiments pin)

## Context

Until this package the binary was one flat command line: flags that pick
the prototype's selection strategies, an in-memory network and mock
signing. The reference implementation needs more than flags can say and
more than one thing to do:

- A node of the reference implementation has a key file, a data
  directory, a chain source, a transport with some thirty bounds, a
  deployment profile, a local interface and the settings of recovery. An
  operator has to be able to write these down once, see them refused when
  they are wrong, and hand the same file to the next start.
- An operator needs to make a key, read its public key and produce the
  proof that registers it, without a running node and without the
  operator's wallet key ever being near the node.
- A local chain for tests has to be prepared and driven, and a running
  node has to be asked for its status, told to publish and told to stop.
- The prototype command has to stay what it is. The experiments and the
  prototype's tests are built on its strategies, and its flag checks are
  the written record of which combinations of the selection plane mean
  something.

A configuration file and a key file are input from outside the program,
as a frame from a peer is. A file can be any size, can be a pipe, can
state a number no field holds and can state a key the node has never heard
of. A node that silently ignores a misspelt bound runs with a bound its
operator did not choose.

The CIP also says what must not be local. A node is given the script hash
of the parameter output and reads everything else from the chain: the
epoch length, the registries, its own topics. A file that could state
these would let a node disagree with its deployment.

## Decision

**One binary with the commands `run`, `key`, `devnet`, `ctl` and
`prototype`. A strict TOML configuration with no defaults for the
deployment profile. A versioned, line-delimited JSON interface on a Unix
socket (or on loopback TCP protected by a token) for publishing,
notifications, gaps and status. `serde_json` becomes a dependency of every
build.**

### Commands

`pubsub-node` takes a command and nothing else at the top level:

| Command | What it is | Built by |
| --- | --- | --- |
| `run` | the node of the reference implementation: chain reader, TCP transport, recovery, local interface | WP28 |
| `key` | `generate`, `show`, `registration-proof` | WP25 |
| `devnet` | prepares and drives a file-backed local chain | WP29 |
| `ctl` | a client of a running node's local interface | WP30 |
| `prototype` | the former flat command line, its flags unchanged | WP25 |

`src/main.rs` parses the command line and returns the exit code of
`cli::run`. Every command's logic is in the library, under `src/cli/`, so
that a test can call it without starting a process.

Exit codes are the same for every command:

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | a failure while running |
| 2 | the command line, the configuration file or a key file cannot be used |
| 3 | a running node refused the request (`ctl`) |
| 4 | a running node did not reach what was waited for in time (`ctl`) |

The former flags are not kept at the top level. `pubsub-node --relay-pick-count 3`
is a usage error, and `pubsub-node prototype --relay-pick-count 3` is what
it was. The project renames pre-release flags without aliases, and a help
text that mixed the prototype's selection knobs with the reference
implementation's commands would explain neither.

The key commands hold the node's identity key and nothing else. What
spends from an operator's wallet is not a command of this binary: the CIP
keeps the operator credential away from the running node, and
`registration-proof` takes the credential's hash, not its key.

### Configuration

One TOML file for one node, read once at start, in two steps and nowhere
else in the crate:

1. `config/raw.rs` holds the structures the text is parsed into, one for
   each table, each with `deny_unknown_fields`. Nothing there is checked
   beyond its type.
2. `config/validate.rs` turns those into a `NodeConfig`: every value in
   its range, every relation between two settings held, every relative
   path resolved against the directory of the file.

The core's own types (`RecoveryConfig`, `TransportLimits`, `EpochConfig`)
carry no serde derive. The file format belongs to the configuration layer,
and a field renamed in the core does not silently rename a key.

What the rules are:

- **An unknown key is refused in every table**, the top level and
  `[[publisher]]` included.
- **What is read from the chain is not a key**: the epoch length, the
  registry scripts, the node's topics, the publication policies. The one
  supplied value is `deployment.parameter_script_hash`.
- **The deployment profile has no defaults.** `[profile]` takes ten keys
  and all ten are required: pick count, admission budget, adversarial
  fraction, failure target, honest downtime, adversary identities,
  confirmation depth, the range of the population (`population_min`,
  `population_max`) and the tolerated beacon bias in bits. A node that
  filled in a number of its own would run a profile nobody chose.
- **The chain source decides which keys there are.** `source = "devnet"`
  takes `devnet_dir` and `devnet_clock` and refuses the indexer's keys and
  `network_magic`. `source = "koios"` takes the indexer's keys, requires
  `network_magic` and `parameter_token`, and refuses the devnet's keys:
  the chain-log clock exists on a devnet only.
- **An indexer's address** is `https://`, or `http://` to a loopback
  address. The check is the reader's own (`chain::koios::check_base_url`,
  ADR 0054), so the configuration cannot accept an address the reader
  refuses.
- **On a Cardano network `confirmation_depth` is at least 10.** A devnet's
  chain replaces nothing and may be read at depth 0.
- **`population_min` is not above `population_max`.**
- **`control.listen = tcp:` takes a loopback address and requires
  `token_file`.**
- **A configuration that names the indexer in a build without the
  `indexer` feature is `ConfigError::IndexerNotBuilt`.**
- **No secret is a value of the file.** Key files and the token file are
  named by path, the indexer's token by the name of an environment
  variable.
- **No refusal repeats a value of the file.** What a node is handed as
  its configuration may be a key file or a token file, and a secret may
  have been written where a name belongs (difference 13 below). A value
  stated twice is refused by the places it is stated at.

The ten values of the profile have a digest, shown by the local
interface's `hello` and by the status so that operators can compare nodes:

```
SHA-256( LP("pubsub-node/profile/v1") ‖ u64(pick_count) ‖ u64(admission_budget)
         ‖ u64(adv.num) ‖ u64(adv.den) ‖ u64(fail.num) ‖ u64(fail.den) ‖ u64(down.num) ‖ u64(down.den)
         ‖ (0x00 | 0x01 ‖ u64(count)) ‖ u64(confirmation_depth)
         ‖ u64(population_min) ‖ u64(population_max) ‖ u64(beacon_bias_bits) )
```

with `u64` big-endian, `LP` the crate's one length prefix, and each
fraction in lowest terms, so that `2/10` and `1/5` are one profile.

### The local interface

An application on the node's machine publishes and is told what arrives
through a local interface: one JSON object on each line, a protocol
version stated in the first exchange, on a Unix socket whose file mode is
the protection, or on loopback TCP where each connection presents a token
read from a file. It carries publishing, notifications of deliveries and
of gaps, and the status. WP26 built what the core answers (the local
publish path and the status), WP27 builds the interface and amends this
record with it.

### Dependencies and features

`serde_json` 1 is a dependency of every build. ADR 0037 made it optional
and tied it to the `experiments` feature, when the experiments' output was
its only use; ADR 0054 (difference 38) let the `indexer` feature enable it
as well until this package. The local interface speaks JSON in every
build, so the features are now `experiments = []`, kept so that the
experiments binary stays opt-in, and `indexer = ["dep:ureq"]`.

Nothing new is compiled by this: `tracing-subscriber`'s `json` feature
already brought `serde_json` into every build, and `Cargo.lock` did not
change (1.0.149). In an all-features build the crate is asked for by this
crate, by `tracing-subscriber` and by `ureq`, with the features `default`
and `std` and no other. None of `preserve_order`, `arbitrary_precision`
and `float_roundtrip`, which could change the bytes the experiments write,
is enabled, and the pin test passes with its recorded digests (ADR 0064).
The message of the commit that made the change (`cdf41fb`) also names
`tracing-serde` among those that ask for the crate. That is wrong:
`tracing-serde` depends on `serde`, not on `serde_json`. The lane does not
amend commits, so the correction is here.

No other dependency is added by WP25. `tokio`'s `net`, `io-util` and
`process` features come with the packages that use them.

## As built by WP25

### What exists

- `src/cli/mod.rs`: `Cli`, `Command` with `Key` and `Prototype`, the five
  exit codes, `run`.
- `src/cli/prototype.rs`: the former body of `main.rs`, with its flags and
  its six flag tests, unchanged in what it accepts and refuses. Since the
  check of the review's fixes it prints a registry file that its loader
  could not parse without the file's text (difference 14).
- `src/cli/key.rs`: `KeyCommand` and its `run`, which writes to two
  streams it is given.
- `src/config/{mod,raw,validate}.rs`: `NodeConfig` and its sections,
  `load` and `parse`, `ProfileSection::digest`.
- `src/error.rs`: `ConfigError` gains `Invalid`, `MissingFor`,
  `NotAllowedFor`, `IndexerNotBuilt`, `FileTooLarge` and, since the
  review of the package, `Syntax`.
- `tests/fixtures/config/`: three files the tests read into exact values.
- `docs/configuration.md`: every key, for an operator.

### The key commands

`key generate --out <file> [--public-out <file>]` makes a key with the
system's randomness and writes the secret key file through
`crypto::keyfile::write_new_secret` (ADR 0050), which creates the file and
refuses a path where anything exists, so a key file is never replaced. It
prints the public key as two lines, Bech32 (`pubsub1…`) and then 64
hexadecimal digits. `key show --key <file>` prints the same two lines for
an existing file. `key registration-proof --key <file> --operator <56 hex>`
prints the 64-byte proof of `cip::registration::sign_proof` as 128
hexadecimal digits.

No command prints a secret key, to either stream, in any form: what is
printed is the public key or a signature, and an error names the file and
not its content. A test runs every command and searches everything they
printed for the text of the key file and for the seed in hexadecimal
digits.

With `--public-out`, the path is looked at before a key is made, so that a
path that is taken does not leave a new secret key behind without its
public file. The two paths may not name one file, and that is decided
with the directory of each resolved, so that `a.sk` beside `./a.sk`, a
path through `..` and a path through a link to the directory are refused
before a key is made (since the review of the package: the comparison was
of the two spellings, and another spelling of the secret file's path
wrote the secret key file and then failed on the public one). If the
public file cannot be written after the secret file
was (its directory is gone, say), the public key is still printed, the
message names the secret key file that now exists, and the command exits
with 2: the key is not lost and the failure is not hidden.

A key file or an `--operator` that cannot be used exits with 2. A result
that cannot be written to standard output exits with 1.

### Where the design documents differ, and what was built

1. **`Command` has two variants, not five.** `run`, `devnet` and `ctl` are
   added by the packages that build them (WP28, WP29, WP30). A variant
   whose command did nothing would be a stub. All five exit codes exist,
   because they are one decision.

2. **`NodeConfig.epoch` is the core's `EpochConfig`**, not a separate
   `EpochSection`. The design's section had two of the three fields the
   engine has since WP18; the third, `max_hold_epochs`, is in DESIGN 15.2.
   A second type with the same three fields would only have to be kept
   equal to the first.

3. **The keys of `[transport.limits]` follow the transport as it is
   built.** The design gives the keys as "the field names of
   `TransportLimits`". This checkout has the transport of WP22 and WP23,
   whose limits differ from the list in `design/transport-wire.md` 2.7.7:
   it has `hello_timeout` and `max_name_lookups`, which the list lacks, it
   names the outbound queues `control_queue`, `data_queue` and
   `recovery_queue`, each a pair of frames and bytes, and it does not have
   the limits WP24 adds. So:
   - a limit the transport has is a key under the field's name, a time
     with `_ms`, a queue as `[frames, bytes]`, and it is written into the
     `TransportLimits` of `TransportSection.limits`;
   - a limit of the design that the transport does not have yet is a key
     under the design's name, is checked for its range, and is kept in
     `TransportSection.pending` (`PendingTransportLimits`, every field an
     `Option`), which nothing reads yet. These are `max_sessions`,
     `max_inbound_sessions`, `max_pending_per_source`,
     `accept_rate_per_source`, `ping_after_ms`, `dead_after_ms`,
     `unlinked_grace_ms`, `maintenance_interval_ms`, `stable_after_ms`,
     `violation_cooloff_ms`, `command_queue`, the six inbound rates and
     `recovery_out_rate`;
   - `transport.jitter_seed` is kept in `TransportSection.jitter_seed`;
     `TcpConfig` has no field for it yet.

   The runtime (WP28) maps `pending` and `jitter_seed` onto the transport
   once WP24's fields are there, and builds the `TcpConfig`; `tasks.md` has
   the note at WP28. `docs/configuration.md` says of each pending key that
   the transport does not act on it yet. Nothing under `src/network/tcp/`
   was changed.

   *Since WP28* (see "As built by WP28" below): every one of these keys
   but `command_queue` sets the field WP24 gave the transport, and
   `TransportSection.pending` and `PendingTransportLimits` are gone.
   `command_queue` is no longer a key of the format: it bounded the
   manager task of the design, which the transport does not have
   (`deviations.md`, W23-7), and a file that states it is refused as an
   unknown key.

4. **Bounds the design does not state.** A file can state any number, and
   a number without a bound is a wait of 584 million years or an
   allocation of the whole address space. What was added, each with a test
   at both edges:
   - the file is at most 262,144 bytes (`ConfigError::FileTooLarge`, a
     variant beyond the four the plan names), is a regular file, checked
     before and after it is opened so that a named pipe is not waited on,
     and is read through a reader that stops one byte past the limit;
   - every time in milliseconds is between 1 and 86,400,000;
   - counts of sessions and handshakes are at most 65,536, name lookups at
     most 1,024, endpoints and addresses of one dial at most 64, a queue
     at most 1,048,576 frames and one gibibyte, and at least one frame of
     the largest size; a rate is between 1 and 2^40 in each part;
   - `transport.limits.max_frame_payload` is at least 263,168
     (`config::MIN_FRAME_PAYLOAD`, `recovery::MAX_RESPONSE_BYTES` and
     1,024, the figure `design/recovery.md` asks of the transport's frame
     cap) and at most the protocol's 1,048,576. As first built the key
     took any value from 1, and a file could make a node that closes the
     session of every honest peer that sends it a message of the largest
     payload or a full recovery response. With the floor no value a file
     can state refuses a frame the protocol makes; a test builds the
     longest catch-up response, the longest range response and the
     longest published message and measures their frames against it;
   - `node.worker_threads` is between 1 and 1,024;
   - at most 256 `[[publisher]]` tables, and no file twice: two tables
     that name one file are refused by their places in the file, counted
     from 1, and not by the path (as first built, and after the review,
     the refusal printed the path, which is a value of the file);
   - `profile.beacon_bias_bits` is at most 256, the length of the epoch
     randomness; `profile.pick_count` is at least 1; the adversarial
     fraction and the honest downtime are below 1 and the failure target
     is above 0;
   - `epoch.redial_interval_slots` is at least 1 (the engine reads 0 as 1;
     the file refuses it, as the note of WP18 allows);
   - `chain.poll_interval_ms` is at least 1 (the follower reads less as
     1 ms);
   - a path is not empty and holds no NUL character;
   - `chain.indexer_token_env` has the form of a variable's name, so that a
     token pasted where the name belongs is refused, and the refusal does
     not repeat the value;
   - `chain.indexer_url_secondary` is another address than `indexer_url`:
     another scheme, host, port or path, where a host's name is compared
     without regard to letter case, an IPv6 address by its value, and a
     port that is not written is the scheme's (as first built the two
     kept strings were compared, and the first indexer written with
     another letter case or with `:443` passed as a second). Two
     different addresses that lead to one server are not found: that is
     not the file's to know;
   - `control.token_file` is refused with a Unix socket, where it would be
     read by nothing;
   - `control.token_file`, the path of a Unix control socket (stated, or
     `control.sock` in the node's directory) and `node.data_dir` are not
     the path of a secret key file, `node.key_file` or a publisher's
     (added by the review of the package). What the token file holds is
     presented by every client of a TCP control address to whatever
     listens there (DESIGN 15.4), so a key file named as the token file
     would be sent as a token. The paths are compared as the file states
     them, resolved against its directory, component by component, as the
     publishers' files are compared with each other; a link or a `..`
     that leads two paths to one file is not followed, since the
     configuration opens no file but its own.

   `epoch.max_hold_epochs` has no bound, as the engine has none.
   `docs/configuration.md` says what a long hold costs.

5. **`delivery_record` is not a key.** The design's `[recovery]` takes
   "the field names of `RecoveryConfig`", and `delivery_record` is one.
   Under `Both` a running node keeps every message it accepts for as long
   as it runs. A configuration made from a file always has
   `DeliveryRecord::NotificationsOnly`, and a file that states the key is
   refused as unknown. WP28's test of the runtime's setting holds by
   construction of the configuration.

6. **The validated types hold what cannot be invalid.** `pick_count` is a
   `NonZeroUsize`, the population a `PopulationRange`, `beacon_bias_bits` a
   `u16`. `Ratio` has private fields and is made by `Ratio::new` or by
   parsing, reduced, with a denominator that is not zero and a value of at
   most 1. `ControlAddr::Tcp` holds a `LoopbackAddr`, which cannot be made
   from another address, so "TCP control needs loopback" is a property of
   the type and not only of one check. Every section derives `PartialEq`
   and `Eq`, which the design gave to some: the golden-file tests compare
   whole configurations.

7. **`IndexerNotBuilt` can be tested in a build with every feature.** The
   gates build with all features, where the refusal would never run. The
   check reads a `Build { indexer }` that `load` and `parse` fill from the
   build and a test can fill otherwise. The tests of the configuration
   also pass in a build without the feature, where those that need the
   reader's check of an address are not compiled.

8. **The indexer's address is held to `check_base_url`**, which is
   stricter than the design's sentence: over `http://` only a loopback
   address written out passes (`http://localhost` is refused), and an
   address with user information, a query or a fragment is refused over
   either scheme (ADR 0054, difference 31).

9. **`parse(text, base)`** takes the directory relative paths are
   resolved against, and names `base` as the file in its errors. `load`
   reads the file and calls it with the file's directory and its path.

10. **The tests of the configuration are in `src/config/tests.rs`**, not
    in `validate.rs` as the plan's file list has it: they are some 1,800
    lines.

11. **`prototype` starts tracing with `try_init`.** A second start in one
    process, which a test can cause, is then not a panic. What the command
    logs is unchanged.

12. **`tokio`'s `process` feature for tests is not added.** The process
    tests of this package start the binary with the standard library. The
    feature comes with the packages whose harness needs it.

13. **Text that is not a configuration is `ConfigError::Syntax`, not
    `ConfigError::Parse`** (added by the review of the package).
    `design/runtime-devnet.md` 2.3 has "an unknown key anywhere is
    `ConfigError::Parse`", the variant of the registry loaders, which
    holds the parser's own error. That error keeps the whole text of the
    file and shows the line it stopped at, and `config::load` reads any
    regular file of UTF-8 text: a secret key file named as the
    configuration was printed in full, and so was a token written under a
    key of the wrong name or type. DESIGN 17 has "never logged" for a
    secret key. `Syntax { path, at, message }` holds the file, the line
    and the column (counted from 1, the column in characters), and the
    parser's sentence without the value it found: of a sentence that
    repeats a value ("invalid type", "invalid value", "unknown variant")
    only what was expected is kept, cut at the last "expected" so that a
    value which holds the word is not let through. A key that no table
    takes, one that is missing and one stated twice are named: an
    operator needs them, and a key's name is not where a secret is
    written. The debug form has the same three fields and no more. What
    remains: text of the shape `name = value` that is no configuration
    has its `name` shown, as a key no table takes; its value is not
    shown. The registry loaders of the prototype profile keep `Parse`
    and their messages, which are unchanged.

14. **`prototype` prints a registry file its loader could not parse as
    `ConfigError::Syntax`** (added by the check of the review's fixes).
    DESIGN 15.1 has the command run "today's `main` body", and that body
    printed the loader's error as it is. The loaders of the two registry
    files refuse text their parser did not read with
    `ConfigError::Parse`, and the command is handed any file as a
    registry file: `key generate --out node.sk` and then `prototype
    --subscription-list node.sk …` wrote the whole secret key to standard
    error, from the binary that had just made the file. Difference 13
    left the loaders their `Parse` on the ground that no command reads a
    configuration yet, and did not weigh that this command reads the
    registry files today. The command now passes a loader's refusal
    through `config::without_the_text` before it prints it. A `Parse` is
    given back as a `Syntax`: the file, the line and the column, and the
    parser's sentence without the value it found, on one line. Every
    other refusal is printed as it was, and the exit codes are as they
    were. The parser's error gives a place in bytes and keeps the text
    to itself, so the line and the column are read from the first line
    of its own text ("TOML parse error at line L, column C"), and two
    numbers are all that is taken from it; a parser that worded that
    line otherwise would leave the refusal without a place, and a test
    holds the place.

    The loaders themselves are not changed. `from_file` returns `Parse`
    with the parser's error, which is what features 001, 002 and 013
    specify and what their tests hold, and the prototype profile keeps
    what it does. So three things remain, and they are put to the owner:

    - a caller of the library that prints a loader's `Parse` shows the
      file. Whether the loaders should return `Syntax` themselves is a
      change to what those features specify;
    - a registry file that is one is still refused with the value: an
      entry of `publishers` that is not hexadecimal digits is printed
      (`InvalidPublisherKey`, "invalid hex string …"), and so is a node
      or a topic stated twice. A secret key written where a public key
      belongs in a topic registry is therefore shown by `prototype`.
      These are the loaders' own sentences with the value in them, and
      cutting them where they are printed would be guessing at their
      wording; the remedy is in the loaders;
    - the `experiments` binary prints a sweep description it cannot
      parse with the parser's own error (`SweepConfigError::Parse`), so
      a key file named as its `--config` is shown. The experiments
      framework is held to what it does (EXP) and was not changed.

### How the tests were shown to be able to fail

The tests of the command line (`tests/cli_commands.rs`) were written
before the commands and failed against the flat binary, which took the
former flags and started a node. The tests of the configuration were
written before `raw.rs` and `validate.rs` existed and did not compile
without them; a test that cannot compile has not been seen to fail for the
right reason. So each rule was then removed or inverted in the finished
code, one change at a time, and the tests run: 48 changes to
`validate.rs`, `raw.rs` and `mod.rs`, each of which made at least one test
fail, none of which survived. The key commands' tests were written with
the module and checked in the same way; the record of that run is in
`deviations.md`, section WP25.

The pinned values were computed outside the crate: the four profile
digests by a separate program from the formula above, and the public key,
the Bech32 text and the registration proof of the seed of 32 bytes `0x01`
by another Ed25519 implementation. Ed25519 signatures are deterministic,
so the proof is one value.

The review of the package then found what that run had missed, and the
two sentences above say more than was so. "A test at both edges"
(difference 4) did not hold for two bounds: a name of 128 characters for
the token's variable and a redial interval of one slot were refused by no
test when the code refused them, and "none of which survived" was true of
the 48 changes made and not of these two, which were not among them. The
property of the digest replaced nine parts of a profile by those of
another and passed with either end of the population range, or either
term of a fraction, left out of the digest: only the pinned vectors
caught those. Both are corrected (`analysis.md`, addendum 53;
`deviations.md`, W25-5): the two accepted edges are tested, and a second
property changes one number of the profile at a time, each term of each
fraction and each end of the range by itself, and fails for each of nine
lines taken out of the digest, four of which the first property let
pass.

## As built by WP27

### What exists

- `src/runtime/hub.rs`: `NotificationHub`, the node's notification sink
  in the CIP profile's runtime. A ring with cursors that the event loop
  tells without ever waiting; a reader asks for what came after a cursor
  and is told how many notifications it missed. It also keeps the topics
  a catch-up round has ended on, for the status.
- `src/control/mod.rs`: the values of protocol 1 (requests, answers,
  stream events, the status) and its limits.
- `src/control/codec.rs`: the lines. A bounded line reader; any bytes
  read as a request or as a refusal; the rendering of a notification
  and of the status.
- `src/control/token.rs`: the token of a TCP address and its file.
- `src/control/server.rs`: `ControlServer`, which binds a Unix socket or
  a loopback TCP socket and serves at most 64 connections, each in a
  task of its own.
- `src/control/client.rs`: `ControlClient`, for `ctl` and for tests.
- `src/node.rs`: `NodeHandle`, what the server's tasks ask the node
  through; `src/state/queries.rs`: the three queries of a stream.
- `docs/local-interface.md`: the page for whoever writes an application.

No command uses any of it yet: `run` (WP28) builds the hub and binds the
server, and `ctl` is the client.

### What an application can rely on

- A line from outside is bounded before anything is kept of it: 140,000
  bytes for a request, 512 for the proof line of a TCP connection, 128
  for an `id`, 256 topics in a subscription. One answer to `messages`
  holds at most 64 messages and 1 MiB of payload and says where to go
  on.
- A refusal has a stable code and a sentence that repeats nothing of
  the request, and no error of the interface names a path or an address
  of the configuration ("no refusal repeats a value of the file",
  above).
- A line that is not a JSON object, and a line that is too long, end the
  connection after one `bad_request`. Any other mistake is refused and
  the connection stays.
- A TCP connection first proves that it knows the token, within five
  seconds, and is otherwise told `unauthorized` and closed. The token is
  never written on a connection: the node writes a challenge it draws
  for the connection, and the client answers with HMAC-SHA-256, under
  the token, of the challenge and of the connection's two ends, the
  address and port of each side. So whoever listens on the node's port
  in the node's place is not told the token, and the proof a client
  gives it is of the client's connection and lets it in on no other,
  also if it hands the node's own challenge to the client. A
  connection that is forwarded to the node is refused for the same
  reason. Nothing shows the client that what answers is the node. The
  node creates
  the token file with mode 0600, refuses one that is open to group or
  other or that holds a secret key, and never logs or prints the token.
- A TCP connection has one of the 64 places only once it has proven the
  token. Of connections that have not, the node holds 64 and closes the
  oldest for one more, so they keep nobody out.
- `shutdown` is told to the runtime once the request was read, whether
  or not its answer could be written.
- Notifications are delivered at most once and in order. The node never
  waits for a subscriber; one that falls behind is told the exact count
  of what it missed.
- The watched status is shown in order. Changes that follow one another
  within 25 ms are shown as one, and no change waits longer than 25 ms
  to be shown, however often the status changes.

### Where the design documents differ, and what was built

The differences are recorded in `specs/018-cip-reference-node/deviations.md`,
W27-1 to W27-19, each with its reason. In short: a handle on the node,
because `Node::shutdown` consumes it (W27-2); the three queries answered
in full where the plan left them for WP36 (W27-3); a bound in bytes on a
page of `messages` and on the hub's ring (W27-4, W27-5); `id` and
`topics` bounded, and requests read into typed values (W27-6); a
challenge and its proof where the design has the token on the line, the
code `unauthorized`, the deadline, the unproven connections and the
rule for a token (W27-7); errors
without paths (W27-8); what `unknown` is rendered for (W27-9); a flat
status with the fields WP26's status has beyond appendix E (W27-10); one
task that orders the watched statuses (W27-11); `shutdown` as a signal
to the runtime (W27-12); a socket that never takes the place of a file
(W27-13); the client's signature and errors (W27-15). The tests were not
written first, except for the fixtures and two tests; what stands in for
the order, and the single changes each test was shown to fail for, are
in W27-16. The review of the package found sixteen things, four of them
major; what each was and what was changed for it is in W27-18 and in
`analysis.md`, addendum 56 (F339 to F354). The check of those fixes
found the proof of the challenge alone open to a listener that hands
challenge and proof across, and three things in the records; the proof
is of the connection's two ends as well since then (W27-19; addendum
57, F355 to F358). The challenge in place of the token's line, with the
ends in its proof, is the one change that departs from DESIGN 15.4 in
what crosses a connection, and is put to the owner there (F351, F355).

## As built by WP28

### What exists

- `src/runtime/mod.rs`: `start(config)` and `start_with(config, parts)`,
  `RunningNode` (`wait`, `shutdown`, `shutdown_unless_signalled`,
  `startup_line`), `RuntimeError` and `StopReason`, each with its exit
  code. `StartParts` lets a test put its own chain source and clock in
  place of `[chain]`'s, and a second notification sink beside the hub.
- `src/runtime/signals.rs`: `Terminate`, SIGINT and SIGTERM taken over
  from their default action, and `stdin_closed`.
- `src/cli/run.rs`: `pubsub-node run --config <file>
  [--log-level] [--log-format] [--exit-on-stdin-eof]`.
- The transport's limits on sessions, on what a session sends and the
  keep-alive are keys that act (item 3 above); `command_queue` is not a
  key.

### What an operator can rely on

- `run` writes exactly one line to standard output, once both listeners
  are bound: `{"control":…,"listen":…,"node_id":…}`, the socket's path
  absolute and the port the system chose. Everything else goes to
  standard error.
- From that line on, the local interface answers, also while the chain
  cannot be read: the phase is then `starting`, and the node asks the
  chain for its clock again every poll interval. A chain that cannot be
  read never stops the node.
- SIGINT and SIGTERM are the node's from before it binds anything: a
  signal at any time after start-up began is a graceful stop, with a
  `Terminated` notice on every link and the socket removed. A second
  signal while it stops ends it at once, with exit code 1.
- One node per data directory: a node that answers `hello` at the socket
  is `AlreadyRunning` (exit 1). A socket nobody listens on is what a
  killed node left and is removed; a file that is not a socket never is.
- The data directory is created with mode 0700, and one, or a socket's
  directory, that grants anything to group or other is refused (exit 2).
- Exit codes: 0 asked to stop and stopped; 1 a failure while starting or
  running, an event loop that stopped by itself, or a second signal; 2
  the configuration, a key file, or what the file asks for and this
  version does not have.
- No refusal names a path, an address or a value of the file, in its
  message, its debug form or its sources.

### Where the design documents differ, and what was built

The differences are recorded in `specs/018-cip-reference-node/deviations.md`,
W28-1 to W28-9. In short: the anchor is read again until it is had, where
appendix E 2.5 has `clock_anchor()?` (W28-1, following DESIGN 15.3); what
this version does not build (persistence, the chain-log clock, a second
indexer) is refused rather than run without (W28-2); exit code 2 for every
refusal the operator fixes in a file, where appendix E 2.5 has it for
`Config` and `Key` only (W28-3); E9's removal of a leftover socket, and
what is left of its race (W28-4); the socket's directory is held to its
owner (W28-5, F352); the signals are taken over at start (W28-6); the
errors (W28-7); a wall clock that jumps (W28-8); the tests (W28-9). The
review of the package found fifteen things, two of them major; what each
was and what changed for it is in W28-10 and `analysis.md`, addendum 58
(F359 to F373).

*Since WP35*: persistence is built and no longer refused (W35-9). Two
refusals were added with it: `RuntimeError::Persistence` (exit 1), for
recovery state the node cannot read or did not write, naming the file
within `recovery/` and no path; and `RuntimeError::StaleRecovery` (exit
2), for a node with `persistence = "off"` on a data directory where an
earlier run kept a cursor (W35-8).

*Since WP29*: the chain-log clock is built and no longer refused
(`chain.devnet_clock = "chain-log"`, ADR 0061): `run` opens the devnet
with `LogClock`, whose time is the slot of the last record of the chain's
log. `devnet` and `ctl` are commands of the binary (ADR 0061).

## Consequences

- An operator's mistake in a file stops the node at start with the key
  named. A file written for a later version, with a key this version does
  not know, is refused and not half-read. That is the price of
  `deny_unknown_fields`, and it is the wanted one: an ignored bound is
  worse than a refused file.
- Eighteen keys of `[transport.limits]` are accepted and have no effect
  until WP24's limits are in the same tree and WP28 maps them. Until then
  an operator who states one is told so only by the documentation.
- The profile digest covers the ten values and nothing else. Two nodes
  with one digest can still differ in every other table. The digest's tag
  is versioned; an eleventh value is a new tag.
- The file format is a contract from here on. Renaming a key is a change
  an operator sees.
- The former flat command line is gone from the top level. Scripts that
  called `pubsub-node --…` call `pubsub-node prototype --…`. The
  quickstarts of features 015 and 017 show the flat form, as records of
  those features; their commands run with `prototype` after the binary's
  name.
- `key generate` followed by a crash between the two files can leave a
  secret key file without its public file. `key show` prints the public
  key of any secret key file, so nothing is lost.
- A refusal of a file that is not TOML, or whose value is of the wrong
  type, says where and what was expected and not what was found. An
  operator reads the place in the file. That costs a glance at the file
  and keeps a key or a token out of a terminal and out of a log.
- `prototype` answers a registry file that is not TOML, or not of the
  registry's tables, with one line: the file, the line and the column,
  and what was expected. It no longer shows the line of the file, which
  the flat binary did. A script that read the parser's picture of the
  line from standard error no longer finds it.
- A file with `transport.limits.max_frame_payload` below 263,168, which
  the package first accepted, is refused. No fixture or documented
  example but the every-key fixture stated one.

## Alternatives considered

- **A second binary for the operator's commands.** Two artefacts to build
  and to find in the process tests, for a separation the subcommands
  already give. The commands map one to one if a split is wanted later.
- **The flat flags kept at the top level beside the commands.** Possible,
  and the help text would then mix two command lines.
- **Defaults for the deployment profile.** A default pick count is a pick
  count nobody of the deployment chose, and two nodes built at different
  times would disagree without either file saying so.
- **Ignoring unknown keys**, for files shared between versions. A bound
  that is misspelt would then be a bound that is not applied.
- **serde derives on the core's settings**, so that the file's tables are
  the core's types. The file format would then change whenever a field is
  renamed, and the bounds of a file (a time of at most a day, a queue with
  room for a frame) are not the core's to hold.
- **Refusing the limits the transport does not have yet.** A file written
  from the design's list would then be refused in this tree and accepted
  after the merge with WP24, and the fixtures would have to change twice.
- **Building the `TcpConfig` in the configuration.** Its remaining fields
  arrive with WP24, and the runtime is what binds the transport.

## As built by the PR 5 review fixes

- A running node holds an exclusive lock on `<data_dir>/node.lock` from
  before it touches the directory until it has stopped and written its
  last state; a second node on the directory exits 1 (`DataDirInUse`).
  Off Unix, and on a file system with no locks, none is taken and the
  node logs so. `deviations.md`, R5-1.
- An unusable token file is exit 2. `ctl wait` waits past a few
  connections closed during a node's start, and fails on more; `ctl
  publish --retry-ms` bounds only the wait for a status change.
  `devnet up --dir` takes a relative directory. R5-2.
- A file that states no `recovery.persistence` keeps the tracker
  (`"tracker-only"`), where DESIGN R17 keeps nothing. R5-6.
