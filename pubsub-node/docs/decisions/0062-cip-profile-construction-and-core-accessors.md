# ADR 0062: CIP-profile construction and core accessors

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP07; amended by WP18 for the shell's constructor and by WP26 for the parts it takes since)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 6.4, 6.5, 8.3 and 19; `design/encodings-keys-profile.md` decision D10, sections 3.6 and 4; `design/PLAN.md`, WP07, WP09, WP14, WP18 and WP26

## Context

The crate holds two protocol profiles in one core (ADR 0049). The prototype
profile is the one the experiments run on and its bytes and results are
pinned (ADR 0064). The CIP profile is the reference implementation. Since
WP06 a `NodeState` carries a `Profile`, and until this package every state
was in the prototype profile because nothing could set another.

Two things had to be decided before a state could enter the CIP profile.

**How a state gets there.** The profile is not one switch. The CIP profile
needs symmetric relay links and no publisher links, an Ed25519 identity,
and, as later packages land, an epoch engine fed by snapshots, a recovery
store and the keys of local publishers. If each of these were its own
argument or setter, a state could hold any mixture: the CIP's message bytes
with the prototype's directional links, the link handshake with a mock
identity whose signatures anyone can forge, a CIP-profile node with no
recovery. None of these mixtures is specified by either profile, none is
tested, and some verify nothing. The prototype's constructors are also the
construction contract of the experiments framework and of every existing
test, and may not change.

**How the rest of the crate reads the core.** The link handshake needs the
epoch the node is in. Later the message path, recovery, the transport and
the status view need to know whether the node is in an epoch at all,
whether a key may publish on a topic and how long a topic is retained. If
each read the state's fields, each would repeat the rules that give those
fields a meaning (a state between epochs has an epoch field and is in no
epoch), and a change to one rule would have to find every copy.

## Decision

### The prototype constructors stay what they are

`Node::new` and `NodeState::new` keep their signatures and their behaviour
and build a state in the prototype profile. Nothing in this package or a
later one adds a parameter to them. The experiments framework, the existing
tests and the prototype binary go on calling them.

### One way into the CIP profile

```rust
pub(crate) struct CipParts { pub(crate) profile: CipProfile }

impl NodeState {
    pub(crate) fn into_cip(self, parts: CipParts) -> Result<Self, ProfileError>;
}
```

`into_cip` consumes a state built by `NodeState::new` and returns it in the
CIP profile, or refuses:

| Refusal | When |
|---|---|
| `ProfileError::RequiresSymmetricLinks` | the relay links of the strategy set are not symmetric: the set does not speak the symmetric handshake, or its acceptance strategy does not count admissions as it grants them |
| `ProfileError::PublisherLinksUnsupported` | the strategy set has a publisher dial strategy or a publisher acceptance strategy |
| `ProfileError::IdentityNotEd25519` | the node's identity is not a valid Ed25519 public key |

There is no other way to change a state's profile, no way back, and no
setter for any single part. `CipParts` holds everything the CIP profile
needs beyond what `NodeState::new` takes. It has one field today and gains
one with each package that gives the profile a part (the recovery
configuration, the epoch configuration, the keys of local publishers, the
restored recovery state). `into_cip` takes the parts apart by name, so a
field added to `CipParts` does not compile until `into_cip` uses it and
every construction site supplies it: at no commit can a state be put in the
CIP profile without the parts that exist at that commit.

The shell's counterpart is `Node::from_parts`, which arrives with the shell
(WP18) and calls `into_cip`. `NodeError` gains `Profile(ProfileError)` now,
so that the error has its place before its first caller. Until then a state
in the CIP profile is built only by the test fixture
`state::tests::cip_state`, which goes through `into_cip` like any caller.

### Two reachable configurations

| | Prototype | CIP |
|---|---|---|
| Built by | `Node::new`, `NodeState::new` | `into_cip` (later `Node::from_parts`) |
| Links | any strategy set: directional or symmetric, with or without publisher links | symmetric relay links only |
| Identity and signatures | any key, mock signatures included | an Ed25519 key |
| Handshake | the three connection messages (ADR 0034) | `Message::Link` (ADR 0051) |
| Admission budget | the counter (ADR 0042) | the set of admitted peers (ADR 0051) |

Code that differs between the two branches on `state.profile` and on
nothing else. There is no third configuration to test or to reason about.

### Accessors

Other modules read the core through methods of `NodeState`, not through its
fields. This package adds the first:

```rust
pub(crate) fn epoch_context(&self) -> Option<&EpochContext>;
```

the dissemination epoch the node is in, if it is in one. The link handshake
builds its messages at that epoch's index, accepts messages of that index
only, and does neither when there is none. Today it is always `Some`: a
state takes its epoch from `Event::Epoch`, and no state is between epochs.
When epochs are installed from snapshots (WP14) it is `None` for a
CIP-profile state that has no current epoch, and every reader already
handles that.

The accessors the design lists beside it arrive with the state they read:
`publisher_standing` (the one authorisation predicate) and
`topic_retention` with the message path and recovery, `epoch_status`,
`linked_peers`, `session_admissible` and `status` with the epoch engine,
the transport and the status view. Each is the only place its rule is
written.

### Drop causes

The design makes the cause of a dropped message an enum
(`src/state/drop_cause.rs`), so that a cause cannot be misspelt and the
set of causes can be listed. It lands with the CIP-profile message path
(WP09), which gives it most of its values. The causes this package adds are
the string tags the existing drops use (ADR 0051 lists them) and move into
the enum there. They are log fields: no test reads them.

### Where the design documents differ, and what was built

- **The identity must be a valid key, not only 32 bytes long.** DESIGN 6.4
  and the plan say "a 32-byte Ed25519 `self_id`"; the error the design
  names says "not a valid Ed25519 public key". `into_cip` asks
  `parse_public_key` (ADR 0050), the one place where bytes become a key,
  and so also refuses 32 bytes that decode to no point or to a point of
  small order. Every peer would refuse such an identity at the first
  signature; refusing it at construction says so before anything is sent.
  Test: `into_cip_refuses_an_identity_that_is_not_an_ed25519_key`.
- **The acceptance strategy must count admissions as it grants them.**
  DESIGN 6.4 says "requires symmetric relay strategies", and the strategy
  set states that in one place a state can read, the switch
  `symmetric_edges`, which selects the handshake. What the admission budget
  is compared with is decided inside the acceptance strategy: a symmetric
  instance reads the admissions granted in the epoch, any other counts the
  links it holds. A set with the switch on and an acceptance of the second
  kind passed, and in that state the node's own picks spent the budget and
  every link a peer closed restored it, which the CIP forbids ("MUST NOT
  calculate the admission count from only the links still open") and which
  lets a few identities take turns through a budget without end.
  `NodeStrategies::cip` builds a consistent set; a set built by hand, which
  `NodeParts` will take, need not be one. The seam gains
  `ConnectionAcceptanceStrategy::counts_admissions_as_granted`, `false`
  unless a policy says otherwise and the symmetric switch of
  `UnifiedAcceptance`, and `into_cip` refuses a set whose acceptance does
  not say it, with or without a budget. The dial strategy is not asked: one
  that is not symmetric finds no pair legal under the CIP's gate and dials
  nobody where the gate is on, which costs the node its own picks and
  breaks no rule of the profile. Test:
  `into_cip_refuses_an_acceptance_that_counts_the_links_still_open`.
- **`into_cip` sets the profile and nothing else yet.** DESIGN 6.4
  describes the finished function ("mode = Snapshots, recovery = Some").
  Neither exists; the same section states that this package introduces
  `CipParts` with `profile` only.
- **`ProfileError` is in `src/profile.rs`** beside `Profile`, with the three
  variants and messages of appendix A 3.2, and is exported from the crate
  because `NodeError`, which is public, carries it.
- **Three lint allowances, each with its reason beside it.** `CipParts` and
  `into_cip` are `dead_code` outside the tests until `Node::from_parts`
  calls them. `into_cip` takes the parts by value although the one field
  is `Copy` today, because the parts to come are owned by the state.
  `epoch_context` returns an `Option` that is always `Some` today, for the
  reason given under "Accessors". The first goes with WP18, the last with
  WP14.
- **Not checked: that the signer's key is the identity.** The design does
  not ask for it. A state whose signer and identity differ sends messages
  no peer accepts, which fails closed. `Node::from_parts` builds both from
  one key and is where the question belongs.
- **Not checked: that the key and the verifier are Ed25519's.** `into_cip`
  sees 32 bytes and asks whether they decode to a point of the curve. It
  cannot tell an Ed25519 key from a mock key that is 32 bytes long and
  happens to decode to one: the alias `node-00000000000000000000` gives
  such a key, and a state with that identity, the mock signer and the mock
  verifier enters the profile. Nor does it look at the verifier, which is
  what decides whether a signature can be forged. So the mixture named in
  the context, the link handshake over signatures anyone can forge, is
  excluded by what the caller hands in and not by `into_cip`: today the
  fixture `cip_state`, which takes Ed25519 keys and the Ed25519 verifier,
  and from WP18 `Node::from_parts`. No test state is built that way: the
  tests of WP06 that wrote the profile into a state on mock keys are built
  on the fixture, and `into_cip` is the only code that writes the field.

### The shell's constructor, as built

`Node::from_parts(NodeParts)` arrived with the shell (WP18) and is the
second construction site of a CIP-profile state, after the fixture
`cip_state`: it calls `NodeState::new` and then `into_cip`, before any
event reaches the state. `Node::new` keeps its signature and behaviour; the
two share a private `Node::start`, which spawns the event loop and the
producer that reads the network. A node built from parts follows no
registry stream. What hands it its epochs, the slot ticker and the follower
loop, is attached by the caller with `spawn_producer`. `NodeParts` has the
fields that exist: the profile, the identity, the network, the signer, the
verifier, the strategy set, the fan-out strategy, the epoch settings, the
recovery settings and the notification sink; WP26 added two, which are
at the end of this section.

The two items listed above as not checked by `into_cip` are checked by
this constructor, before it registers on the network:

- **The signer's key is the identity**: `NodeError::IdentityMismatch`, as
  in `Node::new`.
- **The strategies were built for the identity**
  (`NodeError::StrategyIdentityMismatch`; from the review of WP18). The
  selection and the acceptance each hold an identity of their own and gate
  an edge with it, not with the node's. Both strategy traits gained
  `built_for()`, `None` by default, which the crate's two policies answer;
  a set whose selection or acceptance answers another identity is
  refused. `into_cip` does not ask: a state built inside the crate hands
  in what it means.
- **The signer signs with that key**: the constructor asks for one
  signature, over a link message of the node to itself that no other node
  accepts and that it never sends, and verifies it with the crate's
  Ed25519 verifier. A mock signer, or a signer that answers with one key
  and signs with another, is `NodeError::SignerNotEd25519`.
- **The verifier verifies Ed25519 signatures**: it must take the signature
  of the first test vector of RFC 8032 and refuse the same signature over
  other bytes. The prototype's verifier, and one that takes or refuses
  everything, is `NodeError::VerifierNotEd25519`. This does not prove a
  verifier sound: a caller hands in the crate's own or one that wraps it.

So the mixture named in the context, the link handshake over signatures
anyone can forge, is no longer excluded only by what the caller hands in:
a node cannot be built that way. A state can still be, by code inside the
crate that calls `into_cip` itself, which is the fixture and this
constructor.

The constructor refuses no epoch settings. It first refused a
`max_hold_epochs` above the number of epochs the chain reader keeps
behind the last one it gave; the review of the package showed that the
reader follows the last epoch it gave for as long as it gives no later
one, so a hold of any length is told what the chain revokes while the
reader can read the chain, and the refusal was removed (`deviations.md`,
W17-9, W18-4 and W18-10). While the reader cannot read the chain, or
after it has ended, no revocation reaches a node that holds, and
`max_hold_epochs` is the only limit on that time. The lint
allowances on `CipParts`, `into_cip` and
`NodeState::epoch_status` are gone: each has a caller outside the tests.
`Node::epoch_status` and `Node::epoch_context` give a node's caller the
two accessors of the state it has most use for. The record of what was
decided and shown to fail is `deviations.md`, W18-1 to W18-9.

With the local publish path (WP26) `NodeParts` and `CipParts` have two
more parts, and the constructor one more check:

- **`population`**, a `PopulationRange`: the topic populations the
  deployment's profile was computed for, both ends included. The state
  keeps it for its status, which says of each topic whether its
  population is in the range; no protocol decision reads it.
  `PopulationRange::ANY` is the range of a node that was given none.
- **`local_signers`**: the signers of the publisher keys a node publishes
  under besides its identity. `into_cip` keys them by their public key,
  drops one whose key is the identity (the identity signer serves it),
  keeps the first of two for one key, and refuses a key that is not a
  valid Ed25519 key (`ProfileError::LocalKeyNotEd25519`).
- **Each local signer signs with the key it names**: the constructor asks
  each for the signature it asks the identity signer for, and verifies it
  against that signer's key; a signer that fails is
  `NodeError::LocalSignerNotEd25519`, with the key. A publication under
  such a key would be signed and then refused on the message path, at the
  first request and not at start.

The node's caller has four more accessors, for both profiles:
`Node::publish_local` and `Node::publish_signed`, which queue a request
when they are called and return a future of the state's answer (a
prototype state answers `UnsupportedProfile`, and a node whose loop has
ended `NodeStopped`); `Node::status`, the state's `CoreStatus`; and
`Node::watch_status`, a receiver of it that the loop refreshes after each
event while a receiver exists and that changes only when the status does.
What was decided there, and how it differs from the design, is
`deviations.md`, W26-1 to W26-11.

## Consequences

- The experiments and the prototype tests cannot be affected by a part of
  the CIP profile: nothing they call can set one.
- A mixture of the two profiles is not a state that exists, within what
  `into_cip` checks (see "Not checked"). A review or a test of the CIP
  profile has one construction to look at.
- A package that adds a part to the CIP profile is told by the compiler
  where it is incomplete.
- The fixture `cip_state` is the only construction site until WP18, and
  tests of later packages that need a CIP-profile state use it. It changes
  when `CipParts` does.
- `NodeError::Profile` has no site that builds it until WP18.
- A reader of the core that needs the epoch cannot forget that there may be
  none: the type makes it handle the case.
- Each of the following single changes to `into_cip` was shown to fail a
  test in `src/state/tests/cip_link.rs`: the symmetric check removed, or
  reduced to the handshake switch; the publisher check removed, or reduced
  to either of its two halves; the identity check removed; the profile not
  set. A policy that always or never says it counts admissions as granted
  fails a test as well.

## Alternatives considered

- **A `profile` parameter on `Node::new` and `NodeState::new`.** Changes the
  construction contract of the experiments and of the existing tests, and
  makes every caller state a profile that all but one do not have.
- **`with_profile(Profile)`** (appendix A 3.6, superseded by DESIGN 6.4).
  Takes the profile and nothing else, so each later part would need its own
  setter, and a state could be in the CIP profile with some of them
  missing.
- **A builder with a method per part.** The same mixture problem, moved to
  run time: a forgotten call is found by a test at best.
- **Two state types, one per profile.** Rules out the mixture by type, but
  the two profiles share most of the core (the registries' folds, the link
  maps, the fan-out, the dedup), and `apply`, the experiments' driver and
  the shell would each need both or a trait over them. One state with one
  checked transition gives the same guarantee where it matters, at
  construction.
- **Let readers use `state.epoch` directly.** Correct today and wrong as
  soon as a state can be between epochs, in every place that was written
  before then.
