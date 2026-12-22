# ADR 0068: Creation guards for both registries, with an entry token per entry

**Status**: Accepted
**Date**: 2026-12-20
**Feature**: the on-chain contracts (`contracts/`) and the chain reader
(`src/chain/index.rs`); contract requirements, sections 3 and 6
**Source**: review of draft PR 6 (findings 3, 4, 5 and the unmet topic
creation rule); ADR 0054 (the reader's rules)

## Context

A script runs when an output it locks is spent, never when one is created.
The first version of the contracts therefore enforced nothing at creation:
anyone could pay a registry an output with any datum, and the reader (ADR
0054) decided which outputs were entries by checking the proof, the
operator's signature, the deposit and the topic identifier's derivation
itself.

That left four gaps the review found:

- **The CIP's topic creation rule was unmet.** CIP-0201, "The topic
  registry", step 1, rule 1: "The validator MUST check both the creation
  count and the derived identifier." With no validator at creation, only
  the reader checked them.
- **Outputs nobody could clean up.** An output at a registry that the
  reader takes for no entry (a short deposit, a datum by hash, a malformed
  topic) could not always be spent: the spending validators only knew the
  operations of real entries, so such an output stayed at the registry for
  good.
- **Counting by datum.** C2 (one spent output per identifier) counted
  inputs by their inline datum, so an output with the same identifier under
  a datum hash escaped it.
- **N6 trusted any output.** A topic given as a reference input to satisfy
  "listed topics exist" was checked for its shape, not for being an entry:
  anyone could pay the topic registry a live-looking datum and list it.

Will chose to add creation guards for both registries now rather than the
topic guard alone.

## Decision

**Each registry script is also the minting policy of its entries' tokens.**
The validators are multi-purpose (Plutus V3): one script hash is the
registry's payment credential and the policy id of its tokens.

1. **One token per entry**, named by the entry's identifier: the node
   identity key (32 bytes) or the topic identifier (32 bytes). An entry's
   output holds exactly one token of its registry's policy, the one with its
   own name, and an inline datum.
2. **Minting is the creation guard.**
   - *Node registry*: every token minted goes to the one output that holds
     it, at the registry, whose inline datum names that key, has the
     layout, is active, names a key operator that signs the transaction,
     carries the node key's proof for that operator, and locks the deposit
     (output and datum at least `Parameters.deposit`, read from the
     parameter output); every topic it lists has a live entry (by its
     token, as a reference input or among the outputs). One entry per key
     remains the reader's rule: of two registrations of one key the
     earlier is the entry.
   - *Topic registry*: a transaction mints at most one topic token; its
     name is the identifier derived from the transaction's first input; the
     output that holds it is live, has the layout, and its owner is no
     listed publisher.
3. **The token follows the entry.** Updates, retirement, announcing and
   cancelling an end keep it in the one continuing output and mint or burn
   none of its name. A claim (node) or a removal (topic) burns it. Burning
   needs the token among the inputs, so a burn-only transaction needs
   nothing of the minting policy; the spending validator decides.
4. **An output without a token is no entry.** Its datum's operator (node)
   or owner (topic) may take it back at once with the new `ReclaimNode` and
   `ReclaimTopic` redeemers, with no notice, since no node ever counted it.
5. **C2 and N6 count tokens.** "One spent output per identifier" counts
   inputs holding the token, whatever their datum. N6 takes a topic as live
   only from an output holding its token.
6. **The reader requires the token** on a deployment whose parameter output
   is marked by a token, which is every deployment on a Cardano network
   (the configuration requires `parameter_token` there). A node output
   without its own token is held but is no entry, and hands nothing on to an
   output that continues it; a topic output without its token is not read.
   The reader's own rules stay: the token is checked beside them, not
   instead of them.
7. **The devnet is unchanged.** It runs no script and marks no parameter
   output, so it has no entry tokens; its builders write no token and the
   reader applies its rules alone.

## Consequences

- The CIP's topic creation rule is enforced on chain.
- Every output at a registry is either an entry, with its token, or can be
  taken back by the operator or owner its datum names. An output whose datum
  does not decode as a registration still cannot be spent; it is no entry
  and costs no one but its sender.
- A transaction that creates a topic and registers a node listing it works
  in one go: the node registry finds the topic's token among the outputs.
- A reader that ignored tokens would still compute the same entries for
  transactions that pass the guards; the token protects it from outputs
  that bypass them.
- An entry is slightly more expensive to create (one minting script run)
  and holds a token alongside its deposit.
- A registration with a script operator stays out (requirements,
  section 7): the guard checks a key's signature, as the reader does.

## Alternatives considered

- *Topic guard now, node guard later* (the review's first recommendation):
  leaves the node registry's reader-only checks and the stuck short-deposit
  outputs; rejected in favour of one mechanism for both.
- *No guard, the reader alone* (the first version): leaves the CIP's
  "validator MUST" unmet.
- *A separate minting policy per registry*: a second script hash to
  configure and to tie to the registry; the multi-purpose script needs
  neither.
- *A token per registry with the identifier in the datum only*: the token
  would then not say which entry it marks, and C2 could not count by it.

## Addendum (2026-12-22): with the post-quantum contracts

The guards and `ReclaimNode`/`ReclaimTopic` carry over to the post-quantum
validators of spec 019, where the two reclaims are event kinds 4 (node) and
7 (topic) for a post-quantum authority. One more lock-up is closed: an
output at a registry that holds no token of the registry and whose datum is
missing or is no registration may be spent by anyone, as nobody can claim
it otherwise. The reader's token rule replaced the node's own
`deployment.creation_guard` switch, which is gone.
