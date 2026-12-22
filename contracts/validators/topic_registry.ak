//// The topic registry (CIP, "The topic registry"), with post-quantum
//// authority (feature 019).
////
//// One script, two handlers. As a minting policy it is the creation guard:
//// creating a topic mints one token, named by the topic's identifier, into
//// the entry's output, and a node counts only an entry that holds it. The
//// guard checks at creation what the reader checks (contract requirements,
//// section 3). As a spending validator it governs every change to an
//// entry: requirements C1, C2, T1 to T4 and T7, and FR-005.
////
//// The validator verifies no signature. For a post-quantum authority it
//// requires that the verifier script the authority names ran in the same
//// transaction, as a zero withdrawal; that script rebuilds the event from
//// this spend and checks the signature (`slhdsa_verifier`).

use aiken/collection/list
use aiken/crypto.{blake2b_224}
use cardano/transaction.{Output, OutputReference, Transaction}
use pubsub/authorisation.{acts, cosigned, verifier_ran}
use pubsub/cip
use pubsub/layout
use pubsub/registry.{
  burns_only, closes, continues, first_input, guarded, minted, minted_entry,
  reference_parameters, sole_entry, stray_closes, swept, topic_datum, upper_time,
}
use pubsub/schedule
use pubsub/testing.{
  creating, from_slot, minting, not_after, owner, parameter_hash, pq_authority,
  recovery_key, signing_key, slots, spending, topic_entry, topic_hash,
  topic_output, verifier, wallet, with_withdrawal,
}
use pubsub/types.{
  AcceptHandOver, Burn, Create, Ending, GuardRedeemer, KeyAuthority, Live,
  MaybePqKey, MoveEnd, NoCosigner, NoPqKey, NoProposal, Parameters, PqAuthority,
  PqKey, ProposeHandOver, Proposed, PublicationPolicy, PublisherEntry,
  ReclaimTopic, Recover, RemoveTopic, Restricted, SetPolicy, SlotClock,
  SomeCosigner, SomePqKey, TopicAction, TopicRedeemer, TopicRegistration,
  TopicState,
}

/// `parameter` is the deployment's parameter script, whose output is given
/// as a reference input; `clock` turns the validity range into slots.
validator topic_registry(parameter: ByteArray, clock: SlotClock) {
  mint(redeemer: GuardRedeemer, own: ByteArray, self: Transaction) {
    when redeemer is {
      Create -> create(parameter, own, self)
      Burn -> burns_only(self, own)
    }
  }

  spend(
    datum: Option<Data>,
    redeemer: TopicRedeemer,
    utxo: OutputReference,
    self: Transaction,
  ) {
    let decoded = when datum is {
      Some(raw) ->
        if raw is e: TopicRegistration {
          Some(e)
        } else {
          None
        }
      None -> None
    }
    when decoded is {
      // An output whose datum names no entry is nobody's: it holds no entry
      // token, so anyone may sweep it rather than leave it locked for good.
      None -> swept(self, utxo)
      Some(entry) -> {
        let p = reference_parameters(self, parameter)
        let hash = p.registries.topic_registry
        // C2 and FR-005: the spent entry is the transaction's one input at the
        // registry the parameters name, and at most one registry output
        // follows it.
        let (input, continuing) = sole_entry(self, utxo, hash)
        let upper = upper_time(self)
        let action = redeemer.action
        and {
          // The event is used no later than it says.
          upper <= redeemer.not_after,
          // T1: the authority agrees, by the means the kind calls for.
          authorised(entry, action, self),
          when action is {
            // The entry leaves the chain once its end has come, its token is
            // burnt and its value goes where the event says.
            RemoveTopic { refund } -> {
              expect Ending { ends_at } = entry.state
              and {
                schedule.started(
                  p,
                  ends_at,
                  schedule.earliest_slot(clock, self.validity_range),
                ),
                closes(self, input, continuing, hash, entry.topic_id, refund),
              }
            }
            // An output at the registry without its entry token is no entry:
            // the authority its datum names takes it back at once (ADR 0068).
            ReclaimTopic { refund } -> and {
                !guarded(input.output, hash, entry.topic_id),
                stray_closes(self, input, continuing, hash, refund),
              }
            _ -> {
              expect [output] = continuing
              expect Some(next) = topic_datum(output)
              and {
                continues(input.output, output, hash, entry.topic_id),
                minted(self, hash) == [],
                next.seq == entry.seq + 1,
                layout.unsigned(next.seq),
                // C1, T4, T7: each kind checks the fields it changes; the rest
                // equal the entry's, which its token shows were checked.
                transition(p, clock, upper, entry, next, action, self),
              }
            }
          },
        }
      }
    }
  }

  else(_) {
    fail
  }
}

// ---- creation ----------------------------------------------------------------

/// The creation guard: one topic per transaction, its identifier derived
/// from the transaction's first input (version 2 when the authority is
/// post-quantum), sequence 0, live, nothing proposed, a datum nodes read,
/// and the token named by the identifier in the entry's output alone.
fn create(parameter: ByteArray, own: ByteArray, self: Transaction) -> Bool {
  let p = reference_parameters(self, parameter)
  let (name, output) = minted_entry(self, own)
  expect Some(topic) = topic_datum(output)
  let derived = cip.topic_id_for(first_input(self), topic.authority)
  and {
    p.registries.topic_registry == own,
    topic.topic_id == derived,
    name == derived,
    topic.seq == 0,
    topic.state == Live,
    topic.pending == NoProposal,
    layout.topic(topic),
    layout.recoverable(topic.authority),
  }
}

// ---- authorisation -------------------------------------------------------------

/// Who agrees to a change. A post-quantum authority's co-signer, if any,
/// signs every change. Accepting a hand-over is the proposed authority's
/// act; recovering needs a post-quantum authority with a recovery key,
/// whose verifier checks the recovery key's signature. Everything else is
/// the current authority's act.
fn authorised(
  entry: TopicRegistration,
  action: TopicAction,
  self: Transaction,
) -> Bool {
  cosigned(entry.authority, self) && when action is {
    // The new authority acts, and so does its co-signer, so no hand-over
    // installs a co-signer that has never signed.
    AcceptHandOver -> {
      expect Proposed { to, .. } = entry.pending
      acts(to, self) && cosigned(to, self)
    }
    Recover ->
      when entry.authority is {
        PqAuthority { recovery: SomePqKey { .. }, verifier, .. } ->
          verifier_ran(verifier, self)
        _ -> False
      }
    _ -> acts(entry.authority, self)
  }
}

// ---- transitions ----------------------------------------------------------------

/// T2 and T3, and the hand-over and recovery of feature 019. The
/// identifier and the retention never change; each kind changes its own
/// fields, checks them as a node reads them, and changes nothing else.
fn transition(
  p: Parameters,
  clock: SlotClock,
  upper: Int,
  entry: TopicRegistration,
  next: TopicRegistration,
  action: TopicAction,
  self: Transaction,
) -> Bool {
  let seq = next.seq
  when action is {
    SetPolicy -> and {
        next == TopicRegistration { ..entry, policy: next.policy, seq },
        layout.policy(next.policy, next.authority),
      }
    MoveEnd -> and {
        next == TopicRegistration { ..entry, state: next.state, seq },
        end_moved(
          p,
          entry.state,
          next.state,
          schedule.latest_slot(clock, self.validity_range),
        ),
      }
    // A new proposal, or none to withdraw one.
    ProposeHandOver -> and {
        next == TopicRegistration { ..entry, pending: next.pending, seq },
        when next.pending is {
          Proposed { to, expires } -> and {
              layout.authority(to),
              layout.recoverable(to),
              layout.unsigned(expires),
              expires >= upper,
            }
          NoProposal -> True
        },
      }
    AcceptHandOver -> {
      expect Proposed { to, expires } = entry.pending
      and {
        upper <= expires,
        next == TopicRegistration {
          ..entry,
          authority: to,
          pending: NoProposal,
          seq,
        },
        // T4 under the new authority; `to` itself was checked when proposed.
        layout.policy(next.policy, to),
      }
    }
    Recover -> and {
        next == TopicRegistration {
          ..entry,
          authority: next.authority,
          pending: NoProposal,
          seq,
        },
        layout.authority(next.authority),
        layout.recoverable(next.authority),
        layout.policy(next.policy, next.authority),
        // The new co-signer, if any, signs too.
        cosigned(next.authority, self),
      }
    RemoveTopic { .. } | ReclaimTopic { .. } -> False
  }
}

/// T3: the end is announced, moved later or cancelled with notice for
/// every epoch it touches, and never brought forward.
fn end_moved(
  p: Parameters,
  from: TopicState,
  to: TopicState,
  latest: Int,
) -> Bool {
  when (from, to) is {
    (Live, Ending { ends_at }) ->
      layout.unsigned(ends_at) && schedule.with_notice(p, ends_at, latest)
    (Ending { ends_at: before }, Ending { ends_at: after }) -> and {
        layout.unsigned(after),
        after > before,
        schedule.with_notice(p, before, latest),
        schedule.with_notice(p, after, latest),
      }
    (Ending { ends_at }, Live) -> schedule.with_notice(p, ends_at, latest)
    _ -> False
  }
}

// ---- tests ------------------------------------------------------------------

const key_1 =
  #"1111111111111111111111111111111111111111111111111111111111111111"

const key_2 =
  #"2222222222222222222222222222222222222222222222222222222222222222"

fn spend_with(
  entry: TopicRegistration,
  action: TopicAction,
  self: Transaction,
) -> Bool {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(as_data(entry)),
    TopicRedeemer { action, not_after },
    testing.reference(0),
    self,
  )
}

fn next_of(entry: TopicRegistration) -> TopicRegistration {
  TopicRegistration { ..entry, seq: entry.seq + 1 }
}

fn tx(
  entry: TopicRegistration,
  outputs: List<TopicRegistration>,
  signers: List<ByteArray>,
  range,
) -> Transaction {
  spending(topic_output(entry), list.map(outputs, topic_output), signers, range)
}

fn run_on(
  entry: TopicRegistration,
  action: TopicAction,
  outputs: List<TopicRegistration>,
  signers: List<ByteArray>,
  range,
) -> Bool {
  spend_with(entry, action, tx(entry, outputs, signers, range))
}

fn set_policy(next: TopicRegistration) -> Bool {
  run_on(topic_entry, SetPolicy, [next_of(next)], [owner], slots(0, 1))
}

fn restricted(keys: List<ByteArray>) -> PublicationPolicy {
  Restricted(list.map(keys, fn(key) { PublisherEntry { alg_id: 0, key } }), 1)
}

fn slh(keys: List<ByteArray>, quorum: Int) -> PublicationPolicy {
  Restricted(
    list.map(keys, fn(key) { PublisherEntry { alg_id: 4, key } }),
    quorum,
  )
}

test policy_becomes_restricted() {
  set_policy(
    TopicRegistration { ..topic_entry, policy: restricted([key_1, key_2]) },
  )
}

test policy_becomes_restricted_to_no_one() {
  set_policy(TopicRegistration { ..topic_entry, policy: restricted([]) })
}

test policy_names_a_key_once() fail {
  set_policy(
    TopicRegistration { ..topic_entry, policy: restricted([key_1, key_1]) },
  )
}

test policy_lists_keys_in_order() fail {
  set_policy(
    TopicRegistration { ..topic_entry, policy: restricted([key_2, key_1]) },
  )
}

test policy_names_a_key_once_across_schemes() fail {
  set_policy(
    TopicRegistration {
      ..topic_entry,
      policy: Restricted(
        [
          PublisherEntry { alg_id: 0, key: key_1 },
          PublisherEntry { alg_id: 4, key: key_1 },
        ],
        1,
      ),
    },
  )
}

test a_quorum_of_slh_dsa_publishers() {
  set_policy(
    TopicRegistration { ..topic_entry, policy: slh([key_1, key_2], 2) },
  )
}

test a_quorum_is_at_most_the_list() fail {
  set_policy(
    TopicRegistration { ..topic_entry, policy: slh([key_1, key_2], 3) },
  )
}

test a_quorum_is_at_least_one() fail {
  set_policy(TopicRegistration { ..topic_entry, policy: slh([key_1], 0) })
}

test a_quorum_topic_has_no_ed25519_publisher() fail {
  set_policy(
    TopicRegistration {
      ..topic_entry,
      policy: Restricted(
        [
          PublisherEntry { alg_id: 0, key: key_1 },
          PublisherEntry { alg_id: 4, key: key_2 },
        ],
        2,
      ),
    },
  )
}

test the_owner_is_not_a_publisher() fail {
  let owner_of_key_1 = blake2b_224(key_1)
  let entry = TopicRegistration {
    ..topic_entry,
    authority: KeyAuthority(owner_of_key_1),
  }
  run_on(
    entry,
    SetPolicy,
    [next_of(TopicRegistration { ..entry, policy: restricted([key_1]) })],
    [owner_of_key_1],
    slots(0, 1),
  )
}

test policy_needs_the_owner() fail {
  run_on(
    topic_entry,
    SetPolicy,
    [next_of(TopicRegistration { ..topic_entry, policy: restricted([key_1]) })],
    [],
    slots(0, 1),
  )
}

test update_counts_one_more() fail {
  run_on(
    topic_entry,
    SetPolicy,
    [TopicRegistration { ..topic_entry, policy: restricted([key_1]) }],
    [owner],
    slots(0, 1),
  )
}

test update_keeps_the_retention() fail {
  set_policy(TopicRegistration { ..topic_entry, retention: 3 })
}

test update_keeps_the_identifier() fail {
  set_policy(TopicRegistration { ..topic_entry, topic_id: key_1 })
}

test update_does_not_end_the_topic() fail {
  set_policy(TopicRegistration { ..topic_entry, state: Ending(9) })
}

test set_policy_does_not_hand_over() fail {
  set_policy(
    TopicRegistration {
      ..topic_entry,
      authority: KeyAuthority(testing.operator),
    },
  )
}

test event_not_used_after_its_time() fail {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    Some(as_data(topic_entry)),
    TopicRedeemer { action: SetPolicy, not_after: 500 },
    testing.reference(0),
    tx(topic_entry, [next_of(topic_entry)], [owner], slots(0, 1)),
  )
}

test update_writes_one_registry_output() fail {
  run_on(
    topic_entry,
    SetPolicy,
    [next_of(topic_entry), next_of(topic_entry)],
    [owner],
    slots(0, 1),
  )
}

test update_mints_nothing() fail {
  spend_with(
    topic_entry,
    SetPolicy,
    tx(topic_entry, [next_of(topic_entry)], [owner], slots(0, 1))
      |> minting(topic_hash, key_1, 1),
  )
}

test update_keeps_the_guard_token() fail {
  spend_with(
    topic_entry,
    SetPolicy,
    tx(topic_entry, [], [owner], slots(0, 1))
      |> testing.paying(
          testing.output_at(topic_hash, 2000000, next_of(topic_entry)),
        ),
  )
}

// ---- hand-over ----

const proposal = Proposed { to: KeyAuthority(testing.operator), expires: 5000 }

fn handed_over() -> TopicRegistration {
  next_of(
    TopicRegistration {
      ..topic_entry,
      authority: KeyAuthority(testing.operator),
    },
  )
}

test hand_over_proposed() {
  run_on(
    topic_entry,
    ProposeHandOver,
    [next_of(TopicRegistration { ..topic_entry, pending: proposal })],
    [owner],
    slots(0, 1),
  )
}

test a_pq_hand_over_names_a_recovery_key() fail {
  let to = PqAuthority {
    signing: signing_key,
    recovery: NoPqKey,
    cosigner: NoCosigner,
    verifier,
  }
  run_on(
    topic_entry,
    ProposeHandOver,
    [
      next_of(
        TopicRegistration {
          ..topic_entry,
          pending: Proposed { to, expires: 5000 },
        },
      ),
    ],
    [owner],
    slots(0, 1),
  )
}

test hand_over_proposal_does_not_expire_before_it_is_made() fail {
  run_on(
    topic_entry,
    ProposeHandOver,
    [
      next_of(
        TopicRegistration {
          ..topic_entry,
          pending: Proposed { to: KeyAuthority(testing.operator), expires: 500 },
        },
      ),
    ],
    [owner],
    slots(0, 1),
  )
}

test hand_over_accepted_by_the_new_authority() {
  let proposed = TopicRegistration { ..topic_entry, pending: proposal }
  run_on(
    proposed,
    AcceptHandOver,
    [handed_over()],
    [testing.operator],
    slots(0, 1),
  )
}

test hand_over_not_accepted_by_the_old_authority() fail {
  let proposed = TopicRegistration { ..topic_entry, pending: proposal }
  run_on(proposed, AcceptHandOver, [handed_over()], [owner], slots(0, 1))
}

test hand_over_not_accepted_once_expired() fail {
  let proposed = TopicRegistration { ..topic_entry, pending: proposal }
  run_on(
    proposed,
    AcceptHandOver,
    [handed_over()],
    [testing.operator],
    slots(5, 6),
  )
}

test a_classical_topic_is_handed_to_a_pq_authority() {
  let proposed = TopicRegistration {
    ..topic_entry,
    pending: Proposed { to: pq_authority, expires: 5000 },
  }
  spend_with(
    proposed,
    AcceptHandOver,
    tx(
      proposed,
      [next_of(TopicRegistration { ..topic_entry, authority: pq_authority })],
      [],
      slots(0, 1),
    )
      |> with_withdrawal(verifier),
  )
}

test a_pq_hand_over_needs_the_new_verifier() fail {
  let proposed = TopicRegistration {
    ..topic_entry,
    pending: Proposed { to: pq_authority, expires: 5000 },
  }
  run_on(
    proposed,
    AcceptHandOver,
    [next_of(TopicRegistration { ..topic_entry, authority: pq_authority })],
    [owner],
    slots(0, 1),
  )
}

fn cosigned_to() {
  PqAuthority {
    signing: signing_key,
    recovery: SomePqKey(recovery_key),
    cosigner: SomeCosigner(testing.operator),
    verifier,
  }
}

fn accept_cosigned(signers: List<ByteArray>) -> Bool {
  let proposed = TopicRegistration {
    ..topic_entry,
    pending: Proposed { to: cosigned_to(), expires: 5000 },
  }
  spend_with(
    proposed,
    AcceptHandOver,
    tx(
      proposed,
      [next_of(TopicRegistration { ..topic_entry, authority: cosigned_to() })],
      signers,
      slots(0, 1),
    )
      |> with_withdrawal(verifier),
  )
}

test a_hand_over_needs_the_new_cosigner() fail {
  accept_cosigned([])
}

test a_hand_over_with_the_new_cosigner() {
  accept_cosigned([testing.operator])
}

test nothing_to_accept_without_a_proposal() fail {
  run_on(
    topic_entry,
    AcceptHandOver,
    [next_of(topic_entry)],
    [owner],
    slots(0, 1),
  )
}

// ---- post-quantum authority ----

const pq_entry = TopicRegistration { ..topic_entry, authority: pq_authority }

fn pq_tx(outputs: List<TopicRegistration>, signers: List<ByteArray>) {
  tx(pq_entry, outputs, signers, slots(0, 1)) |> with_withdrawal(verifier)
}

test pq_policy_set_when_the_verifier_runs() {
  spend_with(
    pq_entry,
    SetPolicy,
    pq_tx(
      [
        next_of(
          TopicRegistration { ..pq_entry, policy: slh([key_1, key_2], 2) },
        ),
      ],
      [],
    ),
  )
}

test pq_policy_needs_the_verifier() fail {
  spend_with(
    pq_entry,
    SetPolicy,
    tx(pq_entry, [next_of(pq_entry)], [owner], slots(0, 1)),
  )
}

test pq_policy_needs_the_named_verifier() fail {
  spend_with(
    pq_entry,
    SetPolicy,
    tx(pq_entry, [next_of(pq_entry)], [], slots(0, 1))
      |> with_withdrawal(testing.node_hash),
  )
}

fn cosigned_entry() -> TopicRegistration {
  TopicRegistration {
    ..pq_entry,
    authority: PqAuthority {
      signing: signing_key,
      recovery: SomePqKey(recovery_key),
      cosigner: SomeCosigner(owner),
      verifier,
    },
  }
}

test pq_change_needs_the_cosigner() fail {
  let entry = cosigned_entry()
  spend_with(
    entry,
    SetPolicy,
    tx(entry, [next_of(entry)], [], slots(0, 1)) |> with_withdrawal(verifier),
  )
}

test pq_change_with_the_cosigner() {
  let entry = cosigned_entry()
  spend_with(
    entry,
    SetPolicy,
    tx(entry, [next_of(entry)], [owner], slots(0, 1))
      |> with_withdrawal(verifier),
  )
}

fn recover_to(recovery: MaybePqKey) -> Bool {
  let recovered = PqAuthority {
    signing: recovery_key,
    recovery,
    cosigner: NoCosigner,
    verifier,
  }
  spend_with(
    pq_entry,
    Recover,
    pq_tx([next_of(TopicRegistration { ..pq_entry, authority: recovered })], []),
  )
}

test pq_recovered() {
  recover_to(SomePqKey(signing_key))
}

test recovery_keeps_a_recovery_key() fail {
  recover_to(NoPqKey)
}

test recovery_key_differs_from_the_signing_key() fail {
  recover_to(SomePqKey(recovery_key))
}

fn recover_to_cosigned(signers: List<ByteArray>) -> Bool {
  spend_with(
    pq_entry,
    Recover,
    pq_tx(
      [next_of(TopicRegistration { ..pq_entry, authority: cosigned_to() })],
      signers,
    ),
  )
}

test recovery_needs_the_new_cosigner() fail {
  recover_to_cosigned([])
}

test recovery_with_the_new_cosigner() {
  recover_to_cosigned([testing.operator])
}

test recovery_needs_a_recovery_key() fail {
  let entry = TopicRegistration {
    ..pq_entry,
    authority: PqAuthority {
      signing: signing_key,
      recovery: NoPqKey,
      cosigner: NoCosigner,
      verifier,
    },
  }
  spend_with(
    entry,
    Recover,
    tx(entry, [next_of(entry)], [], slots(0, 1)) |> with_withdrawal(verifier),
  )
}

test a_key_authority_does_not_recover() fail {
  run_on(topic_entry, Recover, [next_of(topic_entry)], [owner], slots(0, 1))
}

test pq_key_is_slh_dsa() fail {
  let bad = PqAuthority {
    signing: PqKey { alg_id: 0, key: signing_key.key },
    recovery: SomePqKey(recovery_key),
    cosigner: NoCosigner,
    verifier,
  }
  spend_with(
    pq_entry,
    Recover,
    pq_tx([next_of(TopicRegistration { ..pq_entry, authority: bad })], []),
  )
}

// ---- the end ----

// Slots [1250, 1260): the last is 1259, so an epoch announced with notice
// starts at 1409 or later: epoch 5 (at 1500) is, epoch 4 (at 1400) is not.
fn move_end(from: TopicRegistration, to: TopicState) -> Bool {
  run_on(
    from,
    MoveEnd,
    [next_of(TopicRegistration { ..from, state: to })],
    [owner],
    slots(1250, 1260),
  )
}

test end_announced_with_notice() {
  move_end(topic_entry, Ending(5))
}

test end_not_announced_inside_the_notice() fail {
  move_end(topic_entry, Ending(4))
}

test end_moved_later() {
  move_end(TopicRegistration { ..topic_entry, state: Ending(5) }, Ending(7))
}

test end_not_brought_forward() fail {
  move_end(TopicRegistration { ..topic_entry, state: Ending(7) }, Ending(6))
}

test end_not_moved_inside_the_notice() fail {
  move_end(TopicRegistration { ..topic_entry, state: Ending(4) }, Ending(9))
}

test end_needs_an_upper_bound() fail {
  run_on(
    topic_entry,
    MoveEnd,
    [next_of(TopicRegistration { ..topic_entry, state: Ending(5) })],
    [owner],
    from_slot(1250),
  )
}

test end_changes_nothing_else() fail {
  run_on(
    topic_entry,
    MoveEnd,
    [
      next_of(
        TopicRegistration {
          ..topic_entry,
          policy: restricted([key_1]),
          state: Ending(5),
        },
      ),
    ],
    [owner],
    slots(1250, 1260),
  )
}

test end_cancelled_with_notice() {
  move_end(TopicRegistration { ..topic_entry, state: Ending(5) }, Live)
}

test end_not_cancelled_inside_the_notice() fail {
  move_end(TopicRegistration { ..topic_entry, state: Ending(4) }, Live)
}

test a_live_topic_has_no_end_to_cancel() fail {
  move_end(topic_entry, Live)
}

// ---- removal ----

const ending = TopicRegistration { ..topic_entry, state: Ending(5) }

fn refund() -> Output {
  Output {
    ..testing.output_at(topic_hash, 2000000, ending),
    address: wallet,
    datum: transaction.NoDatum,
  }
}

fn remove(
  entry: TopicRegistration,
  outputs: List<TopicRegistration>,
  range,
  burn: Int,
) -> Bool {
  spend_with(
    entry,
    RemoveTopic(wallet),
    tx(entry, outputs, [owner], range)
      |> testing.paying(refund())
      |> minting(topic_hash, entry.topic_id, burn),
  )
}

test removed_once_ended() {
  remove(ending, [], slots(1500, 1600), -1)
}

test not_removed_before_its_end() fail {
  remove(ending, [], slots(1499, 1600), -1)
}

test a_live_topic_is_not_removed() fail {
  remove(topic_entry, [], slots(99999, 100000), -1)
}

test removal_leaves_no_continuation() fail {
  remove(ending, [next_of(ending)], slots(1500, 1600), -1)
}

test removal_burns_the_token() fail {
  remove(ending, [], slots(1500, 1600), 0)
}

fn remove_stray(signers: List<ByteArray>, refunded: Bool) -> Bool {
  let self = spending(
    testing.output_at(topic_hash, 2000000, topic_entry),
    [],
    signers,
    slots(0, 1),
  )
  spend_with(
    topic_entry,
    ReclaimTopic(wallet),
    if refunded {
      self |> testing.paying(refund())
    } else {
      self
    },
  )
}

test an_output_without_a_token_is_taken_back_by_its_owner() {
  remove_stray([owner], True)
}

test an_output_without_a_token_needs_its_owner() fail {
  remove_stray([], True)
}

test an_output_without_a_token_is_refunded() fail {
  remove_stray([owner], False)
}

test removal_refunds_the_value() fail {
  spend_with(
    ending,
    RemoveTopic(wallet),
    tx(ending, [], [owner], slots(1500, 1600))
      |> minting(topic_hash, ending.topic_id, -1),
  )
}

// ---- the creation guard ----

/// The topic `creating` derives: its first input is the fee wallet's.
fn created(authority) -> TopicRegistration {
  TopicRegistration {
    ..topic_entry,
    authority,
    topic_id: cip.topic_id_for(testing.fuel(0).output_reference, authority),
  }
}

fn create_with(entry: TopicRegistration, name: ByteArray, quantity: Int) -> Bool {
  topic_registry.mint(
    parameter_hash,
    testing.clock,
    Create,
    topic_hash,
    creating([topic_output(entry)], [], slots(0, 1))
      |> minting(topic_hash, name, quantity),
  )
}

test a_topic_is_created_with_its_token() {
  let entry = created(KeyAuthority(owner))
  create_with(entry, entry.topic_id, 1)
}

test a_pq_topic_has_a_version_2_identifier() {
  let entry = created(pq_authority)
  create_with(entry, entry.topic_id, 1)
}

test a_pq_topic_is_created_with_a_recovery_key() fail {
  let entry = created(
    PqAuthority {
      signing: signing_key,
      recovery: NoPqKey,
      cosigner: NoCosigner,
      verifier,
    },
  )
  create_with(entry, entry.topic_id, 1)
}

test a_pq_topic_with_a_version_1_identifier_is_refused() fail {
  let entry = TopicRegistration {
    ..created(pq_authority),
    topic_id: cip.topic_id(testing.fuel(0).output_reference),
  }
  create_with(entry, entry.topic_id, 1)
}

test a_topic_identifier_is_derived() fail {
  let entry = TopicRegistration {
    ..created(KeyAuthority(owner)),
    topic_id: key_1,
  }
  create_with(entry, key_1, 1)
}

test one_token_per_topic() fail {
  let entry = created(KeyAuthority(owner))
  create_with(entry, entry.topic_id, 2)
}

test a_topic_starts_at_sequence_0() fail {
  let entry = next_of(created(KeyAuthority(owner)))
  create_with(entry, entry.topic_id, 1)
}

test a_topic_starts_live() fail {
  let entry = TopicRegistration {
    ..created(KeyAuthority(owner)),
    state: Ending(9),
  }
  create_with(entry, entry.topic_id, 1)
}

test a_topic_starts_with_nothing_proposed() fail {
  let entry = TopicRegistration {
    ..created(KeyAuthority(owner)),
    pending: proposal,
  }
  create_with(entry, entry.topic_id, 1)
}

test a_topic_is_created_with_a_policy_nodes_read_alike() fail {
  let entry = TopicRegistration {
    ..created(KeyAuthority(owner)),
    policy: restricted([key_2, key_1]),
  }
  create_with(entry, entry.topic_id, 1)
}

test tokens_are_burnt() {
  topic_registry.mint(
    parameter_hash,
    testing.clock,
    Burn,
    topic_hash,
    creating([], [], slots(0, 1)) |> minting(topic_hash, key_1, -1),
  )
}

test burning_mints_nothing() fail {
  topic_registry.mint(
    parameter_hash,
    testing.clock,
    Burn,
    topic_hash,
    creating([], [], slots(0, 1)) |> minting(topic_hash, key_1, 1),
  )
}

test a_guarded_entry_is_not_reclaimed() fail {
  spend_with(
    topic_entry,
    ReclaimTopic(wallet),
    tx(topic_entry, [], [owner], slots(0, 1)) |> testing.paying(refund()),
  )
}

fn sweep(datum: Option<Data>, spent: Output) -> Bool {
  topic_registry.spend(
    parameter_hash,
    testing.clock,
    datum,
    TopicRedeemer { action: SetPolicy, not_after },
    testing.reference(0),
    spending(spent, [], [], slots(0, 1)),
  )
}

test an_output_with_an_unreadable_datum_is_swept_by_anyone() {
  sweep(Some(as_data(#"00")), testing.output_at(topic_hash, 2000000, #"00"))
}

test an_output_holding_a_token_is_not_swept() fail {
  sweep(
    None,
    testing.with_token(
      testing.output_at(topic_hash, 2000000, #"00"),
      topic_hash,
      "x",
    ),
  )
}
