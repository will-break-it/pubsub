use cardano/transaction.{OutputReference, Transaction}
use authorisation.{signed_by}
use types.{NodeRegistration, NodeRedeemer}

/// The node registry: one entry per node, spendable only by its operator.
///
/// Authorisation follows ADR 0045/0046/0047/0048: the operator credential
/// authorises updates and retirement; the deposit is a reclaimable bond drawn
/// down by the per-epoch, per-topic participation fee; the claim waits out the
/// withdrawal delay expressed as a slot schedule.
validator node_registry {
  spend(datum: Option<NodeRegistration>, redeemer: NodeRedeemer, _utxo: OutputReference, self: Transaction) -> Bool {
    expect Some(entry) = datum
    when redeemer is {
      NodeRedeemer.Update { topics, _endpoints } ->
        topics != [] && signed_by(entry.operator, self)
      NodeRedeemer.Retire ->
        signed_by(entry.operator, self)
      NodeRedeemer.Claim ->
        claim_allowed(entry, self)
    }
  }
}

/// The claim rule: the deposit is returned, less the accrued participation fee,
/// once the withdrawal delay and the last required participation epoch have
/// ended. Expressing the delay as a slot bound is ADR 0048; wiring the accrued
/// fee arithmetic is ADR 0047. Both are the deferred on-chain-time layer.
fn claim_allowed(_entry: NodeRegistration, _self: Transaction) -> Bool {
  // Deferred (ADR 0047/0048): withdrawal delay + participation-fee accounting.
  // Reject until the slot-schedule arithmetic is wired — an unimplemented
  // rule must never permit spending.
  False
}