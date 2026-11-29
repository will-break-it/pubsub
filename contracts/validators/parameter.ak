use cardano/transaction.{OutputReference, Transaction}
use authorisation.{signed_by}
use types.{Authority, Parameters, ParametersRedeemer}

/// The parameter output: the single shared deployment record. An immutable
/// output is never spendable; an authorised one may be spent only by its
/// credential. The pending-change state machine (announce an epoch ahead, then
/// promote at the named boundary) is the deferred slot-schedule layer of
/// ADR 0048.
validator parameter {
  spend(datum: Option<Parameters>, _redeemer: ParametersRedeemer, _utxo: OutputReference, self: Transaction) -> Bool {
    expect Some(params) = datum
    when params.authority is {
      Authority.Immutable -> False
      Authority.Authorised { credential } ->
        signed_by(credential, self)
    }
    // Deferred: enforce the redeemer-vs-pending state machine (announce /
    // cancel / promote) against the epoch schedule of ADR 0048.
  }
}