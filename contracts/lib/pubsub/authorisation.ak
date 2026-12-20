use aiken/collection/list
use aiken/collection/pairs
use cardano/address.{Credential, Script, VerificationKey}
use cardano/transaction.{Transaction}

/// Whether `credential` authorises the transaction.
///
/// A verification key does so by being listed among the required signers,
/// which the ledger holds every listed key to. A script does so by running
/// for this transaction as the withdrawal from its reward account (the
/// "withdraw zero" pattern): the ledger runs the script, or checks a native
/// script's conditions, for that purpose alone, so its own rules decide.
///
/// A spent input locked by the script does not count. Spending runs the
/// script too, but for its own output and under its own rules for spending
/// it, which need not have anything to do with this transaction's change:
/// a governance script may let anyone spend some of its outputs, and an
/// entry's own registry script lets its operator spend that entry. Taking
/// such a spend for authorisation would hand the credential's authority to
/// whoever can spend any one of its outputs (ADR 0067).
pub fn signed_by(credential: Credential, self: Transaction) -> Bool {
  when credential is {
    VerificationKey(hash) -> list.has(self.extra_signatories, hash)
    Script(_) -> pairs.has_key(self.withdrawals, credential)
  }
}

/// Whether `credential` is a verification key listed among the required
/// signers. The reader takes only such an operator (contract requirements,
/// section 3).
pub fn key_signed(credential: Credential, self: Transaction) -> Bool {
  when credential is {
    VerificationKey(hash) -> list.has(self.extra_signatories, hash)
    Script(_) -> False
  }
}
