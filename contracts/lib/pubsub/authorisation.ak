use aiken/collection/list
use aiken/collection/pairs
use cardano/address.{Credential, Script, VerificationKey}
use cardano/transaction.{Transaction}

/// Whether `credential` authorises the transaction.
///
/// A verification key does so by being listed among the required signers,
/// which the ledger holds every listed key to. A script does so by running
/// in the transaction: as the withdrawal of its reward account (the
/// "withdraw zero" pattern) or as the lock of an input it spends. Either
/// way the ledger runs the script, so its own conditions hold.
pub fn signed_by(credential: Credential, self: Transaction) -> Bool {
  when credential is {
    VerificationKey(hash) -> list.has(self.extra_signatories, hash)
    Script(_) ->
      pairs.has_key(self.withdrawals, credential) || list.any(
        self.inputs,
        fn(input) { input.output.address.payment_credential == credential },
      )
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
