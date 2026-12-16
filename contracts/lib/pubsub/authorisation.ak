use aiken/collection/list
use aiken/collection/pairs
use aiken/interval.{Finite}
use cardano/address.{Credential, Script, VerificationKey}
use cardano/transaction.{Transaction, Withdraw}
use pubsub/types.{
  Admission, Admitters, Authority, KeyAuthority, Never, OpenAdmission, OpensAt,
  PqAuthority, ScriptAuthority, SomeCosigner,
}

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

/// Whether `authority` acts in the transaction: a key signs, a script
/// runs, and a post-quantum authority's verifier runs (and checks the
/// event; see `slhdsa_verifier`).
pub fn acts(authority: Authority, self: Transaction) -> Bool {
  when authority is {
    KeyAuthority { key_hash } -> list.has(self.extra_signatories, key_hash)
    ScriptAuthority { script_hash } -> signed_by(Script(script_hash), self)
    PqAuthority { verifier, .. } -> verifier_ran(verifier, self)
  }
}

/// Whether the zero withdrawal that runs `verifier` is in the transaction.
/// The ledger runs the script for it, with its own redeemer.
pub fn verifier_ran(verifier: ByteArray, self: Transaction) -> Bool {
  pairs.has_key(self.redeemers, Withdraw(Script(verifier)))
}

/// Whether a post-quantum authority's co-signer, if it has one, signs.
pub fn cosigned(authority: Authority, self: Transaction) -> Bool {
  when authority is {
    PqAuthority { cosigner: SomeCosigner { cosigner }, .. } ->
      list.has(self.extra_signatories, cosigner)
    _ -> True
  }
}

/// Whether the deployment's admission rule lets this transaction create a
/// node entry.
pub fn admitted(admission: Admission, self: Transaction) -> Bool {
  when admission is {
    OpenAdmission -> True
    Admitters { signers, required, opens_at } -> {
      let opened =
        when opens_at is {
          Never -> False
          OpensAt { at } ->
            when self.validity_range.lower_bound.bound_type is {
              Finite(lower) -> lower >= at
              _ -> False
            }
        }
      opened || list.count(
        list.unique(signers),
        fn(key) { list.has(self.extra_signatories, key) },
      ) >= required
    }
  }
}
