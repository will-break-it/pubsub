use aiken/collection/list
use cardano/address.{Credential}
use cardano/transaction.{Transaction}

/// True if the given payment credential authorises the transaction: a
/// verification-key credential must be present in `extra_signatories`; a script
/// credential's own authorisation must be satisfied by the script inputs the
/// transaction spends.
pub fn signed_by(credential: Credential, self: Transaction) -> Bool {
  when credential is {
    Credential.VerificationKey(vk) -> list.has(self.extra_signatories, vk)
    // Script-credential authorisation: reject until the script's own spend is
    // wired (a script credential must prove its authorisation via its inputs).
    Credential.Script(_hash) -> False
  }
}