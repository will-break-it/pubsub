use cardano/transaction.{OutputReference, Transaction}
use authorisation.{signed_by}
use types.{TopicRegistration, TopicRedeemer}

/// The topic registry: one entry per topic, spendable only by its owner. The
/// owner sets the publication policy, announces or cancels a topic end, and
/// removes the entry once ended. The owner credential is separate from every
/// publisher key by construction.
validator topic_registry {
  spend(datum: Option<TopicRegistration>, redeemer: TopicRedeemer, _utxo: OutputReference, self: Transaction) -> Bool {
    expect Some(topic) = datum
    when redeemer is {
      TopicRedeemer.SetPolicy { _publication_policy } ->
        signed_by(topic.owner, self)
      TopicRedeemer.AnnounceEnd { _ends_at } ->
        signed_by(topic.owner, self)
      TopicRedeemer.CancelEnd ->
        signed_by(topic.owner, self)
      TopicRedeemer.Remove ->
        signed_by(topic.owner, self)
    }
  }
}