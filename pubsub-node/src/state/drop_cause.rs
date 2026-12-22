//! Why the core dropped a message.
//!
//! Every drop on the message path and in the link handshake of the CIP
//! profile has one of these causes. A cause is a value, so a handler cannot
//! misspell one and the set can be listed; what an operator reads in the log
//! is its [`log_tag`](DropCause::log_tag).

/// Why a message was dropped.
///
/// The first group is the message path, in the order of its checks: the
/// link the message arrived on, the topic, the message's version, the
/// publisher's standing and scheme, the signature and whether the node can
/// check it, then what the node already holds. Of a published message,
/// every cause up to [`SchemeNotBuilt`](Self::SchemeNotBuilt) is met
/// before any verifier is asked, and so is a [`Duplicate`](Self::Duplicate)
/// whose signature is the one the node verified; the causes from
/// [`InvalidSignature`](Self::InvalidSignature) on are met after it. The
/// second group is the
/// link handshake of the CIP profile. Then a node that is in no
/// dissemination epoch, and last the recovery exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropCause {
    /// The peer that delivered the message holds no active link with the
    /// node on the message's topic. Before the signature.
    NotLinked,
    /// The node does not subscribe to the topic. Before the signature.
    TopicNotSubscribed,
    /// The topic is not registered. Before the signature.
    TopicNotRegistered,
    /// A message of version 2, which a publisher whose scheme is not
    /// Ed25519 sends, on an open topic. Only a restricted topic says which
    /// scheme a key is of, so an open topic takes version 1 alone. Its
    /// signature is not checked.
    VersionNotAllowed,
    /// The publisher's key is not permitted by the topic's publication
    /// policy in the epoch's snapshot. Before the signature.
    PublisherNotAuthorized,
    /// The publisher's key was revoked at the chain tip, or listed there
    /// under another scheme. Before the signature.
    PublisherRevoked,
    /// The message states another signature scheme than the one the
    /// topic's list gives its key. Its signature is not checked, so this
    /// says nothing of the peer that delivered it.
    SchemeMismatch,
    /// The message has no form in the node's profile, so there are no bytes
    /// its signature could cover. Before the signature.
    MalformedForProfile,
    /// The node was built without a verifier for the message's scheme. Its
    /// signature is not checked, so this says nothing of the peer that
    /// delivered it.
    SchemeNotBuilt,
    /// The signature does not verify.
    InvalidSignature,
    /// The node already accepted this content. Before the signature when
    /// the message carries the very signature the node verified, after it
    /// when another.
    Duplicate,
    /// The node already accepted two different contents for the message's
    /// topic, publisher and sequence number. After the signature, as are
    /// the causes of the acceptance point that follow.
    SequenceConflict,
    /// The message's position is settled: the node accepted a content
    /// there that it no longer knows by its hash, or gave the position up
    /// so long ago that it has forgotten it.
    Settled,
    /// The message lies strictly inside a missing range of its stream,
    /// which has as many missing ranges as the node tracks. The position
    /// stays missing.
    GapLimit,
    /// The message is the first of its stream, and its topic has as many
    /// streams as the node tracks, none of which may go.
    StreamLimit,
    /// The acceptance allowance of the publisher's stream does not cover
    /// the message now.
    RateLimited,
    /// The budget of the message's topic, over all its publishers, does
    /// not cover the message now (ADR 0074). Before the signature, which
    /// is then not checked, or after it.
    TopicRateLimited,
    /// A link message reached a node in the prototype profile, which does
    /// not speak the link vocabulary.
    LinkVocabularyDisabled,
    /// A prototype connection message reached a node in the CIP profile,
    /// which does not speak that vocabulary.
    PrototypeVocabularyDisabled,
    /// A link message carries another emitter than the peer that delivered
    /// it.
    EmitterNotSender,
    /// A link message carries the node itself as its emitter.
    SelfEmitter,
    /// The signature of a link message does not verify for this node.
    InvalidLinkSignature,
    /// A link message, or a request of the recovery exchange, is of another
    /// dissemination epoch than the node's.
    EpochMismatch,
    /// The node is in no dissemination epoch.
    NotParticipating,
    /// A message of the recovery exchange reached a node that takes no
    /// part in it: a node in the prototype profile.
    RecoveryDisabled,
    /// A request of the recovery exchange names what no request may name.
    MalformedRequest,
    /// A request of the recovery exchange found the peer's allowance or
    /// the node's too low for a request, or for the first message of its
    /// answer, and the peer was told to wait in this tick already.
    ServeBudgetExhausted,
    /// A response of the recovery exchange answers no request of the node.
    UnsolicitedResponse,
    /// A response of the recovery exchange is not one a response to its
    /// request may be.
    MalformedResponse,
}

impl DropCause {
    /// The cause as the operator's log shows it. Four of the tags also
    /// leave the node as the cause of a report of misbehaviour: those of
    /// [`InvalidSignature`](Self::InvalidSignature),
    /// [`EmitterNotSender`](Self::EmitterNotSender),
    /// [`InvalidLinkSignature`](Self::InvalidLinkSignature) and
    /// [`MalformedResponse`](Self::MalformedResponse).
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::NotLinked => "not_connected",
            Self::TopicNotSubscribed => "topic_not_subscribed",
            Self::TopicNotRegistered => "topic_not_registered",
            Self::VersionNotAllowed => "version_not_allowed",
            Self::PublisherNotAuthorized => "publisher_not_authorized",
            Self::PublisherRevoked => "publisher_revoked",
            Self::SchemeMismatch => "scheme_mismatch",
            Self::MalformedForProfile => "malformed_for_profile",
            Self::SchemeNotBuilt => "scheme_not_built",
            Self::InvalidSignature => "invalid_signature",
            Self::Duplicate => "duplicate",
            Self::SequenceConflict => "sequence_conflict",
            Self::Settled => "settled",
            Self::GapLimit => "gap_limit",
            Self::StreamLimit => "stream_limit",
            Self::RateLimited => "rate_limited",
            Self::TopicRateLimited => "topic_rate_limited",
            Self::LinkVocabularyDisabled => "link_vocabulary_disabled",
            Self::PrototypeVocabularyDisabled => "prototype_vocabulary_disabled",
            Self::EmitterNotSender => "emitter_not_sender",
            Self::SelfEmitter => "self_emitter",
            Self::InvalidLinkSignature => "invalid_link_signature",
            Self::EpochMismatch => "epoch_mismatch",
            Self::NotParticipating => "not_participating",
            Self::RecoveryDisabled => "recovery_disabled",
            Self::MalformedRequest => "malformed_request",
            Self::ServeBudgetExhausted => "serve_budget_exhausted",
            Self::UnsolicitedResponse => "unsolicited_response",
            Self::MalformedResponse => "malformed_response",
        }
    }

    /// Whether a link message dropped for this cause is a violation
    /// attributable to the peer that delivered it, which is reported and
    /// severs nothing: the peer forwarded a message of another emitter, or
    /// one whose signature does not verify for this node.
    #[must_use]
    pub(crate) const fn is_handshake_violation(self) -> bool {
        matches!(self, Self::EmitterNotSender | Self::InvalidLinkSignature)
    }

    /// Whether `tag` is the tag of a cause a link-handshake violation is
    /// reported with ([`is_handshake_violation`](Self::is_handshake_violation)),
    /// and so not the tag of a severed link.
    pub(crate) fn tags_handshake_violation(tag: &str) -> bool {
        [Self::EmitterNotSender, Self::InvalidLinkSignature]
            .into_iter()
            .any(|cause| cause.log_tag() == tag)
    }

    /// Whether `tag` is the tag of the cause a response of the recovery
    /// exchange is reported with that is not one a response to its
    /// request may be, and so not the tag of a severed link.
    pub(crate) fn tags_response_violation(tag: &str) -> bool {
        Self::MalformedResponse.log_tag() == tag
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::DropCause;

    /// Every cause, written out: a cause added to the enum is added here by
    /// the `match` below, which does not compile without it.
    const ALL: [DropCause; 29] = [
        DropCause::NotLinked,
        DropCause::TopicNotSubscribed,
        DropCause::TopicNotRegistered,
        DropCause::VersionNotAllowed,
        DropCause::PublisherNotAuthorized,
        DropCause::PublisherRevoked,
        DropCause::SchemeMismatch,
        DropCause::MalformedForProfile,
        DropCause::SchemeNotBuilt,
        DropCause::InvalidSignature,
        DropCause::Duplicate,
        DropCause::SequenceConflict,
        DropCause::Settled,
        DropCause::GapLimit,
        DropCause::StreamLimit,
        DropCause::RateLimited,
        DropCause::TopicRateLimited,
        DropCause::LinkVocabularyDisabled,
        DropCause::PrototypeVocabularyDisabled,
        DropCause::EmitterNotSender,
        DropCause::SelfEmitter,
        DropCause::InvalidLinkSignature,
        DropCause::EpochMismatch,
        DropCause::NotParticipating,
        DropCause::RecoveryDisabled,
        DropCause::MalformedRequest,
        DropCause::ServeBudgetExhausted,
        DropCause::UnsolicitedResponse,
        DropCause::MalformedResponse,
    ];

    /// The position of a cause in [`ALL`]. Exhaustive, so that a new cause
    /// cannot be left out of the list.
    fn position(cause: DropCause) -> usize {
        match cause {
            DropCause::NotLinked => 0,
            DropCause::TopicNotSubscribed => 1,
            DropCause::TopicNotRegistered => 2,
            DropCause::VersionNotAllowed => 3,
            DropCause::PublisherNotAuthorized => 4,
            DropCause::PublisherRevoked => 5,
            DropCause::SchemeMismatch => 6,
            DropCause::MalformedForProfile => 7,
            DropCause::SchemeNotBuilt => 8,
            DropCause::InvalidSignature => 9,
            DropCause::Duplicate => 10,
            DropCause::SequenceConflict => 11,
            DropCause::Settled => 12,
            DropCause::GapLimit => 13,
            DropCause::StreamLimit => 14,
            DropCause::RateLimited => 15,
            DropCause::TopicRateLimited => 16,
            DropCause::LinkVocabularyDisabled => 17,
            DropCause::PrototypeVocabularyDisabled => 18,
            DropCause::EmitterNotSender => 19,
            DropCause::SelfEmitter => 20,
            DropCause::InvalidLinkSignature => 21,
            DropCause::EpochMismatch => 22,
            DropCause::NotParticipating => 23,
            DropCause::RecoveryDisabled => 24,
            DropCause::MalformedRequest => 25,
            DropCause::ServeBudgetExhausted => 26,
            DropCause::UnsolicitedResponse => 27,
            DropCause::MalformedResponse => 28,
        }
    }

    #[test]
    fn the_list_of_causes_is_complete_and_in_order() {
        for (index, cause) in ALL.into_iter().enumerate() {
            assert_eq!(position(cause), index);
        }
    }

    // Three tags leave the node in an effect, as the cause of a report of
    // misbehaviour, and are read there by the shell and by the experiments.
    // Every other tag is a field of the operator's log and of nothing else,
    // and what the log says is not a test's to assert.
    #[test]
    fn the_tags_a_report_carries_are_these() {
        let reported = [
            (DropCause::InvalidSignature, "invalid_signature"),
            (DropCause::EmitterNotSender, "emitter_not_sender"),
            (DropCause::InvalidLinkSignature, "invalid_link_signature"),
        ];
        for (cause, tag) in reported {
            assert_eq!(cause.log_tag(), tag);
        }
    }

    // A report of a handshake violation is told from a severed link by its
    // tag, so two causes must never share one, whatever the tags are.
    #[test]
    fn no_two_causes_share_a_tag() {
        let tags: BTreeSet<&str> = ALL.into_iter().map(DropCause::log_tag).collect();
        assert_eq!(tags.len(), ALL.len());
    }

    // Exactly the two failures a peer can be held to: a message of another
    // emitter, and a signature that does not verify for this node. An
    // invalid message signature severs a link and is not one of them.
    #[test]
    fn two_causes_are_handshake_violations() {
        for cause in ALL {
            let expected = matches!(
                cause,
                DropCause::EmitterNotSender | DropCause::InvalidLinkSignature
            );
            assert_eq!(cause.is_handshake_violation(), expected, "{cause:?}");
            assert_eq!(
                DropCause::tags_handshake_violation(cause.log_tag()),
                expected,
                "{cause:?}"
            );
        }
        assert!(!DropCause::tags_handshake_violation(""));
        assert!(!DropCause::tags_handshake_violation("emitter_not_sende"));
    }

    #[test]
    fn exactly_one_cause_reports_a_response_that_no_response_may_be() {
        for cause in ALL {
            assert_eq!(
                DropCause::tags_response_violation(cause.log_tag()),
                cause == DropCause::MalformedResponse,
                "{cause:?}"
            );
        }
        assert!(!DropCause::tags_response_violation(""));
    }
}
