//! Why the core dropped a message.
//!
//! Every drop on the message path and in the link handshake of the CIP
//! profile has one of these causes. A cause is a value, so a handler cannot
//! misspell one and the set can be listed; what an operator reads in the log
//! is its [`log_tag`](DropCause::log_tag).

/// Why a message was dropped.
///
/// The first group is the message path, in the order of its checks: the
/// link the message arrived on, the topic, the publisher's standing, the
/// signature, then what the node already holds. The second group is the
/// link handshake of the CIP profile. The last is a node that is in no
/// dissemination epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropCause {
    /// The peer that delivered the message holds no active link with the
    /// node on the message's topic.
    NotLinked,
    /// The node does not subscribe to the topic.
    TopicNotSubscribed,
    /// The topic is not registered.
    TopicNotRegistered,
    /// The publisher's key is not permitted by the topic's publication
    /// policy in the epoch's snapshot.
    PublisherNotAuthorized,
    /// The publisher's key was revoked at the chain tip.
    PublisherRevoked,
    /// The message has no form in the node's profile, so there are no bytes
    /// its signature could cover.
    MalformedForProfile,
    /// The signature does not verify.
    InvalidSignature,
    /// The node already accepted this content.
    Duplicate,
    /// The node already accepted two different contents for the message's
    /// topic, publisher and sequence number.
    SequenceConflict,
    /// The message's position was settled long ago: accepted, or given up
    /// and forgotten.
    Settled,
    /// The topic has as many streams as the node tracks.
    StreamLimit,
    /// The publisher has used up its acceptance allowance for now.
    RateLimited,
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
    /// A link message is of another dissemination epoch than the node's.
    EpochMismatch,
    /// The node is in no dissemination epoch.
    NotParticipating,
}

impl DropCause {
    /// The cause as the operator's log shows it.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::NotLinked => "not_connected",
            Self::TopicNotSubscribed => "topic_not_subscribed",
            Self::TopicNotRegistered => "topic_not_registered",
            Self::PublisherNotAuthorized => "publisher_not_authorized",
            Self::PublisherRevoked => "publisher_revoked",
            Self::MalformedForProfile => "malformed_for_profile",
            Self::InvalidSignature => "invalid_signature",
            Self::Duplicate => "duplicate",
            Self::SequenceConflict => "sequence_conflict",
            Self::Settled => "settled",
            Self::StreamLimit => "stream_limit",
            Self::RateLimited => "rate_limited",
            Self::LinkVocabularyDisabled => "link_vocabulary_disabled",
            Self::PrototypeVocabularyDisabled => "prototype_vocabulary_disabled",
            Self::EmitterNotSender => "emitter_not_sender",
            Self::SelfEmitter => "self_emitter",
            Self::InvalidLinkSignature => "invalid_link_signature",
            Self::EpochMismatch => "epoch_mismatch",
            Self::NotParticipating => "not_participating",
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
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::DropCause;

    /// Every cause, written out: a cause added to the enum is added here by
    /// the `match` below, which does not compile without it.
    const ALL: [DropCause; 19] = [
        DropCause::NotLinked,
        DropCause::TopicNotSubscribed,
        DropCause::TopicNotRegistered,
        DropCause::PublisherNotAuthorized,
        DropCause::PublisherRevoked,
        DropCause::MalformedForProfile,
        DropCause::InvalidSignature,
        DropCause::Duplicate,
        DropCause::SequenceConflict,
        DropCause::Settled,
        DropCause::StreamLimit,
        DropCause::RateLimited,
        DropCause::LinkVocabularyDisabled,
        DropCause::PrototypeVocabularyDisabled,
        DropCause::EmitterNotSender,
        DropCause::SelfEmitter,
        DropCause::InvalidLinkSignature,
        DropCause::EpochMismatch,
        DropCause::NotParticipating,
    ];

    /// The position of a cause in [`ALL`]. Exhaustive, so that a new cause
    /// cannot be left out of the list.
    fn position(cause: DropCause) -> usize {
        match cause {
            DropCause::NotLinked => 0,
            DropCause::TopicNotSubscribed => 1,
            DropCause::TopicNotRegistered => 2,
            DropCause::PublisherNotAuthorized => 3,
            DropCause::PublisherRevoked => 4,
            DropCause::MalformedForProfile => 5,
            DropCause::InvalidSignature => 6,
            DropCause::Duplicate => 7,
            DropCause::SequenceConflict => 8,
            DropCause::Settled => 9,
            DropCause::StreamLimit => 10,
            DropCause::RateLimited => 11,
            DropCause::LinkVocabularyDisabled => 12,
            DropCause::PrototypeVocabularyDisabled => 13,
            DropCause::EmitterNotSender => 14,
            DropCause::SelfEmitter => 15,
            DropCause::InvalidLinkSignature => 16,
            DropCause::EpochMismatch => 17,
            DropCause::NotParticipating => 18,
        }
    }

    #[test]
    fn the_list_of_causes_is_complete_and_in_order() {
        for (index, cause) in ALL.into_iter().enumerate() {
            assert_eq!(position(cause), index);
        }
    }

    // The tags the code logged before the causes were an enum, written out
    // a second time: an operator's filters and alerts are written against
    // them.
    #[test]
    fn a_cause_that_had_a_tag_keeps_it() {
        let kept = [
            (DropCause::NotLinked, "not_connected"),
            (DropCause::TopicNotSubscribed, "topic_not_subscribed"),
            (DropCause::TopicNotRegistered, "topic_not_registered"),
            (
                DropCause::PublisherNotAuthorized,
                "publisher_not_authorized",
            ),
            (DropCause::InvalidSignature, "invalid_signature"),
            (DropCause::Duplicate, "duplicate"),
            (
                DropCause::LinkVocabularyDisabled,
                "link_vocabulary_disabled",
            ),
            (
                DropCause::PrototypeVocabularyDisabled,
                "prototype_vocabulary_disabled",
            ),
            (DropCause::EmitterNotSender, "emitter_not_sender"),
            (DropCause::SelfEmitter, "self_emitter"),
            (DropCause::InvalidLinkSignature, "invalid_link_signature"),
            (DropCause::EpochMismatch, "epoch_mismatch"),
        ];
        for (cause, tag) in kept {
            assert_eq!(cause.log_tag(), tag);
        }
    }

    #[test]
    fn the_causes_new_with_the_enum_have_these_tags() {
        let new = [
            (DropCause::PublisherRevoked, "publisher_revoked"),
            (DropCause::MalformedForProfile, "malformed_for_profile"),
            (DropCause::SequenceConflict, "sequence_conflict"),
            (DropCause::Settled, "settled"),
            (DropCause::StreamLimit, "stream_limit"),
            (DropCause::RateLimited, "rate_limited"),
            (DropCause::NotParticipating, "not_participating"),
        ];
        for (cause, tag) in new {
            assert_eq!(cause.log_tag(), tag);
        }
    }

    // A report is told from a severed link by its tag, and a publication's
    // refusal is answered with it: two causes must never share one.
    #[test]
    fn no_two_causes_share_a_tag() {
        let tags: BTreeSet<&str> = ALL.into_iter().map(DropCause::log_tag).collect();
        assert_eq!(tags.len(), ALL.len());
    }

    #[test]
    fn a_tag_is_lowercase_words_joined_by_underscores() {
        for cause in ALL {
            let tag = cause.log_tag();
            assert!(!tag.is_empty());
            assert!(!tag.starts_with('_') && !tag.ends_with('_') && !tag.contains("__"));
            assert!(tag.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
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
}
