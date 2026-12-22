//! Every domain tag of the reference implementation.
//!
//! A preimage that is hashed or signed begins with `LP(tag)`, so that bytes
//! made for one purpose cannot be replayed into another (CIP, "Canonical
//! encoding and domain separation"). This is the only file that may declare a
//! tag: the tests below then see the whole set and check that no two tags
//! collide.
//!
//! The set is final for this implementation. Tags whose first use arrives in
//! a later change are declared here already, so that the distinctness check
//! never has to be repeated against a growing list.
//!
//! One tag may be a textual prefix of another (`pubsub/session/v1` and
//! `pubsub/session/v1/key`). That is harmless, because a tag only ever
//! enters a preimage behind its length prefix, and two tags of different
//! length differ in that prefix. The tests assert the property that matters:
//! the `LP` forms are pairwise prefix-free.

/// Declares the tags, and for the tests a list of all of them, so that a tag
/// added to this file cannot be left out of the distinctness checks.
macro_rules! tags {
    ($( $(#[$attribute:meta])* $visibility:vis const $name:ident: &[u8] = $value:literal; )+) => {
        $( $(#[$attribute])* $visibility const $name: &[u8] = $value; )+

        /// Every tag declared in this file, with its name.
        #[cfg(test)]
        const ALL: &[(&str, &[u8])] = &[ $( (stringify!($name), $name) ),+ ];
    };
}

tags! {
    // Block 1: protocol tags. Another implementation must reproduce these
    // bytes to interoperate.

    /// The signature input and hash preimage of a published message.
    pub const MESSAGE_V1: &[u8] = b"pubsub/message/v1";
    /// The signature input and hash preimage of a published message of a
    /// publisher whose scheme is not Ed25519 (Appendix F, F.3).
    pub const MESSAGE_V2: &[u8] = b"pubsub/message/v2";
    /// The relay gate of the evaluated hash baseline.
    pub const GATE_RELAY_V1: &[u8] = b"pubsub/gate/relay/v1";
    /// The link handshake signature input, version 3 (recipient and
    /// deployment bound).
    pub const LINK_V3: &[u8] = b"pubsub/link/v3";
    /// The registration proof signed by a node identity key.
    pub const REGISTER_V1: &[u8] = b"pubsub/register/v1";
    /// The registration proof of version 2, which also names the
    /// deployment and the node's post-quantum root (spec 019, ADR 0073).
    pub const REGISTER_V2: &[u8] = b"pubsub/register/v2";
    /// The topic identifier derivation.
    pub const TOPIC_V1: &[u8] = b"pubsub/topic/v1";
    /// The topic identifier derivation for a topic with a post-quantum
    /// authority, which binds the authority (feature 019).
    pub const TOPIC_V2: &[u8] = b"pubsub/topic/v2";
    /// The session handshake transcript.
    pub const SESSION_V1: &[u8] = b"pubsub/session/v1";
    /// The derivation of a session's frame key.
    pub const SESSION_KEY_V1: &[u8] = b"pubsub/session/v1/key";
    /// The derivation of a session identifier.
    pub const SESSION_ID_V1: &[u8] = b"pubsub/session/v1/id";
    /// The epoch randomness derived from the ledger epoch nonce.
    pub const BEACON_LEDGER_V1: &[u8] = b"pubsub/beacon/ledger-nonce/v1";
    /// The digest of a registry snapshot. Version 2 covers each publisher's
    /// signature scheme; version 1 did not and is no longer written.
    pub const SNAPSHOT_V2: &[u8] = b"pubsub/snapshot/v2";

    // Block 2: tags of this implementation and of its devnet. Never required
    // of another implementation.

    /// The epoch randomness of the deterministic test beacon.
    pub const BEACON_DETERMINISTIC_V1: &[u8] = b"pubsub/beacon/deterministic/v1";
    /// The randomness of a frozen epoch, derived from the epoch's before it
    /// (frozen-snapshot mode, outside the CIP).
    pub const FROZEN_ETA_V1: &[u8] = b"pubsub/frozen-eta/v1";
    /// The identifier of a devnet transaction.
    pub const DEVNET_TX_V1: &[u8] = b"pubsub/devnet/tx/v1";
    /// The script hashes of a devnet deployment.
    pub const DEVNET_SCRIPT_V1: &[u8] = b"pubsub/devnet/script/v1";
    /// The operator credentials of a devnet.
    pub const DEVNET_OPERATOR_V1: &[u8] = b"pubsub/devnet/operator/v1";
    /// The node keys of a devnet.
    pub const DEVNET_KEY_V1: &[u8] = b"pubsub/devnet/key/v1";
    /// The spendable outputs a devnet starts with.
    pub const DEVNET_FUEL_V1: &[u8] = b"pubsub/devnet/fuel/v1";
    /// The digest of the operator's published profile values.
    pub const PROFILE_DIGEST_V1: &[u8] = b"pubsub-node/profile/v1";
    /// The node's private selection secret, derived from its key seed.
    pub(crate) const SELECTION_SECRET_V1: &[u8] = b"pubsub-node/selection-secret/v1";
    /// The seed of the node's private pick order.
    pub(crate) const SELECTION_DRAW_V1: &[u8] = b"pubsub-node/selection/v1";
    /// The per-round start offset among the peers asked during catch-up.
    pub(crate) const CATCHUP_OFFSET_V1: &[u8] = b"pubsub-node/catchup-offset/v1";
    /// What a node signs once with a publisher key of another scheme than
    /// Ed25519 as it starts, to check its signer; never sent.
    pub(crate) const SIGNER_PROBE_V1: &[u8] = b"pubsub-node/signer-probe/v1";
}

#[cfg(test)]
mod tests {
    use super::ALL;
    use crate::cip::lp::lp;

    /// The set the design fixes, written out a second time: a tag that is
    /// edited, dropped or added without a decision fails here.
    const DESIGN: &[(&str, &str)] = &[
        ("MESSAGE_V1", "pubsub/message/v1"),
        ("MESSAGE_V2", "pubsub/message/v2"),
        ("GATE_RELAY_V1", "pubsub/gate/relay/v1"),
        ("LINK_V3", "pubsub/link/v3"),
        ("REGISTER_V1", "pubsub/register/v1"),
        ("REGISTER_V2", "pubsub/register/v2"),
        ("TOPIC_V1", "pubsub/topic/v1"),
        ("TOPIC_V2", "pubsub/topic/v2"),
        ("SESSION_V1", "pubsub/session/v1"),
        ("SESSION_KEY_V1", "pubsub/session/v1/key"),
        ("SESSION_ID_V1", "pubsub/session/v1/id"),
        ("BEACON_LEDGER_V1", "pubsub/beacon/ledger-nonce/v1"),
        ("SNAPSHOT_V2", "pubsub/snapshot/v2"),
        ("BEACON_DETERMINISTIC_V1", "pubsub/beacon/deterministic/v1"),
        ("FROZEN_ETA_V1", "pubsub/frozen-eta/v1"),
        ("DEVNET_TX_V1", "pubsub/devnet/tx/v1"),
        ("DEVNET_SCRIPT_V1", "pubsub/devnet/script/v1"),
        ("DEVNET_OPERATOR_V1", "pubsub/devnet/operator/v1"),
        ("DEVNET_KEY_V1", "pubsub/devnet/key/v1"),
        ("DEVNET_FUEL_V1", "pubsub/devnet/fuel/v1"),
        ("PROFILE_DIGEST_V1", "pubsub-node/profile/v1"),
        ("SELECTION_SECRET_V1", "pubsub-node/selection-secret/v1"),
        ("SELECTION_DRAW_V1", "pubsub-node/selection/v1"),
        ("CATCHUP_OFFSET_V1", "pubsub-node/catchup-offset/v1"),
        ("SIGNER_PROBE_V1", "pubsub-node/signer-probe/v1"),
    ];

    /// Calls `check` on every unordered pair of declared tags.
    fn for_each_pair(mut check: impl FnMut((&str, &[u8]), (&str, &[u8]))) {
        for (i, left) in ALL.iter().enumerate() {
            for right in &ALL[i + 1..] {
                check(*left, *right);
            }
        }
    }

    #[test]
    fn the_declared_set_is_the_design_set() {
        let declared: Vec<(&str, &[u8])> = ALL.to_vec();
        let design: Vec<(&str, &[u8])> = DESIGN
            .iter()
            .map(|(name, text)| (*name, text.as_bytes()))
            .collect();
        assert_eq!(declared, design);
    }

    #[test]
    fn tags_are_pairwise_distinct() {
        for_each_pair(|(left_name, left), (right_name, right)| {
            assert_ne!(left_name, right_name);
            assert_ne!(
                left, right,
                "{left_name} and {right_name} are the same bytes"
            );
        });
    }

    #[test]
    fn length_prefixed_forms_are_pairwise_prefix_free() {
        for_each_pair(|(left_name, left), (right_name, right)| {
            let (left, right) = (lp(left), lp(right));
            assert!(
                !left.starts_with(&right) && !right.starts_with(&left),
                "LP({left_name}) and LP({right_name}): one is a prefix of the other",
            );
        });
    }

    #[test]
    fn the_length_prefix_separates_a_tag_from_its_textual_extension() {
        // The case the prefix-free check exists for: as text, one tag begins
        // with the other.
        assert!(super::SESSION_KEY_V1.starts_with(super::SESSION_V1));
        assert!(!lp(super::SESSION_KEY_V1).starts_with(&lp(super::SESSION_V1)));
    }

    #[test]
    fn tags_are_printable_ascii_in_one_of_the_two_namespaces() {
        for (name, tag) in ALL {
            assert!(
                tag.iter().all(u8::is_ascii_graphic),
                "{name} has a byte outside printable ASCII",
            );
            assert!(
                tag.starts_with(b"pubsub/") || tag.starts_with(b"pubsub-node/"),
                "{name} is in neither namespace",
            );
        }
    }
}
