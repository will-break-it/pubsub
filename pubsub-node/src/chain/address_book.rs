//! The address book: what the chain reader last read about who is
//! registered and where each node can be reached, held where the transport
//! can ask.
//!
//! The reader writes two things into the book, each whole:
//!
//! - the endpoints of every node entry at the confirmed horizon
//!   ([`AddressBook::replace_horizon`]), and
//! - the node keys of the registry snapshots in use
//!   ([`AddressBook::set_snapshot_keys`]).
//!
//! The transport reads it through [`PeerDirectory`]. Endpoints are those of
//! the horizon alone: a changed endpoint list holds from the moment the
//! chain confirms it, whatever an epoch's snapshot says (CIP, "Lifecycle
//! and the registration cutoff"). A key is registered if either holds it.
//!
//! A book is a handle: its copies are the same book. Endpoints never reach
//! the node's state, which derives nothing from them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock, RwLockWriteGuard};

use super::datum::Endpoint;
use crate::crypto::PublicKey;
use crate::network::PeerDirectory;
use crate::peer::PeerId;

/// The endpoints of every node entry at the confirmed horizon, by identity
/// key. An entry that lists no endpoint is here with none.
type Horizon = Arc<BTreeMap<PublicKey, Vec<Endpoint>>>;

/// What the book holds. Each part is replaced whole, by swapping a pointer.
#[derive(Debug, Default)]
struct Entries {
    horizon: Horizon,
    /// The node keys of the snapshots in use.
    snapshot_keys: Arc<BTreeSet<PublicKey>>,
}

/// The registry's answers about peers, as the chain reader last gave them.
/// See the [module documentation](self).
///
/// A new book holds nothing: nobody is registered and nobody has an
/// endpoint.
#[derive(Clone, Debug, Default)]
pub struct AddressBook {
    entries: Arc<RwLock<Entries>>,
}

impl AddressBook {
    /// Takes `entries` as the endpoints of every node entry at the
    /// confirmed horizon, in place of what the book held. A key that is
    /// not among them has no endpoint from now on.
    pub fn replace_horizon(&self, entries: BTreeMap<PublicKey, Vec<Endpoint>>) {
        self.write().horizon = Arc::new(entries);
    }

    /// Takes `keys` as the node keys of the snapshots in use, in place of
    /// what the book held.
    pub fn set_snapshot_keys(&self, keys: Arc<BTreeSet<PublicKey>>) {
        self.write().snapshot_keys = keys;
    }

    /// The book, to replace one of its parts.
    fn write(&self) -> RwLockWriteGuard<'_, Entries> {
        // A lock is poisoned when a thread panicked while it held it. A
        // writer only assigns a pointer, so what a poisoned lock guards is
        // whole.
        self.entries.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The two parts as they are now. The lock is held only to copy two
    /// pointers, so a question waits on nothing but that.
    fn read(&self) -> (Horizon, Arc<BTreeSet<PublicKey>>) {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        (
            Arc::clone(&entries.horizon),
            Arc::clone(&entries.snapshot_keys),
        )
    }
}

impl PeerDirectory for AddressBook {
    fn endpoints(&self, peer: &PeerId) -> Vec<Endpoint> {
        let (horizon, _) = self.read();
        horizon
            .get(peer.as_public_key())
            .cloned()
            .unwrap_or_default()
    }

    fn is_registered(&self, peer: &PeerId) -> bool {
        let (horizon, snapshot_keys) = self.read();
        let key = peer.as_public_key();
        horizon.contains_key(key) || snapshot_keys.contains(key)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::AddressBook;
    use crate::chain::{Endpoint, HostAddr};
    use crate::crypto::PublicKey;
    use crate::network::PeerDirectory;
    use crate::peer::PeerId;

    fn key(byte: u8) -> PublicKey {
        PublicKey::new(vec![byte; 32])
    }

    fn peer(byte: u8) -> PeerId {
        PeerId::new(key(byte))
    }

    fn v4(last: u8, port: u16) -> Endpoint {
        Endpoint {
            host: HostAddr::V4([192, 0, 2, last]),
            port,
        }
    }

    fn named(name: &str, port: u16) -> Endpoint {
        Endpoint {
            host: HostAddr::Name(name.to_owned()),
            port,
        }
    }

    fn keys(bytes: &[u8]) -> Arc<BTreeSet<PublicKey>> {
        Arc::new(bytes.iter().copied().map(key).collect())
    }

    #[test]
    fn a_new_book_knows_nobody() {
        let book = AddressBook::default();
        assert!(!book.is_registered(&peer(1)));
        assert!(book.endpoints(&peer(1)).is_empty());
    }

    #[test]
    fn a_key_is_registered_if_the_horizon_or_a_snapshot_holds_it() {
        let book = AddressBook::default();
        book.replace_horizon(BTreeMap::from([
            (key(1), vec![v4(1, 3000)]),
            (key(2), vec![v4(2, 3000)]),
        ]));
        book.set_snapshot_keys(keys(&[2, 3]));

        // At the horizon alone: registered after the snapshot's cutoff.
        assert!(book.is_registered(&peer(1)));
        // In both.
        assert!(book.is_registered(&peer(2)));
        // In a snapshot alone: its entry is gone from the tip, and it still
        // serves the epochs whose snapshot holds it.
        assert!(book.is_registered(&peer(3)));
        // In neither.
        assert!(!book.is_registered(&peer(4)));
    }

    #[test]
    fn a_horizon_entry_with_no_endpoint_is_registered_and_cannot_be_reached() {
        let book = AddressBook::default();
        book.replace_horizon(BTreeMap::from([(key(1), Vec::new())]));
        assert!(book.is_registered(&peer(1)));
        assert!(book.endpoints(&peer(1)).is_empty());
    }

    #[test]
    fn endpoints_are_the_horizon_s_in_the_order_given() {
        let book = AddressBook::default();
        let listed = vec![named("b.example", 4000), v4(9, 3000), named("a.example", 1)];
        book.replace_horizon(BTreeMap::from([(key(1), listed.clone())]));
        assert_eq!(book.endpoints(&peer(1)), listed);
        assert!(book.endpoints(&peer(2)).is_empty());
    }

    #[test]
    fn a_key_of_a_snapshot_alone_has_no_endpoint() {
        let book = AddressBook::default();
        book.replace_horizon(BTreeMap::from([(key(1), vec![v4(1, 3000)])]));
        book.set_snapshot_keys(keys(&[2]));
        assert!(book.is_registered(&peer(2)));
        assert!(book.endpoints(&peer(2)).is_empty());
    }

    #[test]
    fn the_horizon_is_replaced_whole() {
        let book = AddressBook::default();
        book.replace_horizon(BTreeMap::from([
            (key(1), vec![v4(1, 3000)]),
            (key(2), vec![v4(2, 3000)]),
        ]));
        book.replace_horizon(BTreeMap::from([(key(2), vec![v4(7, 3001)])]));

        assert!(!book.is_registered(&peer(1)));
        assert!(book.endpoints(&peer(1)).is_empty());
        assert_eq!(book.endpoints(&peer(2)), vec![v4(7, 3001)]);
    }

    #[test]
    fn the_snapshot_keys_are_replaced_whole_and_leave_the_horizon_alone() {
        let book = AddressBook::default();
        book.replace_horizon(BTreeMap::from([(key(1), vec![v4(1, 3000)])]));
        book.set_snapshot_keys(keys(&[2, 3]));
        book.set_snapshot_keys(keys(&[3]));

        assert!(!book.is_registered(&peer(2)));
        assert!(book.is_registered(&peer(3)));
        assert!(book.is_registered(&peer(1)));
        assert_eq!(book.endpoints(&peer(1)), vec![v4(1, 3000)]);

        // And the other way round.
        book.replace_horizon(BTreeMap::new());
        assert!(!book.is_registered(&peer(1)));
        assert!(book.is_registered(&peer(3)));
    }

    #[test]
    fn copies_of_a_book_are_one_book() {
        let book = AddressBook::default();
        let directory: Arc<dyn PeerDirectory> = Arc::new(book.clone());
        assert!(!directory.is_registered(&peer(1)));

        book.replace_horizon(BTreeMap::from([(key(1), vec![v4(1, 3000)])]));
        book.set_snapshot_keys(keys(&[2]));
        assert_eq!(directory.endpoints(&peer(1)), vec![v4(1, 3000)]);
        assert!(directory.is_registered(&peer(2)));
    }

    /// The transport asks from its own tasks while the reader writes from
    /// another thread.
    #[test]
    fn a_book_goes_to_other_threads() {
        fn shared<T: Send + Sync + 'static>(_: &T) {}
        let book = AddressBook::default();
        shared(&book);

        let writer = book.clone();
        std::thread::spawn(move || {
            writer.replace_horizon(BTreeMap::from([(key(1), vec![v4(1, 3000)])]));
        })
        .join()
        .expect("the writer ends");
        assert!(book.is_registered(&peer(1)));
    }

    fn any_endpoints() -> impl Strategy<Value = Vec<Endpoint>> {
        proptest::collection::vec((any::<u8>(), 1_u16..), 0..4).prop_map(|listed| {
            listed
                .into_iter()
                .map(|(last, port)| v4(last, port))
                .collect()
        })
    }

    proptest! {
        /// Whatever the two parts hold: a key is registered exactly if one
        /// of them holds it, and its endpoints are the horizon's.
        #[test]
        fn the_book_answers_from_the_two_parts_it_was_given(
            horizon in proptest::collection::btree_map(0_u8..12, any_endpoints(), 0..8),
            snapshot in proptest::collection::btree_set(0_u8..12, 0..8),
            earlier in proptest::collection::btree_set(0_u8..12, 0..8),
        ) {
            let book = AddressBook::default();
            // What the book held before does not show.
            book.replace_horizon(earlier.iter().map(|byte| (key(*byte), vec![v4(0, 1)])).collect());
            book.set_snapshot_keys(Arc::new(earlier.iter().copied().map(key).collect()));

            book.replace_horizon(
                horizon.iter().map(|(byte, listed)| (key(*byte), listed.clone())).collect(),
            );
            book.set_snapshot_keys(Arc::new(snapshot.iter().copied().map(key).collect()));

            for byte in 0_u8..12 {
                prop_assert_eq!(
                    book.is_registered(&peer(byte)),
                    horizon.contains_key(&byte) || snapshot.contains(&byte),
                );
                prop_assert_eq!(
                    book.endpoints(&peer(byte)),
                    horizon.get(&byte).cloned().unwrap_or_default(),
                );
            }
        }
    }
}
