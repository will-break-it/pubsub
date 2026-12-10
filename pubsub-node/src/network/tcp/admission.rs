//! What the transport remembers of those it has not let in, or will not
//! for a while: the connections whose handshake is under way, how often a
//! source opens connections and an identity opens sessions, and who is
//! left alone after a violation.
//!
//! Nothing here does I/O or reads a clock. Time is a count of
//! milliseconds the caller gives. Each structure is bounded in what it
//! remembers, and says what it does when it is full: whoever can open
//! connections can try to fill it.
//!
//! **Where a connection comes from** ([`Source`]) is its IPv4 address, or
//! the first 64 bits of its IPv6 address: one subscriber of an IPv6
//! network has that many addresses to open connections from. It is the
//! address the fabric reports, which over TCP is one the other side
//! completed a connection from. A source is a claim of the network and
//! not of a peer: several peers can share one, and limits on it are kept
//! loose enough for that.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use tokio::sync::oneshot;

use super::limits::{Rate, TokenBucket};
use crate::peer::PeerId;

/// Where a connection comes from, as the limits count it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Source {
    /// An IPv4 address.
    V4([u8; 4]),
    /// The first 64 bits of an IPv6 address.
    V6([u8; 8]),
}

impl Source {
    /// The source of a connection from `addr`. An IPv6 address that
    /// stands for an IPv4 one is that IPv4 address.
    pub(super) fn of(addr: &SocketAddr) -> Self {
        match addr.ip() {
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => {
                if let Some(mapped) = ip.to_ipv4_mapped() {
                    return Self::V4(mapped.octets());
                }
                let mut prefix = [0; 8];
                prefix.copy_from_slice(&ip.octets()[..8]);
                Self::V6(prefix)
            }
        }
    }
}

/// One connection whose handshake is under way.
struct Place<T> {
    source: Source,
    /// The identity its Hello claims, once the node means to answer it.
    claims: Option<PeerId>,
    /// What to tell the connection with, were it to lose its place.
    evict: T,
}

/// The connections whose handshake is under way, oldest first.
///
/// A connection has a place from the moment it is accepted until its
/// handshake ends. The table holds so many; when it is full the oldest
/// loses its place to the newest, so that connections which never
/// complete a handshake cannot keep out those that would. A source has so
/// many places and no more: a connection beyond that is refused, and
/// evicts nobody. Of the connections that claim one identity so many are
/// answered at once: one more takes the place of the oldest of them.
///
/// `T` is what the owner of a place is told with when it loses it.
pub(super) struct Pending<T> {
    next: u64,
    places: BTreeMap<u64, Place<T>>,
}

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self {
            next: 0,
            places: BTreeMap::new(),
        }
    }
}

/// What became of a connection that asked for a place.
pub(super) enum Entered<T> {
    /// It has the place numbered `id`. `evicted` is the connection that
    /// lost its place to it, to be told so.
    Placed { id: u64, evicted: Option<T> },
    /// It has none: its source holds as many as a source may, or the table
    /// holds none at all.
    Refused,
}

impl<T> Pending<T> {
    /// Asks for a place for a connection from `source`, in a table of
    /// `at_most` places of which one source may hold `per_source`.
    pub(super) fn enter(
        &mut self,
        source: Source,
        evict: T,
        at_most: usize,
        per_source: usize,
    ) -> Entered<T> {
        let of_source = self.places.values().filter(|p| p.source == source);
        if at_most == 0 || of_source.count() >= per_source {
            return Entered::Refused;
        }
        let mut evicted = None;
        while self.places.len() >= at_most {
            let Some((_, oldest)) = self.places.pop_first() else {
                break;
            };
            evicted = Some(oldest.evict);
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        self.places.insert(
            id,
            Place {
                source,
                claims: None,
                evict,
            },
        );
        Entered::Placed { id, evicted }
    }

    /// The connection at place `id` claims `identity`, and the node means
    /// to answer it. When `per_identity` others already claim the same,
    /// the oldest of them loses its place and is given back to be told.
    ///
    /// A connection that lost its own place meanwhile claims nothing.
    pub(super) fn claim(&mut self, id: u64, identity: &PeerId, per_identity: usize) -> Option<T> {
        if !self.places.contains_key(&id) {
            return None;
        }
        let mut same = self
            .places
            .iter()
            .filter(|(other, place)| **other != id && place.claims.as_ref() == Some(identity))
            .map(|(other, _)| *other);
        let oldest = same.next();
        // The oldest and as many as follow it, less one.
        let others = same.count().saturating_add(usize::from(oldest.is_some()));
        if let Some(place) = self.places.get_mut(&id) {
            place.claims = Some(identity.clone());
        }
        if others < per_identity.max(1) {
            return None;
        }
        let evicted = self.places.remove(&oldest?)?;
        Some(evicted.evict)
    }

    /// The handshake at place `id` ended: the place is free. Nothing for a
    /// place that was lost before.
    pub(super) fn leave(&mut self, id: u64) {
        self.places.remove(&id);
    }

    /// How many places are taken.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.places.len()
    }
}

/// How often each of many keys may do something: one [`TokenBucket`] for
/// each key that did it lately.
///
/// It remembers `at_most` keys. A key whose bucket is full again is
/// forgotten, which changes nothing for it. When every key remembered has
/// done something lately, a key beyond them is not counted and may go on:
/// refusing it would let whoever fills the book keep everybody else out.
pub(super) struct Rates<K> {
    buckets: BTreeMap<K, TokenBucket>,
    /// When the full buckets were last looked for.
    pruned_at: Option<u64>,
}

impl<K> Default for Rates<K> {
    fn default() -> Self {
        Self {
            buckets: BTreeMap::new(),
            pruned_at: None,
        }
    }
}

/// How long the full buckets are not looked for again after they were, in
/// milliseconds: a full book is not gone through for every key that asks.
const PRUNE_EVERY_MS: u64 = 1_000;

impl<K: Ord + Clone> Rates<K> {
    /// Whether `key` may do it once more at `now_ms`, at `rate`; if so it
    /// is counted.
    pub(super) fn take(&mut self, key: &K, rate: Rate, now_ms: u64, at_most: usize) -> bool {
        if let Some(bucket) = self.buckets.get_mut(key) {
            return bucket.take(1, now_ms).is_ok();
        }
        if self.buckets.len() >= at_most {
            let lately = self
                .pruned_at
                .is_some_and(|at| now_ms.saturating_sub(at) < PRUNE_EVERY_MS);
            if !lately {
                self.prune(now_ms);
            }
        }
        if self.buckets.len() >= at_most {
            return true;
        }
        let mut bucket = TokenBucket::new(rate, now_ms);
        let may = bucket.take(1, now_ms).is_ok();
        self.buckets.insert(key.clone(), bucket);
        may
    }

    /// Forgets every key whose bucket is full at `now_ms`.
    pub(super) fn prune(&mut self, now_ms: u64) {
        self.pruned_at = Some(now_ms);
        self.buckets.retain(|_, bucket| !bucket.is_full(now_ms));
    }

    /// How many keys are remembered.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.buckets.len()
    }
}

/// What the transport remembers of those it holds no session with.
#[derive(Default)]
pub(super) struct Book {
    /// The connections whose handshake is under way, each with what
    /// tells its task that it lost its place.
    pub(super) pending: Pending<oneshot::Sender<()>>,
    /// How often each source opened a connection lately.
    pub(super) accepts: Rates<Source>,
    /// How often each identity opened a session lately.
    pub(super) sessions: Rates<PeerId>,
    /// Who is left alone after a violation.
    pub(super) cooling: CoolOffs,
}

/// Whom the node leaves alone for a while.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Cooled {
    /// A peer that wrote something malformed under its own key.
    Identity(PeerId),
    /// Where the connection of such a peer came from.
    Source(Source),
}

/// Until when each of those is left alone.
///
/// It remembers `at_most`; when it is full of entries whose time has not
/// passed, the one whose time passes soonest makes room.
#[derive(Default)]
pub(super) struct CoolOffs {
    until: BTreeMap<Cooled, u64>,
}

impl CoolOffs {
    /// `whom` is left alone until `until_ms`, or until later if it
    /// already was.
    pub(super) fn start(&mut self, whom: Cooled, until_ms: u64, now_ms: u64, at_most: usize) {
        if at_most == 0 {
            return;
        }
        if let Some(until) = self.until.get_mut(&whom) {
            *until = (*until).max(until_ms);
            return;
        }
        if self.until.len() >= at_most {
            self.prune(now_ms);
        }
        while self.until.len() >= at_most {
            let soonest = self.until.iter().min_by_key(|(_, until)| **until);
            let Some(soonest) = soonest.map(|(whom, _)| whom.clone()) else {
                break;
            };
            self.until.remove(&soonest);
        }
        self.until.insert(whom, until_ms);
    }

    /// Whether `whom` is left alone at `now_ms`.
    pub(super) fn active(&self, whom: &Cooled, now_ms: u64) -> bool {
        self.until.get(whom).is_some_and(|until| now_ms < *until)
    }

    /// Forgets those whose time has passed.
    pub(super) fn prune(&mut self, now_ms: u64) {
        self.until.retain(|_, until| now_ms < *until);
    }

    /// How many are remembered.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.until.len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use proptest::prelude::*;

    use super::super::tests::identity;
    use super::{CoolOffs, Cooled, Entered, Pending, Rates, Source};
    use crate::network::tcp::limits::Rate;

    fn source(n: u8) -> Source {
        Source::V4([192, 0, 2, n])
    }

    /// Enters a connection that is told of its eviction by its number.
    fn enter(pending: &mut Pending<u32>, from: Source, tag: u32) -> Option<(u64, Option<u32>)> {
        match pending.enter(from, tag, 4, 2) {
            Entered::Placed { id, evicted } => Some((id, evicted)),
            Entered::Refused => None,
        }
    }

    // An IPv4 address is its own source; the addresses of one /64 are one
    // source, and those of the next another; an IPv6 address that stands
    // for an IPv4 one is that one. The port decides nothing.
    #[test]
    fn the_source_of_an_address() {
        let of = |text: &str| Source::of(&text.parse::<SocketAddr>().expect("an address"));
        assert_eq!(of("192.0.2.7:1"), Source::V4([192, 0, 2, 7]));
        assert_eq!(of("192.0.2.7:1"), of("192.0.2.7:50000"));
        assert_ne!(of("192.0.2.7:1"), of("192.0.2.8:1"));
        assert_eq!(of("[2001:db8:1:2::1]:1"), of("[2001:db8:1:2:ffff::9]:7"));
        assert_ne!(of("[2001:db8:1:2::1]:1"), of("[2001:db8:1:3::1]:1"));
        assert_eq!(
            of("[2001:db8:1:2::1]:1"),
            Source::V6([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2])
        );
        assert_eq!(of("[::ffff:192.0.2.7]:1"), of("192.0.2.7:9"));
    }

    // A table that is full gives the oldest place to the newest
    // connection: one short of full nobody is evicted, at full the oldest
    // is, and then the next oldest.
    #[test]
    fn a_full_table_evicts_the_oldest_and_the_newest_proceeds() {
        let mut pending = Pending::default();
        for n in 0..4 {
            let placed = enter(&mut pending, source(n), u32::from(n));
            assert_eq!(placed.expect("placed").1, None, "room for four");
        }
        assert_eq!(pending.len(), 4);
        let (fifth, evicted) = enter(&mut pending, source(4), 4).expect("placed");
        assert_eq!(evicted, Some(0), "the oldest");
        assert_eq!(pending.len(), 4);
        let (_, evicted) = enter(&mut pending, source(5), 5).expect("placed");
        assert_eq!(evicted, Some(1), "the next oldest");
        // A place that is left is free: nobody is evicted for the next.
        pending.leave(fifth);
        assert_eq!(enter(&mut pending, source(6), 6).expect("placed").1, None);
        // Leaving a place that was lost changes nothing.
        pending.leave(0);
        assert_eq!(pending.len(), 4);
    }

    // A source holds two places here and not a third, and the connection
    // refused evicts nobody; when one of the two is over, the next has a
    // place.
    #[test]
    fn a_source_has_so_many_places_and_no_more() {
        let mut pending = Pending::default();
        let (first, _) = enter(&mut pending, source(1), 0).expect("placed");
        assert!(enter(&mut pending, source(1), 1).is_some());
        assert!(enter(&mut pending, source(1), 2).is_none());
        assert_eq!(pending.len(), 2);
        assert!(
            enter(&mut pending, source(2), 3).is_some(),
            "another source"
        );
        pending.leave(first);
        assert!(enter(&mut pending, source(1), 4).is_some());
    }

    // A table of no place and a source with no place take nothing.
    #[test]
    fn no_place_is_a_setting() {
        let mut pending = Pending::default();
        assert!(matches!(
            pending.enter(source(1), 0u32, 0, 4),
            Entered::Refused
        ));
        assert!(matches!(
            pending.enter(source(1), 0u32, 4, 0),
            Entered::Refused
        ));
        assert_eq!(pending.len(), 0);
    }

    // Two connections may claim one identity at once. A third takes the
    // place of the oldest of the three, and a fourth that of the next.
    // What claims another identity, or none yet, is left alone.
    #[test]
    fn a_third_claim_of_one_identity_evicts_the_oldest_of_the_three() {
        let mut pending = Pending::default();
        let enter = |pending: &mut Pending<u32>, n: u8| {
            let placed = pending.enter(source(n), u32::from(n), 64, 4);
            let Entered::Placed { id, evicted: None } = placed else {
                panic!("room for all")
            };
            id
        };
        let ids: Vec<u64> = (0..6).map(|n| enter(&mut pending, n)).collect();
        let (peer, other) = (identity(7), identity(8));
        assert_eq!(pending.claim(ids[0], &other, 2), None);
        assert_eq!(pending.claim(ids[1], &peer, 2), None);
        assert_eq!(pending.claim(ids[2], &peer, 2), None, "two at once");
        assert_eq!(pending.claim(ids[3], &peer, 2), Some(1), "the oldest");
        assert_eq!(pending.claim(ids[4], &peer, 2), Some(2), "the next");
        assert_eq!(pending.len(), 4);
        // The one evicted claims nothing any more, and evicts nobody.
        assert_eq!(pending.claim(ids[1], &peer, 2), None);
        assert_eq!(pending.len(), 4);
        // A claim made twice counts once.
        assert_eq!(pending.claim(ids[4], &peer, 2), None);
        assert_eq!(pending.len(), 4);
    }

    fn one_a_second(burst: u64) -> Rate {
        Rate::per_second(burst, 1)
    }

    // Each key has its own count: its burst at once, the next when the
    // time brought it, and what one key does costs another nothing.
    #[test]
    fn each_key_has_its_own_rate() {
        let mut rates = Rates::default();
        let rate = one_a_second(2);
        assert!(rates.take(&1u8, rate, 0, 8));
        assert!(rates.take(&1, rate, 0, 8));
        assert!(!rates.take(&1, rate, 0, 8), "one past the burst");
        assert!(!rates.take(&1, rate, 999, 8));
        assert!(rates.take(&1, rate, 1_000, 8));
        assert!(rates.take(&2, rate, 1_000, 8), "another key");
    }

    // A key whose count is full again is forgotten; with the book full of
    // keys that did something lately, one more is not counted and goes on,
    // and those remembered are still held to their rate.
    #[test]
    fn a_full_book_forgets_the_idle_and_lets_the_rest_go_on() {
        let mut rates = Rates::default();
        let rate = one_a_second(1);
        assert!(rates.take(&1u8, rate, 0, 2));
        assert!(rates.take(&2, rate, 500, 2));
        assert_eq!(rates.len(), 2);
        // Full, and neither count is full again: the third is not held.
        assert!(rates.take(&3, rate, 600, 2));
        assert!(rates.take(&3, rate, 600, 2));
        assert!(!rates.take(&1, rate, 600, 2), "the first still is");
        assert_eq!(rates.len(), 2);
        // The first is full again a second after it took: forgotten, and
        // the third is counted in its place.
        assert!(rates.take(&3, rate, 1_700, 2));
        assert!(!rates.take(&3, rate, 1_700, 2));
        assert_eq!(rates.len(), 1, "both were full again, one is back");
    }

    // The idle are not looked for at every key that asks of a full book.
    #[test]
    fn a_full_book_is_gone_through_once_in_a_while() {
        let mut rates = Rates::default();
        let rate = one_a_second(1);
        assert!(rates.take(&1u8, rate, 0, 1));
        assert!(rates.take(&2, rate, 100, 1), "looked, none idle");
        // The first is full again at 1,000, and nobody looks until 1,100.
        assert!(rates.take(&2, rate, 1_050, 1));
        assert!(rates.take(&2, rate, 1_050, 1), "still not counted");
        assert!(rates.take(&2, rate, 1_100, 1));
        assert!(!rates.take(&2, rate, 1_100, 1), "counted now");
    }

    // Left alone until the moment given and not at it; a second start
    // only ever makes it later.
    #[test]
    fn a_cool_off_lasts_until_its_moment() {
        let mut cooling = CoolOffs::default();
        let peer = Cooled::Identity(identity(3));
        assert!(!cooling.active(&peer, 0));
        cooling.start(peer.clone(), 60_000, 0, 8);
        assert!(cooling.active(&peer, 59_999));
        assert!(!cooling.active(&peer, 60_000));
        assert!(!cooling.active(&Cooled::Identity(identity(4)), 1));
        assert!(!cooling.active(&Cooled::Source(source(1)), 1));
        cooling.start(peer.clone(), 30_000, 0, 8);
        assert!(cooling.active(&peer, 59_999), "not made shorter");
        cooling.start(peer.clone(), 90_000, 0, 8);
        assert!(cooling.active(&peer, 89_999));
    }

    // It remembers so many: those whose time passed go first, and then
    // the one whose time passes soonest.
    #[test]
    fn cool_offs_are_bounded() {
        let mut cooling = CoolOffs::default();
        let of = |n: u8| Cooled::Source(source(n));
        cooling.start(of(1), 1_000, 0, 2);
        cooling.start(of(2), 5_000, 0, 2);
        // The first has passed at 2,000.
        cooling.start(of(3), 9_000, 2_000, 2);
        assert_eq!(cooling.len(), 2);
        assert!(cooling.active(&of(2), 2_000) && cooling.active(&of(3), 2_000));
        // Neither has passed: the one that ends soonest goes.
        cooling.start(of(4), 7_000, 2_000, 2);
        assert_eq!(cooling.len(), 2);
        assert!(!cooling.active(&of(2), 2_000));
        assert!(cooling.active(&of(3), 2_000) && cooling.active(&of(4), 2_000));
        cooling.prune(8_000);
        assert_eq!(cooling.len(), 1);
        cooling.start(of(5), 9_000, 8_000, 0);
        assert_eq!(cooling.len(), 1, "a book of none remembers none");
    }

    proptest! {
        // However connections come and go, the table holds no more than
        // it may, no source more than a source may, and no identity is
        // claimed by more than two of the connections in it.
        #[test]
        fn the_table_stays_within_its_bounds(
            steps in proptest::collection::vec((0..6u8, 0..4u8, any::<bool>()), 0..200),
        ) {
            let mut pending: Pending<u64> = Pending::default();
            let mut ids = Vec::new();
            for (from, claims, leaves) in steps {
                let tag = u64::try_from(ids.len()).expect("small");
                if let Entered::Placed { id, .. } = pending.enter(source(from), tag, 8, 3) {
                    ids.push(id);
                    pending.claim(id, &identity(claims), 2);
                }
                if leaves {
                    if let Some(id) = ids.first().copied() {
                        ids.remove(0);
                        pending.leave(id);
                    }
                }
                prop_assert!(pending.len() <= 8);
                for n in 0..6 {
                    let held = pending.places.values().filter(|p| p.source == source(n));
                    prop_assert!(held.count() <= 3);
                }
                for n in 0..4 {
                    let peer = Some(identity(n));
                    let claim = pending.places.values().filter(|p| p.claims == peer);
                    prop_assert!(claim.count() <= 2);
                }
            }
        }
    }
}
