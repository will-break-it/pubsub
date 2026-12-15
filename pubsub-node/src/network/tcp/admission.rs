//! What the transport remembers of those it has not let in, or will not
//! for a while: the connections whose handshake is under way, how often a
//! source opens connections and an identity opens sessions, who is left
//! alone after a violation, how long the node waits before it dials
//! again what it did not reach, and since when a peer has been with the
//! node whose session ended a moment ago.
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
use std::time::Duration;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::sync::oneshot;

use super::limits::{backoff_delay, Rate, TokenBucket};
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

    /// The wider network the source is in, as eviction counts it: an
    /// IPv4 /24, an IPv6 /48. One party is commonly given that much, and
    /// holds as many sources as it has addresses (a /48 holds 65,536
    /// /64s).
    fn network(self) -> Network {
        match self {
            Self::V4([a, b, c, _]) => Network::V4([a, b, c]),
            Self::V6(prefix) => {
                let mut network = [0; 6];
                network.copy_from_slice(&prefix[..6]);
                Network::V6(network)
            }
        }
    }
}

/// A wider network, as eviction counts it ([`Source::network`]). The
/// family is part of it: no IPv4 network is an IPv6 one, whatever its
/// bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Network {
    /// The first 24 bits of an IPv4 address.
    V4([u8; 3]),
    /// The first 48 bits of an IPv6 address.
    V6([u8; 6]),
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
/// handshake ends. The table holds so many; when it is full one of them
/// loses its place to the newest, so that connections which never
/// complete a handshake cannot keep out those that would: the oldest of
/// those of the wider network ([`Source::network`]) that holds the most,
/// the newest counted. One party's many sources so give way to each
/// other before they push out anyone else's. A source has so
/// many places and no more: a connection beyond that is refused, and
/// evicts nobody. Of the connections of one source that claim one
/// identity so many are answered at once: one more takes the place of the
/// oldest of them.
///
/// A Hello names an identity and proves nothing, and whoever saw a Hello
/// can send it again. So what a Hello displaces is a connection from
/// where it came from itself, and never one from elsewhere: were the
/// claims of one identity counted whatever their source, two Hellos that
/// only name a peer would close the handshake that peer has under way.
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
            let Some(victim) = self.crowded(source) else {
                break;
            };
            evicted = self.places.remove(&victim).map(|place| place.evict);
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

    /// The place to give up for a connection from `newcomer`: the oldest
    /// of the wider network that holds the most places, the newcomer
    /// counted with its own.
    fn crowded(&self, newcomer: Source) -> Option<u64> {
        let mut held: BTreeMap<Network, usize> = BTreeMap::new();
        *held.entry(newcomer.network()).or_default() += 1;
        for place in self.places.values() {
            *held.entry(place.source.network()).or_default() += 1;
        }
        let most = held.values().copied().max()?;
        self.places
            .iter()
            .find(|(_, place)| held.get(&place.source.network()) == Some(&most))
            .map(|(id, _)| *id)
    }

    /// The connection at place `id` claims `identity`, and the node means
    /// to answer it. When `per_identity` others from the same source
    /// already claim the same, the oldest of them loses its place and is
    /// given back to be told. A connection from another source is left
    /// alone, whatever it claims.
    ///
    /// A connection that lost its own place meanwhile claims nothing.
    pub(super) fn claim(&mut self, id: u64, identity: &PeerId, per_identity: usize) -> Option<T> {
        let source = self.places.get(&id)?.source;
        let mut same = self
            .places
            .iter()
            .filter(|(other, place)| {
                **other != id && place.source == source && place.claims.as_ref() == Some(identity)
            })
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
    /// What was not reached, and until when it is not dialled again.
    pub(super) backoff: Backoff,
    /// Since when each peer has been with the node whose session ended
    /// lately.
    pub(super) stays: Stays,
}

impl Book {
    /// An empty book. `jitter_seed` is the seed of the random part of
    /// the waits between dials ([`Backoff::new`]).
    pub(super) fn new(jitter_seed: Option<u64>) -> Self {
        Self {
            pending: Pending::default(),
            accepts: Rates::default(),
            sessions: Rates::default(),
            cooling: CoolOffs::default(),
            backoff: Backoff::new(jitter_seed),
            stays: Stays::default(),
        }
    }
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

/// What a dial did not reach.
///
/// An address and a name are kept under the peer they were dialled for:
/// an entry of the registry is written by its operator, and can name an
/// address where another peer listens. Were the address alone remembered,
/// one registered peer could keep the node from dialling another.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Unreached {
    /// The peer: by none of its endpoints, or by a session that did not
    /// last.
    Peer(PeerId),
    /// One socket address of the peer: nothing answered there, or what
    /// answered did not prove to be the peer.
    Address(PeerId, SocketAddr),
    /// One host name among the peer's endpoints, with its port, that did
    /// not resolve.
    Name(PeerId, String, u16),
}

/// How often something was not reached in a row, and until when it is
/// left alone.
#[derive(Clone, Copy, Debug)]
struct Wait {
    failures: u32,
    until: u64,
}

/// How long the node waits before it dials again what it did not reach:
/// twice as long after each failure in a row, up to a most, and of that
/// a part drawn at random between a half and the whole, so that the
/// nodes that lost one peer do not all come back to it at one moment.
///
/// It remembers `at_most` entries. A failure is forgotten when the thing
/// is reached, and some time after the wait it caused is over
/// ([`prune`](Self::prune)). When the book is full, the entry whose wait
/// ends soonest makes room.
pub(super) struct Backoff {
    jitter: ChaCha20Rng,
    waits: BTreeMap<Unreached, Wait>,
}

impl Backoff {
    /// A book whose random parts come from `seed`, or from the operating
    /// system when there is none. The same seed and the same failures in
    /// the same order give the same waits.
    pub(super) fn new(seed: Option<u64>) -> Self {
        let jitter = match seed {
            Some(seed) => ChaCha20Rng::seed_from_u64(seed),
            None => ChaCha20Rng::from_entropy(),
        };
        Self {
            jitter,
            waits: BTreeMap::new(),
        }
    }

    /// The next random part: so many thousandths of a wait, between a
    /// half and the whole. The failures of one dial share one.
    pub(super) fn jitter(&mut self) -> u64 {
        self.jitter.gen_range(500..=1_000)
    }

    fn make_room(&mut self, at_most: usize) {
        while self.waits.len() >= at_most {
            let soonest = self.waits.iter().min_by_key(|(_, wait)| wait.until);
            let Some(soonest) = soonest.map(|(what, _)| what.clone()) else {
                break;
            };
            self.waits.remove(&soonest);
        }
    }

    /// `what` was not reached at `now_ms`. Returns until when it is left
    /// alone: `permille` thousandths of `base` the first time, of twice
    /// that the next, and so on up to `max`
    /// ([`backoff_delay`]).
    pub(super) fn failed(
        &mut self,
        what: Unreached,
        permille: u64,
        now_ms: u64,
        (base, max): (Duration, Duration),
        at_most: usize,
    ) -> u64 {
        let before = self.waits.get(&what).map_or(0, |wait| wait.failures);
        let delay = backoff_delay(before, permille, base, max);
        let delay = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        let wait = Wait {
            failures: before.saturating_add(1),
            until: now_ms.saturating_add(delay),
        };
        if at_most > 0 {
            if !self.waits.contains_key(&what) {
                self.make_room(at_most);
            }
            self.waits.insert(what, wait);
        }
        wait.until
    }

    /// `what` is left alone until `until_ms` at least, and that is no
    /// failure of it.
    pub(super) fn hold(&mut self, what: Unreached, until_ms: u64, at_most: usize) {
        if let Some(wait) = self.waits.get_mut(&what) {
            wait.until = wait.until.max(until_ms);
        } else if at_most > 0 {
            self.make_room(at_most);
            let wait = Wait {
                failures: 0,
                until: until_ms,
            };
            self.waits.insert(what, wait);
        }
    }

    /// `what` was reached: its failures are forgotten.
    pub(super) fn reached(&mut self, what: &Unreached) {
        self.waits.remove(what);
    }

    /// Until when `what` is left alone, if it is at `now_ms`.
    pub(super) fn waits_until(&self, what: &Unreached, now_ms: u64) -> Option<u64> {
        let wait = self.waits.get(what)?;
        (now_ms < wait.until).then_some(wait.until)
    }

    /// Forgets what was left alone until `keep` ago or longer.
    pub(super) fn prune(&mut self, now_ms: u64, keep: Duration) {
        let keep = u64::try_from(keep.as_millis()).unwrap_or(u64::MAX);
        self.waits
            .retain(|_, wait| now_ms < wait.until.saturating_add(keep));
    }

    /// How many entries are remembered.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.waits.len()
    }
}

/// Since when each peer has been with the node whose session ended
/// lately.
///
/// The stay of a peer begins with the first session the node holds with
/// it and goes on through every session that follows another: one that
/// takes the place of the one held, and one the node comes to hold within
/// a given time of the end of the one before. How old a session is, where
/// that decides whether it may give way to another, is how old the stay
/// is. Were it the age of the session, a peer that opened its session
/// again every few seconds would never be old enough to give way.
///
/// The table of sessions has the beginning of the stay of a peer it holds
/// a session with. Here is that of a peer it holds none with any more,
/// for as long as a session with it would go on with the stay.
///
/// It remembers `at_most` peers. When it is full, the one whose session
/// ended longest ago makes room: the next session of that peer begins a
/// stay.
#[derive(Default)]
pub(super) struct Stays {
    /// For each peer, when its stay began and when its last session
    /// ended.
    left: BTreeMap<PeerId, (u64, u64)>,
}

impl Stays {
    /// The session with `peer`, whose stay began at `since_ms`, ended at
    /// `now_ms`, and the node holds no other with it.
    pub(super) fn ended(&mut self, peer: &PeerId, since_ms: u64, now_ms: u64, at_most: usize) {
        if at_most == 0 {
            return;
        }
        if !self.left.contains_key(peer) {
            while self.left.len() >= at_most {
                let longest = self.left.iter().min_by_key(|(_, (_, ended))| *ended);
                let Some(longest) = longest.map(|(peer, _)| peer.clone()) else {
                    break;
                };
                self.left.remove(&longest);
            }
        }
        self.left.insert(peer.clone(), (since_ms, now_ms));
    }

    /// The node holds a session with `peer` again, at `now_ms`. When the
    /// last one ended less than `within` ago, the stay goes on: this is
    /// when it began. Otherwise a stay begins now. Either way the peer is
    /// remembered here no more: the table of sessions has it.
    pub(super) fn resumed(&mut self, peer: &PeerId, now_ms: u64, within: Duration) -> Option<u64> {
        let (since, ended) = self.left.remove(peer)?;
        let within = u64::try_from(within.as_millis()).unwrap_or(u64::MAX);
        (now_ms.saturating_sub(ended) < within).then_some(since)
    }

    /// Forgets the peers whose last session ended `within` ago or longer.
    pub(super) fn prune(&mut self, now_ms: u64, within: Duration) {
        let within = u64::try_from(within.as_millis()).unwrap_or(u64::MAX);
        self.left
            .retain(|_, (_, ended)| now_ms.saturating_sub(*ended) < within);
    }

    /// How many peers are remembered.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.left.len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::super::tests::identity;
    use super::{Backoff, CoolOffs, Cooled, Entered, Pending, Rates, Source, Stays, Unreached};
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

    // The sources of one wider network (an IPv6 /48) give way to each
    // other before they push out a connection from elsewhere: a table full
    // of one /48's /64s keeps the two older connections from elsewhere,
    // whoever is oldest.
    #[test]
    fn a_crowded_network_gives_way_before_anyone_else() {
        let v6 = |subnet: u8| Source::V6([0x20, 0x01, 0x0d, 0xb8, 0, 7, 0, subnet]);
        let mut pending = Pending::default();
        enter(&mut pending, source(1), 100).expect("placed");
        enter(
            &mut pending,
            Source::V6([0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 1]),
            101,
        )
        .expect("placed");
        let mut evicted = Vec::new();
        for subnet in 0..20 {
            let (_, lost) = enter(&mut pending, v6(subnet), u32::from(subnet)).expect("placed");
            evicted.extend(lost);
        }
        assert_eq!(pending.len(), 4);
        assert!(
            !evicted.contains(&100) && !evicted.contains(&101),
            "{evicted:?}"
        );
        // Of the crowded network, the oldest went first.
        assert_eq!(evicted[..3], [0, 1, 2]);
        // An IPv4 /24 is one network as well.
        assert_eq!(source(1).network(), source(200).network());
        assert_ne!(source(1).network(), Source::V4([192, 0, 3, 1]).network());
    }

    // An IPv4 /24 and an IPv6 /48 are two networks, also where the bytes
    // of one begin those of the other: neither gives way for the other's
    // crowd.
    #[test]
    fn an_ipv4_network_is_never_an_ipv6_one() {
        let v4 = Source::V4([168, 1, 0, 9]);
        let v6 = |subnet: u8| Source::V6([4, 168, 1, 0, 0, 0, 0, subnet]);
        assert_ne!(v4.network(), v6(0).network());
        assert_ne!(
            Source::V4([0, 0, 0, 1]).network(),
            Source::V6([0; 8]).network()
        );

        let mut pending = Pending::default();
        enter(&mut pending, v4, 100).expect("placed");
        enter(&mut pending, source(1), 101).expect("placed");
        enter(&mut pending, v6(0), 0).expect("placed");
        enter(&mut pending, v6(1), 1).expect("placed");
        // The table is full: the IPv6 /48 holds the most, and its oldest
        // gives way, not the older IPv4 connection whose bytes it shares.
        let (_, lost) = enter(&mut pending, v6(2), 2).expect("placed");
        assert_eq!(lost, Some(0));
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

    // Two connections of one source may claim one identity at once. A
    // third takes the place of the oldest of the three, and a fourth
    // that of the next. What claims another identity, or none yet, is
    // left alone.
    #[test]
    fn a_third_claim_of_one_identity_evicts_the_oldest_of_the_three() {
        let mut pending = Pending::default();
        let enter = |pending: &mut Pending<u32>, tag: u32| {
            let placed = pending.enter(source(1), tag, 64, 8);
            let Entered::Placed { id, evicted: None } = placed else {
                panic!("room for all")
            };
            id
        };
        let ids: Vec<u64> = (0..6).map(|tag| enter(&mut pending, tag)).collect();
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

    // A claim displaces nothing that came from elsewhere: however many
    // connections from other sources claim an identity, the connection
    // that claimed it first keeps its place. Each source is held to its
    // own two.
    #[test]
    fn a_claim_from_another_source_evicts_nobody() {
        let mut pending = Pending::default();
        let enter = |pending: &mut Pending<u32>, from: u8, tag: u32| {
            let placed = pending.enter(source(from), tag, 64, 8);
            let Entered::Placed { id, evicted: None } = placed else {
                panic!("room for all")
            };
            id
        };
        let peer = identity(7);
        let first = enter(&mut pending, 1, 0);
        assert_eq!(pending.claim(first, &peer, 2), None);
        for from in 2..=9 {
            let elsewhere = enter(&mut pending, from, u32::from(from));
            assert_eq!(pending.claim(elsewhere, &peer, 2), None, "source {from}");
        }
        assert_eq!(pending.len(), 9, "the first among them");
        // The source of the first is held to two of its own all the same.
        let second = enter(&mut pending, 1, 10);
        assert_eq!(pending.claim(second, &peer, 2), None);
        let third = enter(&mut pending, 1, 11);
        assert_eq!(pending.claim(third, &peer, 2), Some(0), "its own oldest");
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

    const SPAN: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));

    /// The waits a book seeded with `seed` gives a peer that is not
    /// reached `times` in a row, each failure at the end of the wait
    /// before it, in milliseconds.
    fn waits(seed: u64, times: usize) -> Vec<u64> {
        let mut backoff = Backoff::new(Some(seed));
        let peer = Unreached::Peer(identity(2));
        let mut now = 0;
        let mut all = Vec::new();
        for _ in 0..times {
            let jitter = backoff.jitter();
            let until = backoff.failed(peer.clone(), jitter, now, SPAN, 8);
            assert_eq!(backoff.waits_until(&peer, now), Some(until));
            assert_eq!(backoff.waits_until(&peer, until - 1), Some(until));
            assert_eq!(backoff.waits_until(&peer, until), None, "over at its end");
            all.push(until - now);
            now = until;
        }
        all
    }

    // The same seed gives the same waits, another seed others; each wait
    // is between a half and the whole of one second doubled for every
    // failure before it, and of a minute from the seventh on.
    #[test]
    fn the_waits_are_repeatable_under_a_seed_and_double_up_to_the_most() {
        let first = waits(7, 10);
        assert_eq!(first, waits(7, 10));
        assert_ne!(first, waits(8, 10));
        let whole = [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000, 60_000,
        ];
        for (wait, whole) in first.iter().zip(whole) {
            assert!((whole / 2..=whole).contains(wait), "{wait} of {whole}");
        }
        // Not all at an edge: the random part is there.
        assert!(first.iter().zip(whole).any(|(wait, whole)| *wait != whole));
        assert!(first
            .iter()
            .zip(whole)
            .any(|(wait, whole)| *wait != whole / 2));
    }

    // With no seed the random parts come from the operating system: two
    // books do not give the same twenty.
    #[test]
    fn without_a_seed_two_books_differ() {
        let draws = |backoff: &mut Backoff| (0..20).map(|_| backoff.jitter()).collect::<Vec<_>>();
        let (mut one, mut other) = (Backoff::new(None), Backoff::new(None));
        let (one, other) = (draws(&mut one), draws(&mut other));
        assert_ne!(one, other);
        assert!(one.iter().chain(&other).all(|j| (500..=1_000).contains(j)));
    }

    // A peer, each of its addresses and each of its names wait apart, and
    // the same address under another peer is another entry.
    #[test]
    fn a_wait_is_keyed_by_identity_and_by_address() {
        let mut backoff = Backoff::new(Some(1));
        let addr: SocketAddr = "192.0.2.1:3001".parse().expect("an address");
        let other: SocketAddr = "192.0.2.2:3001".parse().expect("an address");
        let (a, b) = (identity(2), identity(3));
        let at = Unreached::Address(a.clone(), addr);
        backoff.failed(at.clone(), 1_000, 0, SPAN, 8);
        assert_eq!(backoff.waits_until(&at, 999), Some(1_000));
        for free in [
            Unreached::Peer(a.clone()),
            Unreached::Address(a.clone(), other),
            Unreached::Address(b, addr),
            Unreached::Name(a.clone(), "a.example".into(), 3001),
        ] {
            assert_eq!(backoff.waits_until(&free, 1), None, "{free:?}");
        }
        let name = Unreached::Name(a.clone(), "a.example".into(), 3001);
        backoff.failed(name.clone(), 1_000, 0, SPAN, 8);
        assert_eq!(backoff.waits_until(&name, 999), Some(1_000));
        let elsewhere = Unreached::Name(a.clone(), "a.example".into(), 3002);
        assert_eq!(backoff.waits_until(&elsewhere, 1), None);
        // Each counts its own failures: the address a second time, the
        // name still once.
        assert_eq!(backoff.failed(at, 1_000, 1_000, SPAN, 8), 3_000);
        assert_eq!(backoff.waits_until(&name, 1_000), None);
        let peer = Unreached::Peer(a);
        assert_eq!(backoff.failed(peer, 500, 1_000, SPAN, 8), 1_500);
    }

    // What is reached starts again from the first wait; what is held is
    // left alone until then and has not failed.
    #[test]
    fn reaching_forgets_and_holding_is_no_failure() {
        let mut backoff = Backoff::new(Some(3));
        let peer = Unreached::Peer(identity(2));
        for _ in 0..5 {
            backoff.failed(peer.clone(), 1_000, 0, SPAN, 8);
        }
        assert_eq!(backoff.waits_until(&peer, 0), Some(16_000));
        backoff.reached(&peer);
        assert_eq!(backoff.waits_until(&peer, 0), None);
        assert_eq!(backoff.failed(peer.clone(), 1_000, 0, SPAN, 8), 1_000);

        backoff.hold(peer.clone(), 5_000, 8);
        assert_eq!(backoff.waits_until(&peer, 4_999), Some(5_000));
        backoff.hold(peer.clone(), 3_000, 8);
        assert_eq!(backoff.waits_until(&peer, 4_999), Some(5_000), "not sooner");
        // One failure before the hold, and still one: the next wait is
        // the second.
        assert_eq!(backoff.failed(peer, 1_000, 5_000, SPAN, 8), 7_000);

        let fresh = Unreached::Peer(identity(4));
        backoff.hold(fresh.clone(), 2_000, 8);
        assert_eq!(backoff.waits_until(&fresh, 1_999), Some(2_000));
        assert_eq!(
            backoff.failed(fresh, 1_000, 2_000, SPAN, 8),
            3_000,
            "a hold is no failure"
        );
    }

    // A failure is forgotten when the time given has passed since its
    // wait ended, and not before; and the book holds so many, the entry
    // whose wait ends soonest making room.
    #[test]
    fn failures_are_forgotten_with_time_and_the_book_is_bounded() {
        let keep = Duration::from_secs(120);
        let mut backoff = Backoff::new(Some(5));
        let of = |n: u8| Unreached::Peer(identity(n));
        let until = backoff.failed(of(1), 1_000, 0, SPAN, 2);
        backoff.prune(until + 119_999, keep);
        assert_eq!(backoff.len(), 1);
        assert_eq!(
            backoff.failed(of(1), 1_000, until + 119_999, SPAN, 2),
            until + 119_999 + 2_000,
            "remembered: the second wait"
        );
        backoff.reached(&of(1));
        let until = backoff.failed(of(1), 1_000, 0, SPAN, 2);
        backoff.prune(until + 120_000, keep);
        assert_eq!(backoff.len(), 0);

        let first = backoff.failed(of(1), 1_000, 0, SPAN, 2);
        backoff.failed(of(2), 1_000, 10_000, SPAN, 2);
        backoff.failed(of(3), 1_000, 20_000, SPAN, 2);
        assert_eq!(backoff.len(), 2);
        assert_eq!(backoff.waits_until(&of(1), first - 1), None, "made room");
        assert!(backoff.waits_until(&of(2), 10_000).is_some());
        assert!(backoff.waits_until(&of(3), 20_000).is_some());
        // One that is remembered fails again: nobody makes room for it.
        backoff.failed(of(3), 1_000, 20_000, SPAN, 2);
        assert!(backoff.waits_until(&of(2), 10_000).is_some());
        // A book of none remembers none, and still says how long.
        let mut none = Backoff::new(Some(5));
        assert_eq!(none.failed(of(1), 1_000, 0, SPAN, 0), 1_000);
        none.hold(of(2), 9, 0);
        assert_eq!(none.len(), 0);
    }

    // A stay goes on when the peer is back within the time given, a
    // millisecond short of it, and not at it; a peer that is back is
    // remembered no more, and one that was never here has no stay.
    #[test]
    fn a_stay_goes_on_for_a_peer_that_is_back_in_time() {
        let minute = Duration::from_secs(60);
        let mut stays = Stays::default();
        let (peer, other) = (identity(2), identity(3));
        assert_eq!(stays.resumed(&peer, 0, minute), None, "never here");
        stays.ended(&peer, 1_000, 5_000, 8);
        assert_eq!(stays.resumed(&other, 5_000, minute), None);
        assert_eq!(stays.resumed(&peer, 64_999, minute), Some(1_000));
        assert_eq!(stays.len(), 0);
        assert_eq!(stays.resumed(&peer, 64_999, minute), None, "told once");

        stays.ended(&peer, 1_000, 5_000, 8);
        assert_eq!(stays.resumed(&peer, 65_000, minute), None, "a minute on");
        assert_eq!(stays.len(), 0, "and forgotten");
        // A second end of the same stay keeps its beginning.
        stays.ended(&peer, 1_000, 5_000, 8);
        stays.ended(&peer, 1_000, 9_000, 8);
        assert_eq!(stays.resumed(&peer, 68_999, minute), Some(1_000));
    }

    // It remembers so many, the peer whose session ended longest ago
    // making room, and forgets a peer once the time is over in which its
    // stay would go on.
    #[test]
    fn the_stays_are_bounded_and_forgotten_with_time() {
        let minute = Duration::from_secs(60);
        let mut stays = Stays::default();
        stays.ended(&identity(1), 0, 3_000, 2);
        stays.ended(&identity(2), 0, 1_000, 2);
        stays.ended(&identity(3), 0, 2_000, 2);
        assert_eq!(stays.len(), 2);
        assert_eq!(
            stays.resumed(&identity(2), 2_000, minute),
            None,
            "made room"
        );
        // One that is remembered ends again: nobody makes room for it.
        stays.ended(&identity(3), 0, 4_000, 2);
        assert_eq!(stays.len(), 2);
        stays.prune(62_999, minute);
        assert_eq!(stays.len(), 2);
        stays.prune(63_000, minute);
        assert_eq!(stays.len(), 1, "the one that ended at 3,000");
        stays.prune(64_000, minute);
        assert_eq!(stays.len(), 0);
        stays.ended(&identity(4), 0, 0, 0);
        assert_eq!(stays.len(), 0, "a book of none remembers none");
    }

    proptest! {
        // Whatever the seed and however often something fails, each wait
        // is at least a half of the base and at most the most.
        #[test]
        fn every_wait_is_within_its_bounds(seed in any::<u64>(), times in 1..40usize) {
            for wait in waits(seed, times) {
                prop_assert!((500..=60_000).contains(&wait));
            }
        }

        // However failures, holds and successes come, the book holds no
        // more than it may.
        #[test]
        fn the_book_of_waits_stays_within_its_bound(
            steps in proptest::collection::vec((0..12u8, 0..3u8, 0..100_000u64), 0..200),
        ) {
            let mut backoff = Backoff::new(Some(1));
            for (n, what, now) in steps {
                let whom = Unreached::Peer(identity(n));
                match what {
                    0 => {
                        let jitter = backoff.jitter();
                        backoff.failed(whom, jitter, now, SPAN, 4);
                    }
                    1 => backoff.hold(whom, now, 4),
                    _ => backoff.reached(&whom),
                }
                prop_assert!(backoff.len() <= 4);
            }
        }

        // However sessions end and come back, no more peers are
        // remembered than may be.
        #[test]
        fn the_stays_stay_within_their_bound(
            steps in proptest::collection::vec((0..12u8, any::<bool>(), 0..100_000u64), 0..200),
        ) {
            let mut stays = Stays::default();
            for (n, ends, now) in steps {
                if ends {
                    stays.ended(&identity(n), 0, now, 4);
                } else {
                    stays.resumed(&identity(n), now, Duration::from_secs(60));
                }
                prop_assert!(stays.len() <= 4);
            }
        }

        // However connections come and go, the table holds no more than
        // it may, no source more than a source may, and no identity is
        // claimed by more than two of the connections of one source.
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
                for from in 0..6 {
                    for n in 0..4 {
                        let peer = Some(identity(n));
                        let claim = pending
                            .places
                            .values()
                            .filter(|p| p.source == source(from) && p.claims == peer);
                        prop_assert!(claim.count() <= 2);
                    }
                }
            }
        }
    }
}
