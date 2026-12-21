//! Bounded offline XOR routing index. Only insert independently authenticated
//! peer identities and observed source networks; this layer cannot validate them.
use ghosts_i2p_core::{
    time::{Monotonic, TimeError, Timestamp},
    wire::{Hash32, RouterHash},
};
use ghosts_i2p_crypto::symmetric::hash::sha256_parts;
use std::{
    collections::{BTreeMap, BinaryHeap},
    net::IpAddr,
    time::Duration,
};

/// UTC day suffix per IdentMetrics.cpp. The date contributes exactly eight bytes.
pub fn routing_key(hash: Hash32, now: Timestamp, next_day: bool) -> Result<Hash32, TimeError> {
    let day = if next_day {
        now.next_day()?
    } else {
        now.date()?
    };
    Ok(Hash32::from_bytes(sha256_parts(&[
        hash.as_bytes(),
        day.as_bytes(),
    ])))
}

pub fn distance(left: Hash32, right: Hash32) -> Hash32 {
    Hash32::from_bytes(std::array::from_fn(|i| {
        left.as_bytes()[i] ^ right.as_bytes()[i]
    }))
}

/// The number of equal high-order bits. A local identity has no bucket.
pub fn bucket(local: RouterHash, peer: RouterHash) -> Option<u8> {
    for (i, (&a, &b)) in local.as_bytes().iter().zip(peer.as_bytes()).enumerate() {
        if a != b {
            return Some((8 * i) as u8 + (a ^ b).leading_zeros() as u8);
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Prefix {
    V4([u8; 3]),
    V6([u8; 7]),
}
impl From<IpAddr> for Prefix {
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v) => Self::V4(v.octets()[..3].try_into().expect("v4 prefix")),
            IpAddr::V6(v) => Self::V6(v.octets()[..7].try_into().expect("v6 prefix")),
        }
    }
}
struct Entry {
    peer: RouterHash,
    prefix: Prefix,
    seen: Monotonic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    ClockRegression,
    LocalIdentity,
    PrefixLimit,
    BucketFull,
    QueryLimit,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DHT: {self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Inserted,
    Refreshed,
}

/// No unbounded replacement queue. A full bucket preserves live incumbents;
/// expiration frees slots before admission. Prefix limits apply table-wide.
pub struct Table {
    local: RouterHash,
    buckets: [Vec<Entry>; 256],
    prefixes: BTreeMap<Prefix, usize>,
    per_bucket: usize,
    per_prefix: usize,
    ttl: Duration,
    len: usize,
    clock: Monotonic,
    sweep: usize,
}

impl Table {
    pub fn new(
        local: RouterHash,
        per_bucket: usize,
        per_prefix: usize,
        ttl: Duration,
    ) -> Result<Self, Error> {
        if !(1..=64).contains(&per_bucket) || !(1..=64).contains(&per_prefix) || ttl.is_zero() {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            local,
            buckets: std::array::from_fn(|_| Vec::new()),
            prefixes: BTreeMap::new(),
            per_bucket,
            per_prefix,
            ttl,
            len: 0,
            clock: Monotonic::from_micros(0),
            sweep: 0,
        })
    }
    /// Resident count, including expired entries awaiting a maintenance pass.
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::ClockRegression);
        }
        self.clock = now;
        Ok(())
    }

    fn unlink(&mut self, b: usize, i: usize) {
        let old = self.buckets[b].swap_remove(i);
        let count = self
            .prefixes
            .get_mut(&old.prefix)
            .expect("entry has a prefix");
        *count -= 1;
        if *count == 0 {
            self.prefixes.remove(&old.prefix);
        }
        self.len -= 1;
    }

    fn expire_bucket(&mut self, b: usize) {
        for i in (0..self.buckets[b].len()).rev() {
            if !self.live(&self.buckets[b][i]) {
                self.unlink(b, i);
            }
        }
    }
    fn live(&self, e: &Entry) -> bool {
        self.clock
            .elapsed_since(e.seen)
            .is_ok_and(|age| age < self.ttl)
    }

    /// Visit at most one complete pass, continuing from the previous cursor.
    pub fn maintain(&mut self, now: Monotonic, budget: usize) -> Result<usize, Error> {
        self.advance(now)?;
        let before = self.len;
        for _ in 0..budget.min(256) {
            self.expire_bucket(self.sweep);
            self.sweep = (self.sweep + 1) % 256;
        }
        Ok(before - self.len)
    }

    pub fn remove(&mut self, peer: RouterHash) -> bool {
        let Some(b) = bucket(self.local, peer).map(usize::from) else {
            return false;
        };
        let Some(i) = self.buckets[b].iter().position(|e| e.peer == peer) else {
            return false;
        };
        self.unlink(b, i);
        true
    }

    /// The caller supplies a verified observation, not a self-reported timestamp.
    pub fn observe(
        &mut self,
        peer: RouterHash,
        source: IpAddr,
        now: Monotonic,
    ) -> Result<Change, Error> {
        let b = usize::from(bucket(self.local, peer).ok_or(Error::LocalIdentity)?);
        self.maintain(now, 1)?;
        self.expire_bucket(b);
        let prefix = Prefix::from(source);
        let prior = self.buckets[b].iter().position(|e| e.peer == peer);
        if let Some(i) = prior {
            if self.buckets[b][i].prefix == prefix {
                self.buckets[b][i].seen = now;
                return Ok(Change::Refreshed);
            }
        } else if self.buckets[b].len() >= self.per_bucket {
            return Err(Error::BucketFull);
        }
        if self.prefixes.get(&prefix).copied().unwrap_or(0) >= self.per_prefix {
            return Err(Error::PrefixLimit);
        }
        if let Some(i) = prior {
            self.unlink(b, i);
        }
        self.buckets[b].push(Entry {
            peer,
            prefix,
            seen: now,
        });
        *self.prefixes.entry(prefix).or_default() += 1;
        self.len += 1;
        Ok(if prior.is_some() {
            Change::Refreshed
        } else {
            Change::Inserted
        })
    }

    /// Global nearest-first order with O(limit) auxiliary memory. Expired peers
    /// are skipped even when not yet reclaimed by the sweep.
    pub fn closest(
        &mut self,
        target: Hash32,
        limit: usize,
        now: Monotonic,
        accept: impl Fn(RouterHash) -> bool,
    ) -> Result<Vec<RouterHash>, Error> {
        if limit > 256 {
            return Err(Error::QueryLimit);
        }
        self.advance(now)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut nearest = BinaryHeap::with_capacity(limit);
        for peer in self
            .buckets
            .iter()
            .flatten()
            .filter(|e| self.live(e))
            .map(|e| e.peer)
            .filter(|peer| accept(*peer))
        {
            let item = (
                distance(target, Hash32::from_bytes(peer.into_bytes())),
                peer,
            );
            if nearest.len() < limit {
                nearest.push(item);
            } else if let Some(mut worst) = nearest.peek_mut()
                && item < *worst
            {
                *worst = item;
            }
        }
        Ok(nearest
            .into_sorted_vec()
            .into_iter()
            .map(|(_, p)| p)
            .collect())
    }
}
