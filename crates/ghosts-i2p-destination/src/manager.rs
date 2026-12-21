//! M38 local destination lifecycle and bounded remote LeaseSet cache.
//! Offline: LeaseSet build/verify/refresh/idle policy; live NetDb publication
//! and tunnel demand are injected integration boundaries.
use ghosts_i2p_core::{
    time::Timestamp,
    wire::{DestinationHash, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys},
    lease_set::{Lease, LeaseSet, Publication, STANDARD, build_standard},
};
use std::{collections::BTreeMap, time::Duration};

pub const MAX_REMOTE_LEASESETS: usize = 1024;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
pub const SKEW: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Keys,
    LeaseSet,
    WrongRole,
    Stale,
    Conflict,
    Capacity,
    Clock,
    NotFound,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "destination manager: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeStatus {
    Active,
    Resumed { incoming_lost: bool },
}

pub struct LocalDestination {
    keys: PrivateKeys,
    encryption: X25519Private,
    published: Timestamp,
    record: Vec<u8>,
    leases: Vec<Lease>,
    properties: Publication,
    idle_since: Option<Timestamp>,
    needs_publication: bool,
}
impl LocalDestination {
    pub fn new(
        keys: PrivateKeys,
        encryption: X25519Private,
        published: Timestamp,
        publication: Publication,
        leases: Vec<Lease>,
    ) -> Result<Self, Error> {
        if keys.role() != KeyRole::Destination {
            return Err(Error::WrongRole);
        }
        let record = build_standard(&keys, &encryption, published, publication, &leases)
            .map_err(|_| Error::LeaseSet)?;
        if LeaseSet::parse(STANDARD, &record)
            .ok()
            .and_then(|ls| ls.verify(published, SKEW).map(|_| ()).ok())
            .is_none()
        {
            return Err(Error::LeaseSet);
        }
        Ok(Self {
            keys,
            encryption,
            published,
            record,
            leases,
            properties: publication,
            idle_since: None,
            needs_publication: false,
        })
    }
    pub fn keys(&self) -> &PrivateKeys {
        &self.keys
    }
    pub fn destination(&self) -> DestinationHash {
        DestinationHash::from_bytes(*self.keys.identity().ident_hash().as_bytes())
    }
    pub fn record(&self) -> &[u8] {
        &self.record
    }
    pub fn published(&self) -> Timestamp {
        self.published
    }
    pub fn needs_publication(&self) -> bool {
        self.needs_publication
    }
    /// Replace leases with a strictly newer signed LS2. Older/backdated
    /// updates are rejected; identical bytes return false.
    pub fn publish(
        &mut self,
        published: Timestamp,
        publication: Publication,
        leases: Vec<Lease>,
    ) -> Result<bool, Error> {
        if published < self.published {
            return Err(Error::Clock);
        }
        let record = build_standard(
            &self.keys,
            &self.encryption,
            published,
            publication,
            &leases,
        )
        .map_err(|_| Error::LeaseSet)?;
        if record == self.record {
            return Ok(false);
        }
        if published == self.published {
            return Err(Error::Clock);
        }
        if LeaseSet::parse(STANDARD, &record)
            .ok()
            .and_then(|ls| ls.verify(published, SKEW).map(|_| ()).ok())
            .is_none()
        {
            return Err(Error::LeaseSet);
        }
        self.published = published;
        self.record = record;
        self.leases = leases;
        self.properties = publication;
        self.needs_publication = false;
        Ok(true)
    }
    pub fn withdraw(&mut self, published: Timestamp) -> Result<(), Error> {
        if published < self.published {
            return Err(Error::Clock);
        }
        let record = build_standard(
            &self.keys,
            &self.encryption,
            published,
            Publication::Public,
            &[],
        )
        .map_err(|_| Error::LeaseSet)?;
        if published == self.published && record != self.record {
            return Err(Error::Clock);
        }
        self.published = published;
        self.record = record;
        self.leases.clear();
        self.needs_publication = true;
        Ok(())
    }
    pub fn idle(&mut self, now: Timestamp) {
        if self.idle_since.is_none() {
            self.idle_since = Some(now);
        }
    }
    /// Resume only after an explicit idle transition. Long idle invalidates
    /// live sessions and any incoming reachability, requiring a fresh lease
    /// set/publication before traffic is accepted again.
    pub fn resume(&mut self, now: Timestamp) -> Result<ResumeStatus, Error> {
        let Some(since) = self.idle_since.take() else {
            return Ok(ResumeStatus::Active);
        };
        if now < since {
            return Err(Error::Clock);
        }
        let lost = now.millis().saturating_sub(since.millis()) >= IDLE_TIMEOUT.as_millis() as u64;
        if lost {
            self.idle_since = Some(now);
            self.needs_publication = true;
            Ok(ResumeStatus::Resumed {
                incoming_lost: true,
            })
        } else {
            Ok(ResumeStatus::Resumed {
                incoming_lost: false,
            })
        }
    }
    pub fn leases(&self) -> &[Lease] {
        &self.leases
    }
    pub fn publication(&self) -> Publication {
        self.properties
    }
}

struct Remote {
    record: Vec<u8>,
    published: Timestamp,
    expires: Timestamp,
}
/// Bounded verified remote LS2 cache. Stale updates cannot replace newer
/// records; byte-identical replays are idempotent.
pub struct RemoteDestinations {
    records: BTreeMap<DestinationHash, Remote>,
    capacity: usize,
}
impl RemoteDestinations {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if !(1..=MAX_REMOTE_LEASESETS).contains(&capacity) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            records: BTreeMap::new(),
            capacity,
        })
    }
    pub fn insert(&mut self, record: &[u8], now: Timestamp) -> Result<DestinationHash, Error> {
        let set = LeaseSet::parse(STANDARD, record).map_err(|_| Error::LeaseSet)?;
        set.verify(now, SKEW).map_err(|_| Error::LeaseSet)?;
        let hash = DestinationHash::from_bytes(*set.identity().ident_hash().as_bytes());
        let published = set.published().ok_or(Error::LeaseSet)?;
        let expires = set.expires();
        if let Some(old) = self.records.get_mut(&hash) {
            if record == old.record.as_slice() {
                return Ok(hash);
            }
            if published < old.published {
                return Err(Error::Stale);
            }
            if published == old.published {
                return Err(Error::Conflict);
            }
            old.record = record.to_vec();
            old.published = published;
            old.expires = expires;
        } else {
            if self.records.len() >= self.capacity {
                self.records.retain(|_, r| r.expires > now);
                if self.records.len() >= self.capacity {
                    return Err(Error::Capacity);
                }
            }
            self.records.insert(
                hash,
                Remote {
                    record: record.to_vec(),
                    published,
                    expires,
                },
            );
        }
        Ok(hash)
    }
    pub fn get(&mut self, hash: &DestinationHash, now: Timestamp) -> Option<&[u8]> {
        self.records
            .get(hash)
            .filter(|r| r.expires > now)
            .map(|r| r.record.as_slice())
    }
    pub fn remove(&mut self, hash: &DestinationHash) -> bool {
        self.records.remove(hash).is_some()
    }
    pub fn clean(&mut self, now: Timestamp) -> usize {
        let before = self.records.len();
        self.records.retain(|_, r| r.expires > now);
        before - self.records.len()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
/// Helper for callers building local Lease entries.
pub fn lease(gateway: RouterHash, tunnel: TunnelId, expires: Timestamp) -> Lease {
    Lease {
        gateway,
        tunnel,
        expires,
    }
}
