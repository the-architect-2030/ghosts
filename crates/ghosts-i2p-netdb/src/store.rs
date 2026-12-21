//! Offline signed-record cache. No implicit network access or floodfill behavior.
use ghosts_i2p_core::{
    limits::{Budget, Permit, Quota, Resource},
    time::Timestamp,
    wire::Hash32,
};
use ghosts_i2p_protocol::{
    lease_set::{LEASE_ENDDATE_THRESHOLD, LeaseSet, STANDARD, Verified},
    router_info::{RouterInfo, Transport},
};
use std::{collections::BTreeMap, time::Duration};

const RI_AGE: u64 = 27 * 60 * 60 * 1000;
const SKEW: Duration = Duration::from_secs(120);
const WITHDRAWAL_WINDOW: u64 = 720_000;

/// 51-second lease threshold as milliseconds for the serving cutoff.
fn lease_threshold_millis() -> u64 {
    u64::try_from(LEASE_ENDDATE_THRESHOLD.as_millis()).unwrap_or(u64::MAX)
}
pub const MAX_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Router(Hash32),
    LeaseSet(Hash32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Policy,
    Capacity,
    Budget,
    WrongKey,
    InvalidRouter,
    InvalidAddress,
    InvalidLeaseSet,
    PrivateLeaseSet,
    Stale,
    Conflict,
    ClockRegression,
    CacheFormat,
    Storage(ghosts_i2p_core::storage::StorageError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "network database: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<ghosts_i2p_core::storage::StorageError> for Error {
    fn from(e: ghosts_i2p_core::storage::StorageError) -> Self {
        Self::Storage(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Inserted,
    Updated,
    Unchanged,
    Withdrawn,
}

struct Entry {
    bytes: Box<[u8]>,
    published: Timestamp,
    expires: Timestamp,
    withdrawal: bool,
    _memory: Permit,
}

/// In-memory, single-owner state with an injected byte budget. A descriptor
/// being present does not imply a dialable endpoint or permission to publish.
pub struct Store {
    network: u8,
    capacity: usize,
    budget: Budget,
    clock: Timestamp,
    entries: BTreeMap<Key, Entry>,
    check_reserved: bool,
}
impl Store {
    pub fn new(network: u8, capacity: usize, budget: Budget) -> Result<Self, Error> {
        Self::new_with_reserved_policy(network, capacity, budget, true)
    }

    pub fn new_with_reserved_policy(
        network: u8,
        capacity: usize,
        budget: Budget,
        check_reserved: bool,
    ) -> Result<Self, Error> {
        if network == 0 || !(1..=MAX_ENTRIES).contains(&capacity) {
            return Err(Error::Policy);
        }
        Ok(Self {
            network,
            capacity,
            budget,
            clock: Timestamp::from_millis(0),
            entries: BTreeMap::new(),
            check_reserved,
        })
    }

    fn advance(&mut self, now: Timestamp) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::ClockRegression);
        }
        self.clock = now;
        Ok(())
    }
    pub fn resident(&self) -> usize {
        self.entries.len()
    }

    /// Non-expired RouterInfo records in deterministic key order (read-only).
    pub fn router_entries(&mut self, now: Timestamp) -> Result<Vec<(Hash32, Vec<u8>)>, Error> {
        self.advance(now)?;
        Ok(self
            .entries
            .iter()
            .filter_map(|(key, entry)| {
                let Key::Router(hash) = key else {
                    return None;
                };
                (!entry.withdrawal && entry.expires > now).then(|| (*hash, entry.bytes.to_vec()))
            })
            .collect())
    }

    /// Remove one stored RouterInfo record (for example after family-policy
    /// validation of a restored cache). Returns whether an entry was removed.
    pub fn remove_router(&mut self, hash: Hash32) -> bool {
        self.entries.remove(&Key::Router(hash)).is_some()
    }

    /// Count active, servable LeaseSet records.
    pub fn lease_set_count(&mut self, now: Timestamp) -> Result<usize, Error> {
        self.advance(now)?;
        Ok(self
            .entries
            .iter()
            .filter(|(key, entry)| {
                matches!(key, Key::LeaseSet(_)) && !entry.withdrawal && entry.expires > now
            })
            .count())
    }

    pub fn clean(&mut self, now: Timestamp) -> Result<usize, Error> {
        self.advance(now)?;
        let before = self.entries.len();
        // A newer, shorter LS2 must not permit an older, longer set to be
        // replayed after cleanup. Keep its sequence barrier for the full window.
        self.entries.retain(|key, e| match key {
            Key::Router(_) => e.expires > now,
            Key::LeaseSet(_) => e.published.millis() + WITHDRAWAL_WINDOW > now.millis(),
        });
        Ok(before - self.entries.len())
    }

    /// Raw signed bytes only. LeaseSet clients still filter individual
    /// expirations (the store's cutoff is i2pd's early-eviction deadline) and
    /// RouterInfo clients recheck address lifetimes at use.
    pub fn get(&mut self, key: Key, now: Timestamp) -> Result<Option<&[u8]>, Error> {
        self.advance(now)?;
        Ok(self
            .entries
            .get(&key)
            .filter(|e| !e.withdrawal && e.expires > now)
            .map(|e| e.bytes.as_ref()))
    }

    pub fn admit(&mut self, key: Key, bytes: &[u8], now: Timestamp) -> Result<Change, Error> {
        self.advance(now)?;
        let (published, expires, withdrawal) = match key {
            Key::Router(expected) => {
                let info = RouterInfo::parse(bytes).map_err(|_| Error::InvalidRouter)?;
                if *info.identity().ident_hash() != expected {
                    return Err(Error::WrongKey);
                }
                info.verify_envelope(self.network, now, Duration::from_millis(RI_AGE - 1), SKEW)
                    .map_err(|_| Error::InvalidRouter)?;
                let mut known_addresses = 0usize;
                let mut valid_addresses = 0usize;
                for address in info.addresses() {
                    if !matches!(address.transport, Transport::Unknown(_)) {
                        known_addresses += 1;
                        if address
                            .check_with_reserved_policy(now, self.check_reserved)
                            .is_ok()
                        {
                            valid_addresses += 1;
                        }
                    }
                }
                // Public RouterInfos may carry mesh/mapped or stale transport
                // addresses alongside usable ones. Keep the signed record if
                // at least one known address passes policy; reject records
                // whose known addresses all fail (including strict reserved
                // range policy).
                if known_addresses > 0 && valid_addresses == 0 {
                    return Err(Error::InvalidAddress);
                }
                let published = info.published();
                (
                    published,
                    Timestamp::from_millis(published.millis().saturating_add(RI_AGE)),
                    false,
                )
            }
            Key::LeaseSet(expected) => {
                let set = LeaseSet::parse(STANDARD, bytes).map_err(|_| Error::InvalidLeaseSet)?;
                if *set.identity().ident_hash() != expected {
                    return Err(Error::WrongKey);
                }
                if set.flags().is_none_or(|f| f & 6 != 0) {
                    return Err(Error::PrivateLeaseSet);
                }
                let published = set.published().ok_or(Error::InvalidLeaseSet)?;
                let withdrawal = matches!(
                    set.verify(now, SKEW).map_err(|_| Error::InvalidLeaseSet)?,
                    Verified::Withdrawal
                );
                // `NetDb::ManageLeaseSets` evicts at `GetExpirationTime() -
                // LEASE_ENDDATE_THRESHOLD`, so an LS2 stops being served 51
                // seconds before its signed expiry and a legacy set at its last
                // lease end. Storing that same cutoff keeps serving identical to
                // i2pd's accept-then-evict behaviour; saturating subtraction
                // rejects a remaining life under 51 s instead of wrapping like
                // the reference's unsigned arithmetic.
                let expires = if withdrawal {
                    Timestamp::from_millis(published.millis() + WITHDRAWAL_WINDOW)
                } else {
                    Timestamp::from_millis(
                        set.record_expiry()
                            .millis()
                            .saturating_sub(lease_threshold_millis()),
                    )
                };
                (published, expires, withdrawal)
            }
        };
        if expires <= now {
            return Err(Error::Stale);
        }
        let prior = self.entries.get(&key);
        if let Some(old) = prior {
            if published < old.published {
                return Err(Error::Stale);
            }
            if published == old.published {
                return if bytes == old.bytes.as_ref() {
                    Ok(Change::Unchanged)
                } else {
                    Err(Error::Conflict)
                };
            }
        } else if self.entries.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        let change = if withdrawal {
            Change::Withdrawn
        } else if prior.is_some() {
            Change::Updated
        } else {
            Change::Inserted
        };
        // Reserve before replacement. A rejected update cannot lose a good entry.
        let memory = self
            .budget
            .reserve(Quota::one(Resource::Memory, bytes.len() as u64))
            .map_err(|_| Error::Budget)?;
        self.entries.insert(
            key,
            Entry {
                bytes: bytes.into(),
                published,
                expires,
                withdrawal,
                _memory: memory,
            },
        );
        Ok(change)
    }
}

#[cfg(target_os = "linux")]
mod disk {
    use super::*;
    use ghosts_i2p_core::{
        storage::{DataDir, RecordKey},
        wire::ByteCursor,
    };
    use ghosts_i2p_protocol::router_info::MAX_RECORD_LEN;
    const KIND: u16 = 0x2201;
    fn name() -> RecordKey {
        RecordKey::new("router-cache").expect("constant record name")
    }
    fn limit(capacity: usize) -> usize {
        3 + capacity * (34 + MAX_RECORD_LEN)
    }

    impl Store {
        /// Single bounded M05 snapshot of public RouterInfo only. Never persist
        /// destination queries, LeaseSets or withdrawal history here.
        pub fn save_routers(&mut self, dir: &mut DataDir, now: Timestamp) -> Result<(), Error> {
            self.advance(now)?;
            let mut payload = vec![self.network, 0, 0];
            let mut count = 0u16;
            for (key, e) in &self.entries {
                let Key::Router(hash) = key else {
                    continue;
                };
                if e.expires <= now {
                    continue;
                }
                payload.extend_from_slice(hash.as_bytes());
                payload.extend_from_slice(&(e.bytes.len() as u16).to_be_bytes());
                payload.extend_from_slice(&e.bytes);
                count += 1;
            }
            payload[1..3].copy_from_slice(&count.to_be_bytes());
            dir.write_record(&name(), KIND, &payload, limit(self.capacity))?;
            Ok(())
        }

        /// Return a new fully revalidated cache or an error. Never mutate an
        /// existing store while processing a partially trusted disk image.
        pub fn restore_routers(
            dir: &DataDir,
            network: u8,
            capacity: usize,
            budget: Budget,
            now: Timestamp,
        ) -> Result<Self, Error> {
            Self::restore_routers_with_reserved_policy(dir, network, capacity, budget, now, true)
        }

        pub fn restore_routers_with_reserved_policy(
            dir: &DataDir,
            network: u8,
            capacity: usize,
            budget: Budget,
            now: Timestamp,
            check_reserved: bool,
        ) -> Result<Self, Error> {
            let mut store =
                Self::new_with_reserved_policy(network, capacity, budget, check_reserved)?;
            store.advance(now)?;
            let raw = dir.read_record(&name(), KIND, limit(capacity))?;
            let mut c = ByteCursor::new(&raw);
            if c.read_u8().map_err(|_| Error::CacheFormat)? != network {
                return Err(Error::Policy);
            }
            let count = c.read_u16_be().map_err(|_| Error::CacheFormat)?;
            if usize::from(count) > capacity {
                return Err(Error::Capacity);
            }
            let mut last = None;
            for _ in 0..count {
                let hash = c.read_fixed().map_err(|_| Error::CacheFormat)?;
                if last.is_some_and(|k| k >= hash) {
                    return Err(Error::CacheFormat);
                }
                last = Some(hash);
                let len = c.read_u16_be().map_err(|_| Error::CacheFormat)?;
                let bytes = c.read_bytes(len.into()).map_err(|_| Error::CacheFormat)?;
                let info = RouterInfo::parse(bytes).map_err(|_| Error::InvalidRouter)?;
                if now.millis().saturating_sub(info.published().millis()) >= RI_AGE {
                    continue;
                }
                store.admit(Key::Router(hash), bytes, now)?;
            }
            c.finish().map_err(|_| Error::CacheFormat)?;
            Ok(store)
        }
    }
}
