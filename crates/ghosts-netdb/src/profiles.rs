//! Locally observed peer history. Never accept counters or family claims
//! from a RouterInfo as evidence of reliability.
use ghosts_core::{time::Monotonic, wire::RouterHash};
use std::collections::BTreeMap;

const SECOND: u64 = 1_000_000;
const RETAIN: u64 = 36 * 3600 * SECOND;
const HALF_LIFE: u64 = 3600 * SECOND;
const DECLINE: u64 = 330 * SECOND;
const UNREACHABLE: u64 = 480 * SECOND;
const UNIT: u32 = 840; // divisible by every tunnel length 1..=8

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Accepted,
    Declined,
    NoReply { hops: u8 },
    Unreachable,
    Connected,
    Duplicate,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Unknown,
    Eligible,
    Declined,
    Unreachable,
    Duplicate,
    LowParticipation,
    LowReply,
}
impl Status {
    pub fn selectable(self) -> bool {
        matches!(self, Self::Unknown | Self::Eligible)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Clock,
    InvalidObservation,
    SelectionLimit,
    InsufficientPeers,
    Entropy,
    Storage(ghosts_core::storage::StorageError),
    Corrupt,
}
impl From<ghosts_core::storage::StorageError> for Error {
    fn from(value: ghosts_core::storage::StorageError) -> Self {
        Self::Storage(value)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer history: {self:?}")
    }
}
impl std::error::Error for Error {}

struct History {
    seen: u64,
    decayed: u64,
    accepted: u32,
    declined: u32,
    missed: u32,
    decline: Option<u64>,
    unreachable: Option<u64>,
    duplicate: bool,
}
impl History {
    fn new(now: u64) -> Self {
        Self {
            seen: now,
            decayed: now,
            accepted: 0,
            declined: 0,
            missed: 0,
            decline: None,
            unreachable: None,
            duplicate: false,
        }
    }
    fn decay(&mut self, now: u64) {
        let steps = (now - self.decayed) / HALF_LIFE;
        if steps == 0 {
            return;
        }
        self.decayed += steps * HALF_LIFE;
        for value in [&mut self.accepted, &mut self.declined, &mut self.missed] {
            *value = value.checked_shr(steps.min(32) as u32).unwrap_or(0);
        }
    }
    fn observe(&mut self, event: Event, now: u64) {
        self.decay(now);
        self.seen = now;
        match event {
            Event::Accepted => {
                self.accepted = self.accepted.saturating_add(UNIT);
                self.decline = None;
            }
            Event::Declined => {
                self.declined = self.declined.saturating_add(UNIT);
                self.decline = Some(now);
            }
            Event::NoReply { hops } => {
                self.missed = self.missed.saturating_add(UNIT / u32::from(hops));
                if self.missed > 3 * UNIT
                    && self.missed > self.accepted.saturating_add(self.declined)
                {
                    self.decline = Some(now);
                }
            }
            Event::Unreachable => self.unreachable = Some(now),
            Event::Connected => self.unreachable = None,
            Event::Duplicate => self.duplicate = true,
        }
    }
    fn status(&mut self, now: u64) -> Status {
        self.decay(now);
        if self.duplicate {
            return Status::Duplicate;
        }
        if self.unreachable.is_some_and(|t| now - t < UNREACHABLE) {
            return Status::Unreachable;
        }
        if self.decline.is_some_and(|t| now - t < DECLINE) {
            return Status::Declined;
        }
        if self.declined >= 5 * UNIT && self.accepted.saturating_mul(4) < self.declined {
            return Status::LowParticipation;
        }
        let total = self.accepted.saturating_add(self.declined);
        if self.missed > total.saturating_add(UNIT).saturating_mul(10) {
            return Status::LowReply;
        }
        Status::Eligible
    }
}

pub struct Profiles {
    clock: u64,
    capacity: usize,
    peers: BTreeMap<RouterHash, History>,
}
impl Profiles {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if !(1..=16384).contains(&capacity) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            clock: 0,
            capacity,
            peers: BTreeMap::new(),
        })
    }
    pub(crate) fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now.micros() < self.clock {
            return Err(Error::Clock);
        }
        self.clock = now.micros();
        Ok(())
    }
    pub fn clean(&mut self, now: Monotonic) -> Result<usize, Error> {
        self.advance(now)?;
        let count = self.peers.len();
        self.peers.retain(|_, p| self.clock - p.seen < RETAIN);
        Ok(count - self.peers.len())
    }

    pub fn observe(&mut self, peer: RouterHash, event: Event, now: Monotonic) -> Result<(), Error> {
        if peer.as_bytes() == &[0; 32] || matches!(event, Event::NoReply { hops: 0 | 9..=255 }) {
            return Err(Error::InvalidObservation);
        }
        self.advance(now)?;
        if !self.peers.contains_key(&peer) && self.peers.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        let h = self
            .peers
            .entry(peer)
            .or_insert_with(|| History::new(self.clock));
        if self.clock - h.seen >= RETAIN {
            *h = History::new(self.clock);
        }
        h.observe(event, self.clock);
        Ok(())
    }
    pub fn status(&mut self, peer: RouterHash, now: Monotonic) -> Result<Status, Error> {
        self.advance(now)?;
        let Some(h) = self.peers.get_mut(&peer) else {
            return Ok(Status::Unknown);
        };
        if self.clock - h.seen >= RETAIN {
            self.peers.remove(&peer);
            return Ok(Status::Unknown);
        }
        Ok(h.status(self.clock))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod disk {
    use super::*;
    use ghosts_core::{
        storage::{DataDir, RecordKey},
        wire::ByteCursor,
    };
    const KIND: u16 = 0x2301;
    const ENTRY: usize = 32 + 8 + 8 + 4 + 4 + 4 + 8 + 8 + 1;
    fn name() -> RecordKey {
        RecordKey::new("peer-profiles").expect("constant record name")
    }
    fn limit(capacity: usize) -> usize {
        3 + capacity * ENTRY
    }
    impl Profiles {
        /// Persist local history as ages relative to the current monotonic
        /// clock, so a restart with a new monotonic origin retains decay,
        /// cooldowns and the 36-hour retention window.
        pub fn save(&self, dir: &mut DataDir) -> Result<(), Error> {
            if self.peers.len() > usize::from(u16::MAX) {
                return Err(Error::Capacity);
            }
            let mut payload = Vec::with_capacity(limit(self.peers.len()).min(1 << 20));
            payload.push(1);
            payload.extend_from_slice(&(self.peers.len() as u16).to_be_bytes());
            let age = |t: u64| self.clock.saturating_sub(t);
            for (hash, h) in &self.peers {
                payload.extend_from_slice(hash.as_bytes());
                payload.extend_from_slice(&age(h.seen).to_be_bytes());
                payload.extend_from_slice(&age(h.decayed).to_be_bytes());
                payload.extend_from_slice(&h.accepted.to_be_bytes());
                payload.extend_from_slice(&h.declined.to_be_bytes());
                payload.extend_from_slice(&h.missed.to_be_bytes());
                let mut flags = u8::from(h.duplicate);
                for (bit, value) in [(2u8, h.decline), (4u8, h.unreachable)] {
                    if let Some(t) = value {
                        flags |= bit;
                        payload.extend_from_slice(&age(t).to_be_bytes());
                    } else {
                        payload.extend_from_slice(&0u64.to_be_bytes());
                    }
                }
                payload.push(flags);
            }
            dir.write_record(&name(), KIND, &payload, limit(self.capacity))?;
            Ok(())
        }

        pub fn restore(dir: &DataDir, capacity: usize, now: Monotonic) -> Result<Self, Error> {
            let mut profiles = Self::new(capacity)?;
            let raw = dir.read_record(&name(), KIND, limit(capacity))?;
            let mut c = ByteCursor::new(&raw);
            if c.read_u8().map_err(|_| Error::Corrupt)? != 1 {
                return Err(Error::Corrupt);
            }
            let count = c.read_u16_be().map_err(|_| Error::Corrupt)?;
            if usize::from(count) > capacity {
                return Err(Error::Capacity);
            }
            profiles.clock = now.micros();
            let mut last: Option<RouterHash> = None;
            for _ in 0..count {
                let hash = RouterHash::from_bytes(c.read_array().map_err(|_| Error::Corrupt)?);
                if hash.as_bytes() == &[0; 32] || last.is_some_and(|old| old >= hash) {
                    return Err(Error::Corrupt);
                }
                last = Some(hash);
                let seen = c.read_u64_be().map_err(|_| Error::Corrupt)?;
                let decayed = c.read_u64_be().map_err(|_| Error::Corrupt)?;
                let accepted = c.read_u32_be().map_err(|_| Error::Corrupt)?;
                let declined = c.read_u32_be().map_err(|_| Error::Corrupt)?;
                let missed = c.read_u32_be().map_err(|_| Error::Corrupt)?;
                let decline_age = c.read_u64_be().map_err(|_| Error::Corrupt)?;
                let unreachable_age = c.read_u64_be().map_err(|_| Error::Corrupt)?;
                let flags = c.read_u8().map_err(|_| Error::Corrupt)?;
                if flags & !7 != 0 || seen > decayed {
                    return Err(Error::Corrupt);
                }
                if flags & 2 == 0 && decline_age != 0
                    || flags & 4 == 0 && unreachable_age != 0
                    || flags & 2 != 0 && decline_age < seen
                    || flags & 4 != 0 && unreachable_age < seen
                {
                    return Err(Error::Corrupt);
                }
                if seen >= RETAIN {
                    continue;
                }
                let base = now.micros();
                let at = |age: u64| base.saturating_sub(age);
                profiles.peers.insert(
                    hash,
                    History {
                        seen: at(seen),
                        decayed: at(decayed),
                        accepted,
                        declined,
                        missed,
                        decline: (flags & 2 != 0).then(|| at(decline_age)),
                        unreachable: (flags & 4 != 0).then(|| at(unreachable_age)),
                        duplicate: flags & 1 != 0,
                    },
                );
            }
            c.finish().map_err(|_| Error::Corrupt)?;
            Ok(profiles)
        }
    }
}
