//! Bounded floodfill NetDb state: stored metadata LeaseSets, forwarding and
//! lookup rate budgets, and aggregate metrics.
use super::*;
use ghosts_core::{
    time::Timestamp,
    wire::{Hash32, RouterHash},
};
use ghosts_netdb::dht::distance;
use ghosts_protocol::{
    i2np::StoreRecord,
    lease_set::{ENCRYPTED, META},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::{Duration, Instant},
};

pub(super) const MAX_FLOODFILL_LEASES: usize = 1024;
pub(super) const MAX_FLOODFILL_LEASE_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_FLOODFILL_LOOKUPS_PER_SECOND: u32 = 64;
pub(super) const MAX_FLOODFILL_FORWARDS_PER_SECOND: u32 = 32;
pub(super) const MAX_FLOODFILL_REPLY_BYTES_PER_SECOND: u32 = 512 * 1024;
pub(super) const FLOODFILL_FORWARD_TARGETS: usize = 3;
pub(super) const FLOODFILL_NEXT_DAY_TARGETS: usize = 2;
pub(super) const FLOODFILL_SEARCH_HINTS: usize = 3;
pub(super) const FLOODFILL_EXPLORATORY_HINTS: usize = 16;
const FLOODFILL_NEXT_DAY_ROUTER_MINUTES: u32 = 45;
const FLOODFILL_NEXT_DAY_LEASE_MINUTES: u32 = 10;
const WINDOW: Duration = Duration::from_secs(1);

/// Public, redacted floodfill counters exposed through status/control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FloodfillMetrics {
    pub enabled: bool,
    pub stored_leases: usize,
    pub stores_received: u64,
    pub stores_accepted: u64,
    pub stores_forwarded: u64,
    pub stores_rejected: u64,
    pub lookups_received: u64,
    pub lookups_served: u64,
    pub lookup_hints: u64,
    pub rate_limited: u64,
    pub capacity_dropped: u64,
}

#[derive(Clone)]
struct StoredLease {
    kind: u8,
    raw: Vec<u8>,
    published: Timestamp,
    expires: Timestamp,
}

pub(super) enum LeaseAdmission {
    Inserted,
    Updated,
    Unchanged,
    Stale,
    Conflict,
    Capacity,
    Expired,
}

pub(super) struct FloodfillState {
    enabled: bool,
    leases: BTreeMap<Hash32, StoredLease>,
    bytes: usize,
    forward_window: Instant,
    forward_used: u32,
    reply_bytes: u32,
    lookup_window: Instant,
    lookup_used: u32,
    last_clean: Instant,
    metrics: FloodfillMetrics,
}

impl FloodfillState {
    pub(super) fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Self {
            enabled,
            leases: BTreeMap::new(),
            bytes: 0,
            forward_window: now,
            forward_used: 0,
            reply_bytes: 0,
            lookup_window: now,
            lookup_used: 0,
            last_clean: now,
            metrics: FloodfillMetrics {
                enabled,
                ..FloodfillMetrics::default()
            },
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn metrics(&self) -> FloodfillMetrics {
        FloodfillMetrics {
            enabled: self.enabled,
            stored_leases: self.leases.len(),
            ..self.metrics
        }
    }

    fn recount_bytes(&mut self) {
        self.bytes = self
            .leases
            .values()
            .map(|record| record.raw.len())
            .sum::<usize>();
    }

    fn expire(&mut self, wall: Timestamp) {
        if self.leases.is_empty() {
            return;
        }
        let before = self.leases.len();
        self.leases.retain(|_, record| record.expires > wall);
        if self.leases.len() != before {
            self.recount_bytes();
        }
    }

    pub(super) fn maintenance(&mut self, now: Instant, wall: Timestamp) {
        if now.saturating_duration_since(self.last_clean) >= Duration::from_secs(30) {
            self.expire(wall);
            self.last_clean = now;
        }
    }

    pub(super) fn get_lease(&self, key: Hash32, wall: Timestamp) -> Option<(u8, &[u8])> {
        self.leases
            .get(&key)
            .filter(|record| record.expires > wall)
            .map(|record| (record.kind, record.raw.as_slice()))
    }

    pub(super) fn has_lease_kind(&self, key: Hash32, kind: u8) -> bool {
        self.leases
            .get(&key)
            .is_some_and(|record| record.kind == kind)
    }

    pub(super) fn admit_lease(
        &mut self,
        kind: u8,
        key: Hash32,
        raw: Vec<u8>,
        published: Timestamp,
        expires: Timestamp,
        wall: Timestamp,
    ) -> LeaseAdmission {
        if expires <= wall {
            return LeaseAdmission::Expired;
        }
        if let Some(old) = self.leases.get(&key) {
            if published < old.published {
                return LeaseAdmission::Stale;
            }
            if published == old.published {
                return if old.kind == kind && old.raw == raw {
                    LeaseAdmission::Unchanged
                } else {
                    LeaseAdmission::Conflict
                };
            }
        } else if self.leases.len() >= MAX_FLOODFILL_LEASES {
            self.expire(wall);
            if self.leases.len() >= MAX_FLOODFILL_LEASES {
                self.metrics.capacity_dropped = self.metrics.capacity_dropped.saturating_add(1);
                return LeaseAdmission::Capacity;
            }
        }
        let adjusted = self
            .bytes
            .saturating_sub(self.leases.get(&key).map_or(0, |old| old.raw.len()))
            .saturating_add(raw.len());
        if adjusted > MAX_FLOODFILL_LEASE_BYTES {
            self.expire(wall);
            self.metrics.capacity_dropped = self.metrics.capacity_dropped.saturating_add(1);
            return LeaseAdmission::Capacity;
        }
        let updated = self.leases.contains_key(&key);
        self.bytes = adjusted;
        self.leases.insert(
            key,
            StoredLease {
                kind,
                raw,
                published,
                expires,
            },
        );
        if updated {
            LeaseAdmission::Updated
        } else {
            LeaseAdmission::Inserted
        }
    }

    pub(super) fn note_store_received(&mut self) {
        self.metrics.stores_received = self.metrics.stores_received.saturating_add(1);
    }

    pub(super) fn note_store_accepted(&mut self) {
        self.metrics.stores_accepted = self.metrics.stores_accepted.saturating_add(1);
    }

    pub(super) fn note_store_rejected(&mut self) {
        self.metrics.stores_rejected = self.metrics.stores_rejected.saturating_add(1);
    }

    pub(super) fn note_forwarded(&mut self, count: usize) {
        self.metrics.stores_forwarded = self.metrics.stores_forwarded.saturating_add(count as u64);
    }

    pub(super) fn allow_forward(&mut self, now: Instant, bytes: usize) -> bool {
        if now.saturating_duration_since(self.forward_window) >= WINDOW {
            self.forward_window = now;
            self.forward_used = 0;
            self.reply_bytes = 0;
        }
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        if self.forward_used >= MAX_FLOODFILL_FORWARDS_PER_SECOND
            || self.reply_bytes.saturating_add(bytes) > MAX_FLOODFILL_REPLY_BYTES_PER_SECOND
        {
            self.metrics.rate_limited = self.metrics.rate_limited.saturating_add(1);
            return false;
        }
        self.forward_used = self.forward_used.saturating_add(1);
        self.reply_bytes = self.reply_bytes.saturating_add(bytes);
        true
    }

    pub(super) fn allow_lookup(&mut self, now: Instant) -> bool {
        self.metrics.lookups_received = self.metrics.lookups_received.saturating_add(1);
        if now.saturating_duration_since(self.lookup_window) >= WINDOW {
            self.lookup_window = now;
            self.lookup_used = 0;
        }
        if self.lookup_used >= MAX_FLOODFILL_LOOKUPS_PER_SECOND {
            self.metrics.rate_limited = self.metrics.rate_limited.saturating_add(1);
            return false;
        }
        self.lookup_used = self.lookup_used.saturating_add(1);
        true
    }

    pub(super) fn note_lookup_answer(&mut self, hints: bool) {
        if hints {
            self.metrics.lookup_hints = self.metrics.lookup_hints.saturating_add(1);
        } else {
            self.metrics.lookups_served = self.metrics.lookups_served.saturating_add(1);
        }
    }
}

pub(super) struct FloodfillStoreOutcome {
    pub kind: u8,
    pub raw: Vec<u8>,
    pub updated: bool,
}

impl LiveNode {
    pub(super) fn store_meta_leaseset(
        &mut self,
        raw: &[u8],
        wall: Timestamp,
    ) -> Result<(Hash32, LeaseAdmission), LiveError> {
        let meta = ghosts_protocol::lease_set::MetaLeaseSet::parse(raw)?;
        meta.verify(wall, Duration::from_secs(120))?;
        if meta.flags() & 6 != 0 {
            return Err(LiveError::Config);
        }
        let key = Hash32::from_bytes(*meta.identity().ident_hash().as_bytes());
        let published = meta.published();
        let expires = meta.expires();
        let admission =
            self.floodfill
                .admit_lease(META, key, raw.to_vec(), published, expires, wall);
        Ok((key, admission))
    }

    pub(super) fn remember_encrypted_leaseset_update(
        &mut self,
        raw: &[u8],
        wall: Timestamp,
    ) -> Result<(Hash32, LeaseAdmission), LiveError> {
        let set = EncryptedLeaseSet::parse(raw)?;
        set.verify_outer(wall, Duration::from_secs(120))?;
        if set.flags() & 6 != 0 {
            return Err(LiveError::Config);
        }
        let key = Hash32::from_bytes(set.store_hash());
        let admission = self.floodfill.admit_lease(
            ENCRYPTED,
            key,
            raw.to_vec(),
            set.published(),
            set.expires(),
            wall,
        );
        Ok((key, admission))
    }

    fn is_floodfill_router(info: &RouterInfo<'_>) -> bool {
        info.capabilities()
            .is_some_and(|caps| caps.contains('f') && !caps.contains('H'))
    }

    fn sorted_candidates(
        &mut self,
        target: Hash32,
        excluded: &BTreeSet<RouterHash>,
        floodfill: bool,
        limit: usize,
        wall: Timestamp,
    ) -> Result<Vec<RouterHash>, LiveError> {
        let local = self.identity();
        let mut candidates = Vec::new();
        for (peer, raw) in self.engine.stored_routers(wall)? {
            if peer == local
                || excluded.contains(&peer)
                || peer.as_bytes() == target.as_bytes()
                || !self.is_trusted_router(&peer)
            {
                continue;
            }
            let Ok(info) = RouterInfo::parse(&raw) else {
                continue;
            };
            if info.capabilities().is_some_and(|caps| caps.contains('H')) {
                continue;
            }
            if Self::is_floodfill_router(&info) != floodfill {
                continue;
            }
            candidates.push((distance(target, Hash32::from_bytes(*peer.as_bytes())), peer));
        }
        candidates.sort_by_key(|(distance, peer)| (*distance, *peer));
        Ok(candidates
            .into_iter()
            .take(limit)
            .map(|(_, peer)| peer)
            .collect())
    }

    pub(super) fn exploratory_hints(
        &mut self,
        lookup_key: Hash32,
        lookup_from: RouterHash,
        lookup_excluded: &[RouterHash],
        wall: Timestamp,
    ) -> Result<Vec<RouterHash>, LiveError> {
        let mut excluded: BTreeSet<RouterHash> = lookup_excluded.iter().copied().collect();
        excluded.insert(lookup_from);
        excluded.insert(RouterHash::from_bytes(*lookup_key.as_bytes()));
        self.sorted_candidates(
            lookup_key,
            &excluded,
            false,
            FLOODFILL_EXPLORATORY_HINTS,
            wall,
        )
    }

    pub(super) fn closest_floodfill_hints(
        &mut self,
        target: Hash32,
        lookup_from: RouterHash,
        lookup_excluded: &[RouterHash],
        wall: Timestamp,
    ) -> Result<Vec<RouterHash>, LiveError> {
        let mut excluded: BTreeSet<RouterHash> = lookup_excluded.iter().copied().collect();
        excluded.insert(lookup_from);
        self.sorted_candidates(target, &excluded, true, FLOODFILL_SEARCH_HINTS, wall)
    }

    fn send_router_or_tunnel(
        &mut self,
        peer: RouterHash,
        message: &Message<'_>,
    ) -> Result<(), LiveError> {
        if self.by_peer.contains_key(&peer) || self.ssu2_handle(&peer).is_some() {
            self.send_i2np(peer, message)
        } else if self
            .send_via_tunnel_for(None, peer, message)
            .is_ok_and(|cells| cells > 0)
        {
            Ok(())
        } else {
            Err(LiveError::NotConnected)
        }
    }

    fn forward_database_store(
        &mut self,
        key: Hash32,
        kind: u8,
        raw: &[u8],
        source: Option<RouterHash>,
        wall: Timestamp,
    ) -> Result<usize, LiveError> {
        if !self.floodfill.enabled() {
            return Ok(0);
        }
        let mut excluded = BTreeSet::new();
        excluded.insert(self.identity());
        excluded.insert(RouterHash::from_bytes(*key.as_bytes()));
        if let Some(source) = source {
            excluded.insert(source);
        }
        let current_key =
            ghosts_netdb::dht::routing_key(key, wall, false).map_err(|_| LiveError::Config)?;
        let mut targets = self.sorted_candidates(
            current_key,
            &excluded,
            true,
            FLOODFILL_FORWARD_TARGETS,
            wall,
        )?;
        let minutes_before_midnight =
            1440u32.saturating_sub(wall.minutes().map_err(|_| LiveError::Config)? % 1440);
        let threshold = if kind == 0 {
            FLOODFILL_NEXT_DAY_ROUTER_MINUTES
        } else {
            FLOODFILL_NEXT_DAY_LEASE_MINUTES
        };
        if minutes_before_midnight < threshold {
            let next_key =
                ghosts_netdb::dht::routing_key(key, wall, true).map_err(|_| LiveError::Config)?;
            excluded.extend(targets.iter().copied());
            let next = self.sorted_candidates(
                next_key,
                &excluded,
                true,
                FLOODFILL_NEXT_DAY_TARGETS,
                wall,
            )?;
            targets.extend(next);
        }
        let payload = database_store(kind, raw, None)?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let mut forwarded = 0usize;
        for peer in targets {
            if !self.floodfill.allow_forward(Instant::now(), payload.len()) {
                break;
            }
            let message = Message::new(
                Kind::DatabaseStore,
                Self::random_message_id()?,
                expires,
                &payload,
            )?;
            if self.send_router_or_tunnel(peer, &message).is_ok() {
                forwarded += 1;
            }
        }
        self.floodfill.note_forwarded(forwarded);
        Ok(forwarded)
    }

    fn send_store_ack(
        &mut self,
        reply: Option<StoreReply>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let Some(reply) = reply else {
            return Ok(());
        };
        if reply.token == u32::MAX || reply.token == 0 {
            return Ok(());
        }
        let status = delivery_status(MessageId::new(reply.token), wall);
        match reply.tunnel {
            None => self.queue_i2np(reply.gateway, Kind::DeliveryStatus, &status, wall)?,
            Some(tunnel) => {
                let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
                let inner = Message::new(
                    Kind::DeliveryStatus,
                    Self::random_message_id()?,
                    expires,
                    &status,
                )?;
                self.queue_tunnelled_message(reply.gateway, tunnel, &inner, wall)?;
            }
        }
        Ok(())
    }

    pub(super) fn stored_floodfill_count(&mut self, wall: Timestamp) -> Result<usize, LiveError> {
        let mut count = usize::from(self.floodfill.enabled());
        for (_, raw) in self.engine.stored_routers(wall)? {
            if let Ok(info) = RouterInfo::parse(&raw)
                && Self::is_floodfill_router(&info)
            {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    pub(super) fn handle_database_store(
        &mut self,
        store: ghosts_protocol::i2np::Store<'_>,
        source: Option<RouterHash>,
        observed_ip: IpAddr,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        if store.key.as_bytes() == &[0; 32] {
            return Ok(());
        }
        let reply_token = store.reply.as_ref().map(|reply| reply.token);
        let reply_gateway = store.reply.as_ref().map(|reply| reply.gateway);
        let reply = store.reply;
        self.floodfill.note_store_received();
        self.send_store_ack(reply, wall)?;
        let key = store.key;
        let local_hash = Hash32::from_bytes(*self.identity().as_bytes());
        let outcome: Result<FloodfillStoreOutcome, LiveError> = match store.record {
            StoreRecord::Router(raw) => {
                if key == local_hash {
                    Err(LiveError::Config)
                } else {
                    let info = RouterInfo::parse(&raw)?;
                    info.verify_envelope(
                        self.network(),
                        wall,
                        Duration::from_secs(27 * 3600),
                        Duration::from_secs(120),
                    )?;
                    let change = self
                        .engine
                        .admit_router(&raw, observed_ip, wall, self.mono()?)?;
                    Ok(FloodfillStoreOutcome {
                        kind: 0,
                        raw,
                        updated: matches!(
                            change,
                            ghosts_netdb::store::Change::Inserted
                                | ghosts_netdb::store::Change::Updated
                        ),
                    })
                }
            }
            StoreRecord::Leases(lease) => {
                let raw = lease.raw_bytes().to_vec();
                let change = self.engine.admit_lease_set(&raw, wall)?;
                let updated = !matches!(change, ghosts_netdb::store::Change::Unchanged);
                if updated {
                    self.remember_remote_leaseset(&raw, wall);
                }
                Ok(FloodfillStoreOutcome {
                    kind: STANDARD,
                    raw,
                    updated,
                })
            }
            StoreRecord::EncryptedLeaseSet(lease) => {
                let raw = lease.raw().to_vec();
                let store_key = Hash32::from_bytes(lease.store_hash());
                let (_, admission) = self.remember_encrypted_leaseset_update(&raw, wall)?;
                if matches!(
                    admission,
                    LeaseAdmission::Stale
                        | LeaseAdmission::Conflict
                        | LeaseAdmission::Capacity
                        | LeaseAdmission::Expired
                ) {
                    Err(LiveError::Config)
                } else {
                    let _ = self.accept_encrypted_leaseset(store_key, &raw, wall);
                    Ok(FloodfillStoreOutcome {
                        kind: ENCRYPTED,
                        raw,
                        updated: matches!(
                            admission,
                            LeaseAdmission::Inserted | LeaseAdmission::Updated
                        ),
                    })
                }
            }
            StoreRecord::MetaLeaseSet(lease) => {
                let raw = lease.raw_bytes().to_vec();
                let (_, admission) = self.store_meta_leaseset(&raw, wall)?;
                if matches!(
                    admission,
                    LeaseAdmission::Stale
                        | LeaseAdmission::Conflict
                        | LeaseAdmission::Capacity
                        | LeaseAdmission::Expired
                ) {
                    Err(LiveError::Config)
                } else {
                    Ok(FloodfillStoreOutcome {
                        kind: META,
                        raw,
                        updated: matches!(
                            admission,
                            LeaseAdmission::Inserted | LeaseAdmission::Updated
                        ),
                    })
                }
            }
        };
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(_) => {
                self.floodfill.note_store_rejected();
                return Ok(());
            }
        };
        if outcome.updated {
            self.floodfill.note_store_accepted();
            if self.floodfill.enabled() && reply_token.is_some() {
                let _ = self.forward_database_store(
                    key,
                    outcome.kind,
                    &outcome.raw,
                    source.or(reply_gateway),
                    wall,
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> Hash32 {
        Hash32::from_bytes([n; 32])
    }

    #[test]
    fn lease_store_bounds_updates_and_expiry() {
        let mut state = FloodfillState::new(true);
        let now = Timestamp::from_seconds(1_700_000_000).unwrap();
        let later = Timestamp::from_millis(now.millis() + 60_000);
        assert!(matches!(
            state.admit_lease(META, key(1), vec![1], now, later, now),
            LeaseAdmission::Inserted
        ));
        assert_eq!(state.get_lease(key(1), now), Some((META, &[1][..])));
        assert!(matches!(
            state.admit_lease(META, key(1), vec![1], now, later, now),
            LeaseAdmission::Unchanged
        ));
        assert!(matches!(
            state.admit_lease(META, key(1), vec![2], now, later, now),
            LeaseAdmission::Conflict
        ));
        let older = Timestamp::from_millis(now.millis().saturating_sub(1000));
        assert!(matches!(
            state.admit_lease(META, key(1), vec![3], older, later, now),
            LeaseAdmission::Stale
        ));
        let newer = Timestamp::from_millis(now.millis() + 1000);
        assert!(matches!(
            state.admit_lease(META, key(1), vec![2], newer, later, now),
            LeaseAdmission::Updated
        ));
        assert!(state.get_lease(key(1), later).is_none());
        assert!(matches!(
            state.admit_lease(ENCRYPTED, key(2), vec![1], now, later, later),
            LeaseAdmission::Expired
        ));
        for index in 0..MAX_FLOODFILL_LEASES - 1 {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let bytes = Hash32::from_bytes(raw);
            assert!(matches!(
                state.admit_lease(META, bytes, vec![1], now, later, now),
                LeaseAdmission::Inserted
            ));
        }
        let overflow = Hash32::from_bytes([0xfe; 32]);
        assert!(matches!(
            state.admit_lease(META, overflow, vec![1], now, later, now),
            LeaseAdmission::Capacity
        ));
        assert_eq!(state.metrics().capacity_dropped, 1);
        assert_eq!(state.metrics().stored_leases, MAX_FLOODFILL_LEASES);
    }

    #[test]
    fn lookup_and_forward_rate_budgets_are_bounded() {
        let now = Instant::now();
        let mut state = FloodfillState::new(true);
        for _ in 0..MAX_FLOODFILL_LOOKUPS_PER_SECOND {
            assert!(state.allow_lookup(now));
        }
        assert!(!state.allow_lookup(now));
        assert!(state.metrics().rate_limited >= 1);
        for _ in 0..MAX_FLOODFILL_FORWARDS_PER_SECOND {
            assert!(state.allow_forward(now, 64));
        }
        assert!(!state.allow_forward(now, 64));
        assert!(state.metrics().rate_limited >= 2);
        state.note_lookup_answer(false);
        state.note_lookup_answer(true);
        state.note_forwarded(2);
        let metrics = state.metrics();
        assert_eq!(metrics.lookups_served, 1);
        assert_eq!(metrics.lookup_hints, 1);
        assert_eq!(metrics.stores_forwarded, 2);
    }
}
