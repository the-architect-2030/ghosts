//! Offline router integration composition: identity, validated NetDb store,
//! DHT/profile indexes and transport supervisor in one owned object.
//! Socket adapters compose around this engine; no implicit networking.
use crate::router::{Error as RouterError, Router};
use ghosts_i2p_core::storage::{DataDir, RecordKey, StorageError};
use ghosts_i2p_core::{
    config::{Bandwidth, RouterConfig},
    limits::{Budget, Quota},
    time::{Monotonic, Timestamp},
    wire::{Hash32, RouterHash},
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_netdb::{
    dht::Table as DhtTable,
    profiles::{Event, Profiles},
    requests::{Requests, Ticket},
    store::{Change, Error as StoreError, Key, Store},
};
use ghosts_i2p_protocol::{
    lease_set::{LeaseSet, STANDARD},
    router_info::{BuildAddress, Options},
};
use ghosts_i2p_transport::manager::{Error as ManagerError, Handle, Manager, Mode, Policy};
use std::{net::IpAddr, time::Duration};

pub const NETDB_CAPACITY: usize = 16_384;
pub const PROFILE_CAPACITY: usize = 4096;
pub const SESSION_CAPACITY: usize = 4096;

#[derive(Debug)]
pub enum Error {
    Router(RouterError),
    Store(StoreError),
    Transport(ManagerError),
    Profiles(ghosts_i2p_netdb::profiles::Error),
    Record,
    Policy,
}
impl From<RouterError> for Error {
    fn from(e: RouterError) -> Self {
        Self::Router(e)
    }
}
impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}
impl From<ManagerError> for Error {
    fn from(e: ManagerError) -> Self {
        Self::Transport(e)
    }
}
impl From<ghosts_i2p_netdb::profiles::Error> for Error {
    fn from(e: ghosts_i2p_netdb::profiles::Error) -> Self {
        Self::Profiles(e)
    }
}
impl From<ghosts_i2p_protocol::router_info::RouterInfoError> for Error {
    fn from(_: ghosts_i2p_protocol::router_info::RouterInfoError) -> Self {
        Self::Record
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "router engine: {self:?}")
    }
}
impl std::error::Error for Error {}

pub struct RouterEngine {
    router: Router,
    network: u8,
    pub store: Store,
    pub dht: DhtTable,
    pub profiles: Profiles,
    pub transport: Manager,
    pub requests: Requests,
    policy: Policy,
    mono: Monotonic,
    reservedrange: bool,
}
impl RouterEngine {
    fn store_budget() -> Result<Budget, Error> {
        Budget::root(Quota::new(64 * 1024 * 1024, 256, 256, 256, 64, 8), 4)
            .map_err(|_| Error::Policy)
    }

    /// Compose a resumed or fresh router identity with bounded offline engines.
    pub fn new(router: Router, config: &RouterConfig, mono: Monotonic) -> Result<Self, Error> {
        if config.network_id == 0 {
            return Err(Error::Policy);
        }
        let id = router.identity();
        let budget = Self::store_budget()?;
        let store = Store::new_with_reserved_policy(
            config.network_id,
            NETDB_CAPACITY,
            budget,
            config.reservedrange,
        )?;
        let profiles = Profiles::new(PROFILE_CAPACITY)?;
        let dht = DhtTable::new(id, 32, 8, Duration::from_secs(3600)).map_err(|_| Error::Policy)?;
        let global = match config.bandwidth {
            ghosts_i2p_core::config::Bandwidth::Limited(kbps) => {
                u64::from(kbps).saturating_mul(1024)
            }
            ghosts_i2p_core::config::Bandwidth::Unlimited => 8 * 1024 * 1024,
        }
        .clamp(1024, 64 * 1024 * 1024);
        let policy = Policy {
            sessions: SESSION_CAPACITY,
            queued_per_peer: 150,
            global_bytes_per_second: global,
            peer_bytes_per_second: (global / 8).clamp(1024, 16 * 1024 * 1024),
            burst: (global / 2).clamp(9, 64 * 1024),
            allow_ntcp2: true,
            allow_ssu2: true,
        };
        let transport_budget = Budget::root(Quota::new(16 * 1024 * 1024, 128, 0, 0, 0, 0), 4)
            .map_err(|_| Error::Policy)?;
        let transport = Manager::new(id, policy, transport_budget, mono)?;
        let requests = Requests::new(id, 8).map_err(|_| Error::Policy)?;
        Ok(Self {
            router,
            network: config.network_id,
            store,
            dht,
            profiles,
            transport,
            requests,
            policy,
            mono,
            reservedrange: config.reservedrange,
        })
    }
    pub fn identity(&self) -> RouterHash {
        self.router.identity()
    }
    pub fn network(&self) -> u8 {
        self.network
    }
    pub fn descriptor(&self) -> Result<&[u8], RouterError> {
        self.router.descriptor()
    }
    pub fn encryption_key(&self) -> &X25519Private {
        self.router.encryption_key()
    }
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.router.sign(message)
    }
    pub fn update_descriptor(
        &mut self,
        addresses: &[BuildAddress<'_>],
        properties: &Options<'_>,
        wall: Timestamp,
    ) -> Result<bool, RouterError> {
        self.router.update(addresses, properties, wall)
    }
    /// Update the configured bandwidth class and RouterInfo capability letter
    /// without changing the transport rate limit.
    pub fn set_bandwidth_cap(
        &mut self,
        bandwidth: Bandwidth,
        wall: Timestamp,
    ) -> Result<bool, RouterError> {
        self.router.set_bandwidth(bandwidth, wall)
    }
    pub fn disconnect_session(&mut self, handle: Handle, mono: Monotonic) -> Result<usize, Error> {
        if mono < self.mono {
            return Err(Error::Transport(ManagerError::Clock));
        }
        self.mono = mono;
        Ok(self.transport.disconnect(handle)?)
    }
    pub fn refresh(&mut self, now: Timestamp) -> Result<bool, RouterError> {
        self.router.refresh(now)
    }
    /// Admit a signed RouterInfo into the validated cache and indexes.
    pub fn admit_router(
        &mut self,
        bytes: &[u8],
        observed: IpAddr,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<Change, Error> {
        let info = ghosts_i2p_protocol::router_info::RouterInfo::parse(bytes)?;
        let hash = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
        let change = self.store.admit(
            Key::Router(Hash32::from_bytes(*hash.as_bytes())),
            bytes,
            wall,
        )?;
        if matches!(change, Change::Inserted | Change::Updated) {
            let _ = self.dht.observe(hash, observed, mono);
            let _ = self.profiles.observe(hash, Event::Accepted, mono);
        }
        self.mono = mono;
        Ok(change)
    }
    pub fn stored_routers(&mut self, wall: Timestamp) -> Result<Vec<(RouterHash, Vec<u8>)>, Error> {
        let records = self.store.router_entries(wall).map_err(Error::Store)?;
        Ok(records
            .into_iter()
            .map(|(hash, bytes)| (RouterHash::from_bytes(*hash.as_bytes()), bytes))
            .collect())
    }
    pub fn remove_router(&mut self, hash: RouterHash) -> bool {
        self.store
            .remove_router(Hash32::from_bytes(*hash.as_bytes()))
    }
    pub fn router_count(&self) -> usize {
        self.store.resident()
    }
    pub fn lease_set_count(&mut self, wall: Timestamp) -> Result<usize, Error> {
        Ok(self.store.lease_set_count(wall)?)
    }
    pub fn clean_store(&mut self, wall: Timestamp) -> Result<usize, Error> {
        Ok(self.store.clean(wall)?)
    }

    pub(crate) fn data_dir(&self) -> &DataDir {
        self.router.data_dir()
    }

    pub(crate) fn data_dir_mut(&mut self) -> &mut DataDir {
        self.router.data_dir_mut()
    }

    /// Persist bounded local peer profiles as monotonic-relative ages.
    pub fn save_profiles(&mut self) -> Result<(), Error> {
        self.profiles
            .save(self.router.data_dir_mut())
            .map_err(Error::Profiles)
    }

    /// Restore revalidated peer profiles; a missing record keeps fresh state.
    pub fn restore_profiles(&mut self, mono: Monotonic) -> Result<(), Error> {
        match Profiles::restore(self.router.data_dir(), PROFILE_CAPACITY, mono) {
            Ok(profiles) => {
                self.profiles = profiles;
                Ok(())
            }
            Err(ghosts_i2p_netdb::profiles::Error::Storage(StorageError::Io(
                std::io::ErrorKind::NotFound,
            ))) => Ok(()),
            Err(error) => Err(Error::Profiles(error)),
        }
    }

    /// Write a bounded private auxiliary record in the router's exclusive store.
    pub fn save_private_record(
        &mut self,
        name: &str,
        kind: u16,
        bytes: &[u8],
        max: usize,
    ) -> Result<(), Error> {
        let key = RecordKey::new(name)
            .map_err(|_| Error::Store(StoreError::Storage(StorageError::InvalidPath)))?;
        self.router
            .data_dir_mut()
            .write_record(&key, kind, bytes, max)
            .map_err(|error| Error::Store(StoreError::Storage(error)))
    }

    /// Load a private auxiliary record; missing records return `None`.
    pub fn load_private_record(
        &self,
        name: &str,
        kind: u16,
        max: usize,
    ) -> Result<Option<Vec<u8>>, Error> {
        let key = RecordKey::new(name)
            .map_err(|_| Error::Store(StoreError::Storage(StorageError::InvalidPath)))?;
        match self.router.data_dir().read_record(&key, kind, max) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(StorageError::Io(std::io::ErrorKind::NotFound)) => Ok(None),
            Err(error) => Err(Error::Store(StoreError::Storage(error))),
        }
    }

    /// Persist public RouterInfo cache only (single bounded atomic M05 record).
    pub fn save_cache(&mut self, wall: Timestamp) -> Result<(), Error> {
        self.store
            .save_routers(self.router.data_dir_mut(), wall)
            .map_err(Error::Store)
    }

    /// Restore a revalidated RouterInfo cache; a missing cache is zero entries.
    pub fn restore_cache(&mut self, wall: Timestamp) -> Result<usize, Error> {
        match Store::restore_routers_with_reserved_policy(
            self.router.data_dir(),
            self.network,
            NETDB_CAPACITY,
            Self::store_budget()?,
            wall,
            self.reservedrange,
        ) {
            Ok(store) => {
                let count = store.resident();
                self.store = store;
                Ok(count)
            }
            Err(StoreError::Storage(StorageError::Io(std::io::ErrorKind::NotFound))) => Ok(0),
            Err(error) => Err(Error::Store(error)),
        }
    }

    pub fn admit_lease_set(&mut self, bytes: &[u8], wall: Timestamp) -> Result<Change, Error> {
        let set = LeaseSet::parse(STANDARD, bytes)
            .map_err(|_| Error::Store(StoreError::InvalidLeaseSet))?;
        let hash = Hash32::from_bytes(*set.identity().ident_hash().as_bytes());
        Ok(self.store.admit(Key::LeaseSet(hash), bytes, wall)?)
    }

    pub fn get_lease_set(
        &mut self,
        hash: Hash32,
        wall: Timestamp,
    ) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .store
            .get(Key::LeaseSet(hash), wall)?
            .map(|bytes| bytes.to_vec()))
    }

    pub fn get_router(
        &mut self,
        hash: RouterHash,
        wall: Timestamp,
    ) -> Result<Option<Vec<u8>>, Error> {
        Ok(self
            .store
            .get(Key::Router(Hash32::from_bytes(*hash.as_bytes())), wall)?
            .map(|b| b.to_vec()))
    }
    pub fn start_lookup(&mut self, key: Key, mono: Monotonic) -> Result<Ticket, Error> {
        self.start_lookup_with_seeds(key, &[], mono)
    }
    pub fn start_lookup_with_seeds(
        &mut self,
        key: Key,
        seeds: &[RouterHash],
        mono: Monotonic,
    ) -> Result<Ticket, Error> {
        if mono < self.mono {
            return Err(Error::Transport(ManagerError::Clock));
        }
        self.mono = mono;
        self.requests
            .start(key, seeds, mono)
            .map_err(|_| Error::Policy)
    }
    pub fn complete_lookup(
        &mut self,
        ticket: Ticket,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<bool, Error> {
        if mono < self.mono {
            return Err(Error::Transport(ManagerError::Clock));
        }
        self.mono = mono;
        self.requests
            .complete(ticket, &mut self.store, wall, mono)
            .map_err(|_| Error::Policy)
    }
    pub fn reserve_session(
        &mut self,
        peer: RouterHash,
        mode: Mode,
        mono: Monotonic,
    ) -> Result<Handle, Error> {
        if mono < self.mono {
            return Err(Error::Transport(ManagerError::Clock));
        }
        self.mono = mono;
        Ok(self.transport.reserve(peer, mode, mono)?)
    }
    pub fn establish_session(
        &mut self,
        handle: Handle,
        authenticated: RouterHash,
        mono: Monotonic,
    ) -> Result<(), Error> {
        if mono < self.mono {
            return Err(Error::Transport(ManagerError::Clock));
        }
        self.mono = mono;
        Ok(self.transport.established(handle, authenticated, mono)?)
    }
    pub fn enqueue(
        &mut self,
        handle: Handle,
        message: &ghosts_i2p_protocol::i2np::Message<'_>,
        wall: Timestamp,
    ) -> Result<(), Error> {
        Ok(self.transport.enqueue(handle, message, wall)?)
    }
    pub fn next_frame(
        &mut self,
        mono: Monotonic,
        wall: Timestamp,
    ) -> Result<Option<(Handle, ghosts_i2p_transport::manager::Frame)>, Error> {
        if mono < self.mono {
            return Err(Error::Transport(ManagerError::Clock));
        }
        self.mono = mono;
        Ok(self.transport.next_frame(mono, wall)?)
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    /// Apply a live bandwidth limit in KiB/s to the transport supervisor.
    pub fn set_bandwidth_limit(&mut self, kbps: u64, mono: Monotonic) -> Result<(), Error> {
        let bytes = kbps.saturating_mul(1024).clamp(1024, 64 * 1024 * 1024);
        self.transport
            .set_global_rate(bytes, mono)
            .map_err(Error::Transport)?;
        self.policy.global_bytes_per_second = bytes;
        self.policy.peer_bytes_per_second = (bytes / 8).clamp(1024, 16 * 1024 * 1024);
        self.mono = mono;
        Ok(())
    }
    pub fn shutdown(mut self) {
        self.transport.shutdown();
        self.router.shutdown();
    }
}
