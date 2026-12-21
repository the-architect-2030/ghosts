//! Offline local router identity lifecycle. The caller supplies an exclusively
//! locked private root, network configuration and clock. No path discovery.
use ghosts_i2p_core::{
    config::{Bandwidth, RouterConfig},
    storage::{DataDir, RecordKey, StorageError},
    time::Timestamp,
    wire::RouterHash,
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys, PrivateKeysError},
    router_info::{self, BuildAddress, Options, RouterInfo},
};
use std::time::Duration;
use zeroize::Zeroizing;

const KIND: u16 = 0x2001;
const NAME: &str = "router-state";
const PREFIX: usize = 1 + PrivateKeys::SERIALIZED_LEN;
const MAX_STATE: usize = PREFIX + router_info::MAX_RECORD_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Storage(StorageError),
    Keys(PrivateKeysError),
    InvalidNetwork,
    IdentityMismatch,
    InvalidRecord,
    ClockRegression,
    RecoveryRequired,
}
impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}
impl From<PrivateKeysError> for Error {
    fn from(e: PrivateKeysError) -> Self {
        Self::Keys(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "router context: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Owns the root lock until shutdown. The private state file contains both the
/// key record and its signed public descriptor; they change in one rename.
pub struct Router {
    dir: DataDir,
    network: u8,
    keys: PrivateKeys,
    published: Timestamp,
    descriptor: Vec<u8>,
    recovery_required: bool,
    check_reserved: bool,
    floodfill: bool,
    bandwidth: Bandwidth,
}
fn state_key() -> RecordKey {
    RecordKey::new(NAME).expect("constant record name")
}

impl Router {
    /// Explicit first boot only. Existing, corrupt or unreadable state is never
    /// replaced. Prefer a dedicated fresh data directory.
    pub fn initialize(dir: DataDir, config: &RouterConfig, now: Timestamp) -> Result<Self, Error> {
        if config.network_id == 0 {
            return Err(Error::InvalidNetwork);
        }
        match dir.read_record(&state_key(), KIND, MAX_STATE) {
            Err(StorageError::Io(std::io::ErrorKind::NotFound)) => (),
            Err(e) => return Err(e.into()),
            Ok(existing) => {
                drop(Zeroizing::new(existing));
                return Err(StorageError::AlreadyExists.into());
            }
        }
        let keys = PrivateKeys::generate(KeyRole::Router)?;
        let mut state = Self {
            dir,
            keys,
            network: config.network_id,
            published: now,
            descriptor: Vec::new(),
            recovery_required: false,
            check_reserved: config.reservedrange,
            floodfill: config.floodfill,
            bandwidth: config.bandwidth,
        };
        state.persist(now)?;
        Ok(state)
    }

    /// Reopen a complete snapshot. An old valid descriptor can be refreshed;
    /// future state, mismatched keys, wrong networks or invalid signatures fail.
    pub fn resume(dir: DataDir, config: &RouterConfig, now: Timestamp) -> Result<Self, Error> {
        let bytes = Self::read_state(&dir)?;
        if bytes.len() <= PREFIX {
            return Err(Error::InvalidRecord);
        }
        let network = bytes[0];
        if network == 0 || network != config.network_id {
            return Err(Error::InvalidNetwork);
        }
        let keys = PrivateKeys::from_bytes(KeyRole::Router, &bytes[1..PREFIX])?;
        let descriptor = &bytes[PREFIX..];
        let info = RouterInfo::parse(descriptor).map_err(|_| Error::InvalidRecord)?;
        if info.identity().ident_hash() != keys.identity().ident_hash() {
            return Err(Error::IdentityMismatch);
        }
        let published = info.published();
        if now < published {
            return Err(Error::ClockRegression);
        }
        info.verify_envelope(network, now, Duration::MAX, Duration::ZERO)
            .map_err(|_| Error::InvalidRecord)?;
        if !info.peers().is_empty() {
            return Err(Error::InvalidRecord);
        }
        for address in info.addresses() {
            address
                .check_with_reserved_policy(published, config.reservedrange)
                .map_err(|_| Error::InvalidRecord)?;
        }
        Ok(Self {
            dir,
            keys,
            network,
            published,
            descriptor: descriptor.to_vec(),
            recovery_required: false,
            check_reserved: config.reservedrange,
            floodfill: config.floodfill,
            bandwidth: config.bandwidth,
        })
    }

    fn read_state(dir: &DataDir) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(dir.read_record(
            &state_key(),
            KIND,
            MAX_STATE,
        )?))
    }

    /// A viewer projection deliberately excluding paths, hashes and key data.
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        Ok(Snapshot {
            network: self.network,
            bytes: self.descriptor()?.len(),
            published: self.published,
        })
    }

    pub fn identity(&self) -> RouterHash {
        RouterHash::from_bytes(*self.keys.identity().ident_hash().as_bytes())
    }

    pub fn descriptor(&self) -> Result<&[u8], Error> {
        if self.recovery_required {
            return Err(Error::RecoveryRequired);
        }
        Ok(&self.descriptor)
    }

    /// Borrow the router's X25519 transport/encryption private key.
    pub fn encryption_key(&self) -> &X25519Private {
        self.keys.encryption_key()
    }

    /// Whether remote/address validation applies the configured reserved-range
    /// policy (false permits private/loopback endpoints in controlled networks).
    pub fn check_reserved(&self) -> bool {
        self.check_reserved
    }
    /// Bandwidth capability letter compatible with i2pd's `SetBandwidth` /
    /// `UpdateCapsProperty` mapping. Client tunnel pools prefer high-bandwidth
    /// routers (O/P/X), so omitting this class excludes a router from most
    /// network transit selection.
    fn bandwidth_cap(&self) -> char {
        let cap = match self.bandwidth {
            Bandwidth::Unlimited => 'X',
            Bandwidth::Limited(kbps) if kbps > 2_048 => 'X',
            Bandwidth::Limited(kbps) if kbps > 256 => 'P',
            Bandwidth::Limited(kbps) if kbps > 128 => 'O',
            Bandwidth::Limited(kbps) if kbps > 64 => 'N',
            Bandwidth::Limited(kbps) if kbps > 48 => 'M',
            Bandwidth::Limited(kbps) if kbps > 12 => 'L',
            Bandwidth::Limited(_) => 'K',
        };
        // i2pd advertises floodfills with at least the high-bandwidth class.
        if self.floodfill && !matches!(cap, 'X' | 'P') {
            'O'
        } else {
            cap
        }
    }
    fn router_caps(&self, unreachable: bool) -> String {
        let mut caps = String::with_capacity(4);
        caps.push(self.bandwidth_cap());
        if self.floodfill {
            caps.push('f');
        }
        caps.push(if unreachable { 'U' } else { 'R' });
        caps
    }
    fn addresses_unreachable(addresses: &[BuildAddress<'_>]) -> bool {
        !addresses.iter().any(BuildAddress::has_published_endpoint)
    }
    /// Sign protocol block data with the router identity key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.keys.sign(message)
    }

    pub(crate) fn data_dir(&self) -> &DataDir {
        &self.dir
    }
    pub(crate) fn data_dir_mut(&mut self) -> &mut DataDir {
        &mut self.dir
    }

    /// Refresh never backdates or overwrites an equally fresh snapshot.
    pub fn refresh(&mut self, now: Timestamp) -> Result<bool, Error> {
        if self.recovery_required {
            return Err(Error::RecoveryRequired);
        }
        if now < self.published {
            return Err(Error::ClockRegression);
        }
        if now == self.published {
            return Ok(false);
        }
        // Preserve published addresses/properties instead of replacing the
        // record with an unpublished one. Rebuild with a fresh timestamp.
        let info = RouterInfo::parse(&self.descriptor).map_err(|_| Error::InvalidRecord)?;
        let addresses: Vec<BuildAddress<'_>> = info
            .addresses()
            .iter()
            .map(|address| BuildAddress {
                cost: address.cost,
                expires: address.expires,
                transport: match address.transport {
                    router_info::Transport::Ntcp2 => "NTCP2",
                    router_info::Transport::Ssu2 => "SSU2",
                    router_info::Transport::Unknown(name) => name,
                },
                options: address.options.clone(),
            })
            .collect();
        let properties: Options<'_> = info
            .options()
            .iter()
            .filter(|(key, _)| **key != "netId" && **key != "caps")
            .map(|(key, value)| (*key, *value))
            .collect();
        let caps = self.router_caps(Self::addresses_unreachable(&addresses));
        let descriptor = router_info::build_router_info_with_caps(
            &self.keys,
            now,
            self.network,
            &properties,
            &addresses,
            self.check_reserved,
            &caps,
        )
        .map_err(|_| Error::InvalidRecord)?;
        self.commit(descriptor, now)?;
        Ok(true)
    }

    /// Ensure the signed RouterInfo capability string matches the current
    /// floodfill, reachability and bandwidth class. Returns true when a
    /// refreshed descriptor was persisted.
    pub fn ensure_caps(&mut self, now: Timestamp) -> Result<bool, Error> {
        if self.recovery_required {
            return Err(Error::RecoveryRequired);
        }
        let info = RouterInfo::parse(&self.descriptor).map_err(|_| Error::InvalidRecord)?;
        let addresses: Vec<BuildAddress<'_>> = info
            .addresses()
            .iter()
            .map(|address| BuildAddress {
                cost: address.cost,
                expires: address.expires,
                transport: match address.transport {
                    router_info::Transport::Ntcp2 => "NTCP2",
                    router_info::Transport::Ssu2 => "SSU2",
                    router_info::Transport::Unknown(name) => name,
                },
                options: address.options.clone(),
            })
            .collect();
        let caps = self.router_caps(Self::addresses_unreachable(&addresses));
        if info.capabilities() == Some(caps.as_str()) {
            return Ok(false);
        }
        let properties: Options<'_> = info
            .options()
            .iter()
            .filter(|(key, _)| **key != "netId" && **key != "caps")
            .map(|(key, value)| (*key, *value))
            .collect();
        let timestamp = if now > self.published {
            now
        } else {
            Timestamp::from_millis(
                self.published
                    .millis()
                    .checked_add(1)
                    .ok_or(Error::ClockRegression)?,
            )
        };
        let descriptor = router_info::build_router_info_with_caps(
            &self.keys,
            timestamp,
            self.network,
            &properties,
            &addresses,
            self.check_reserved,
            &caps,
        )
        .map_err(|_| Error::InvalidRecord)?;
        self.commit(descriptor, timestamp)?;
        Ok(true)
    }

    /// Update the configured bandwidth class and refresh the signed RouterInfo
    /// capabilities when the class letter changes. Returns true when the
    /// descriptor was rewritten.
    pub fn set_bandwidth(&mut self, bandwidth: Bandwidth, now: Timestamp) -> Result<bool, Error> {
        if self.bandwidth == bandwidth {
            return Ok(false);
        }
        let previous = std::mem::replace(&mut self.bandwidth, bandwidth);
        match self.ensure_caps(now) {
            Ok(changed) => Ok(changed),
            Err(error) => {
                self.bandwidth = previous;
                Err(error)
            }
        }
    }

    /// Ensure the signed RouterInfo carries exactly the configured family
    /// claim (`family` and `family.sig`) or removes stale family properties.
    /// Returns true when a refreshed descriptor was persisted.
    pub fn ensure_family_claim(
        &mut self,
        family: Option<&str>,
        signature: Option<&str>,
        now: Timestamp,
    ) -> Result<bool, Error> {
        if self.recovery_required {
            return Err(Error::RecoveryRequired);
        }
        if family.is_some() != signature.is_some() {
            return Err(Error::InvalidRecord);
        }
        let info = RouterInfo::parse(&self.descriptor).map_err(|_| Error::InvalidRecord)?;
        if info.family() == family && info.family_signature() == signature {
            return Ok(false);
        }
        let addresses: Vec<BuildAddress<'_>> = info
            .addresses()
            .iter()
            .map(|address| BuildAddress {
                cost: address.cost,
                expires: address.expires,
                transport: match address.transport {
                    router_info::Transport::Ntcp2 => "NTCP2",
                    router_info::Transport::Ssu2 => "SSU2",
                    router_info::Transport::Unknown(name) => name,
                },
                options: address.options.clone(),
            })
            .collect();
        let mut properties: Options<'_> = info
            .options()
            .iter()
            .filter(|(key, _)| !matches!(**key, "netId" | "caps" | "family" | "family.sig"))
            .map(|(key, value)| (*key, *value))
            .collect();
        if let (Some(family), Some(signature)) = (family, signature) {
            properties.insert("family", family);
            properties.insert("family.sig", signature);
        }
        let timestamp = if now > self.published {
            now
        } else {
            Timestamp::from_millis(
                self.published
                    .millis()
                    .checked_add(1)
                    .ok_or(Error::ClockRegression)?,
            )
        };
        let caps = self.router_caps(Self::addresses_unreachable(&addresses));
        let descriptor = router_info::build_router_info_with_caps(
            &self.keys,
            timestamp,
            self.network,
            &properties,
            &addresses,
            self.check_reserved,
            &caps,
        )
        .map_err(|_| Error::InvalidRecord)?;
        self.commit(descriptor, timestamp)?;
        Ok(true)
    }

    /// Replace the signed descriptor with explicit addresses and properties.
    /// Returns `false` for an identical descriptor; a changed record requires a
    /// strictly newer publication timestamp and is persisted atomically.
    pub fn update(
        &mut self,
        addresses: &[BuildAddress<'_>],
        properties: &Options<'_>,
        now: Timestamp,
    ) -> Result<bool, Error> {
        if self.recovery_required {
            return Err(Error::RecoveryRequired);
        }
        if now < self.published {
            return Err(Error::ClockRegression);
        }
        let caps = self.router_caps(Self::addresses_unreachable(addresses));
        let descriptor = router_info::build_router_info_with_caps(
            &self.keys,
            now,
            self.network,
            properties,
            addresses,
            self.check_reserved,
            &caps,
        )
        .map_err(|_| Error::InvalidRecord)?;
        if descriptor == self.descriptor {
            return Ok(false);
        }
        if now == self.published {
            return Err(Error::ClockRegression);
        }
        self.commit(descriptor, now)?;
        Ok(true)
    }

    fn persist(&mut self, now: Timestamp) -> Result<(), Error> {
        let caps = self.router_caps(true);
        let descriptor = router_info::build_router_info_with_caps(
            &self.keys,
            now,
            self.network,
            &Options::new(),
            &[],
            self.check_reserved,
            &caps,
        )
        .map_err(|_| Error::InvalidRecord)?;
        self.commit(descriptor, now)
    }

    fn commit(&mut self, descriptor: Vec<u8>, now: Timestamp) -> Result<(), Error> {
        let mut bytes = Zeroizing::new(vec![0; PREFIX + descriptor.len()]);
        bytes[0] = self.network;
        self.keys.write_secret(
            (&mut bytes[1..PREFIX])
                .try_into()
                .expect("fixed key record"),
        );
        bytes[PREFIX..].copy_from_slice(&descriptor);
        if let Err(e) = self.dir.write_record(&state_key(), KIND, &bytes, MAX_STATE) {
            if e == StorageError::DurabilityUnknown {
                self.recovery_required = true;
            }
            return Err(e.into());
        }
        // Keep the lock through readback. A reported-success write whose
        // bytes cannot be confirmed must not allow subsequent overwrites.
        self.recovery_required = true;
        if Self::read_state(&self.dir)?.as_slice() != bytes.as_slice() {
            return Err(Error::RecoveryRequired);
        }
        self.recovery_required = false;
        self.published = now;
        self.descriptor = descriptor;
        Ok(())
    }

    /// No deferred writes: successful refreshes were committed synchronously.
    pub fn shutdown(self) {
        drop(self);
    }
}

pub struct Snapshot {
    pub network: u8,
    pub bytes: usize,
    pub published: Timestamp,
}
