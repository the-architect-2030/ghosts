//! SSU2 NAT/relay/reachability policy engine (offline).
//! Bounded relay tags, incoming tokens, peer-test correlation and reachability
//! state. No UDP sockets or external probes.
use ghosts_i2p_core::{
    time::{Deadline, Monotonic},
    wire::RouterHash,
};
use ghosts_i2p_crypto::modern::rng::random_array;
use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

pub const MAX_RELAY_TAGS: usize = 4096;
pub const MAX_TOKENS: usize = 4096;
pub const MAX_PEER_TESTS: usize = 64;
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(9);
pub const PEER_TEST_TIMEOUT: Duration = Duration::from_secs(60);
pub const RELAY_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Capacity,
    InvalidTag,
    Expired,
    UnknownNonce,
    WrongPeer,
    WrongAddress,
    Unsupported,
    Time,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SSU2 reachability: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachStatus {
    Unknown,
    Firewalled,
    Reachable,
}

/// Bounded relay tag reservations (introducer side).
pub struct RelayTable {
    entries: BTreeMap<u32, Reservation>,
    clock: Monotonic,
}
struct Reservation {
    peer: RouterHash,
    endpoint: SocketAddr,
    expires: Deadline,
}
impl RelayTable {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            clock: Monotonic::from_micros(0),
        }
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        self.entries.retain(|_, r| !r.expires.expired(now));
        Ok(())
    }
    pub fn reserve(
        &mut self,
        peer: RouterHash,
        endpoint: SocketAddr,
        now: Monotonic,
    ) -> Result<u32, Error> {
        self.advance(now)?;
        if endpoint.port() == 0 || peer.as_bytes() == &[0; 32] {
            return Err(Error::WrongPeer);
        }
        if self.entries.len() >= MAX_RELAY_TAGS {
            return Err(Error::Capacity);
        }
        let expires = Deadline::after(now, RELAY_LIFETIME).map_err(|_| Error::Time)?;
        for _ in 0..8 {
            let bytes: [u8; 4] = random_array().map_err(|_| Error::Capacity)?;
            let tag = u32::from_be_bytes(bytes);
            if tag != 0 && !self.entries.contains_key(&tag) {
                self.entries.insert(
                    tag,
                    Reservation {
                        peer,
                        endpoint,
                        expires,
                    },
                );
                return Ok(tag);
            }
        }
        Err(Error::Capacity)
    }
    pub fn resolve(&mut self, tag: u32, now: Monotonic) -> Option<(RouterHash, SocketAddr)> {
        self.advance(now).ok()?;
        self.entries.get(&tag).map(|r| (r.peer, r.endpoint))
    }
    pub fn remove(&mut self, tag: u32) -> bool {
        self.entries.remove(&tag).is_some()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
impl Default for RelayTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded incoming Retry token cache with reference expiry window.
pub struct TokenTable {
    entries: BTreeMap<[u8; 8], TokenEntry>,
    clock: Monotonic,
}
struct TokenEntry {
    endpoint: SocketAddr,
    expires: Deadline,
    uses: u16,
}
impl TokenTable {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            clock: Monotonic::from_micros(0),
        }
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        self.entries.retain(|_, e| !e.expires.expired(now));
        Ok(())
    }
    pub fn issue(&mut self, endpoint: SocketAddr, now: Monotonic) -> Result<[u8; 8], Error> {
        self.advance(now)?;
        if endpoint.port() == 0 {
            return Err(Error::WrongAddress);
        }
        if self.entries.len() >= MAX_TOKENS {
            return Err(Error::Capacity);
        }
        let expires = Deadline::after(now, TOKEN_LIFETIME).map_err(|_| Error::Time)?;
        for _ in 0..8 {
            let token: [u8; 8] = random_array().map_err(|_| Error::Capacity)?;
            if token != [0; 8] && !self.entries.contains_key(&token) {
                self.entries.insert(
                    token,
                    TokenEntry {
                        endpoint,
                        expires,
                        uses: 0,
                    },
                );
                return Ok(token);
            }
        }
        Err(Error::Capacity)
    }
    /// Return a live token for `endpoint`, issuing one if absent, expired or
    /// exhausted. Does not count a use until [`Self::accept`] succeeds.
    pub fn token_for(&mut self, endpoint: SocketAddr, now: Monotonic) -> Result<[u8; 8], Error> {
        self.advance(now)?;
        if endpoint.port() == 0 {
            return Err(Error::WrongAddress);
        }
        if let Some((&token, _)) = self
            .entries
            .iter()
            .find(|(_, entry)| entry.endpoint == endpoint && entry.uses < 8)
        {
            return Ok(token);
        }
        self.issue(endpoint, now)
    }

    /// Validate a token from `endpoint`, counting bounded uses.
    pub fn accept(
        &mut self,
        token: [u8; 8],
        endpoint: SocketAddr,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.advance(now)?;
        if token == [0; 8] {
            return Err(Error::InvalidTag);
        }
        let entry = self.entries.get_mut(&token).ok_or(Error::InvalidTag)?;
        if entry.endpoint != endpoint {
            return Err(Error::WrongAddress);
        }
        if entry.uses >= 8 {
            return Err(Error::Capacity);
        }
        entry.uses += 1;
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
impl Default for TokenTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Peer-test correlation: nonces are single use, bound to expected peer and
/// address, and bounded in count/lifetime.
pub struct PeerTests {
    pending: BTreeMap<u32, PendingTest>,
    clock: Monotonic,
}
struct PendingTest {
    expected: RouterHash,
    endpoint: SocketAddr,
    expires: Deadline,
    message: u8,
}
impl PeerTests {
    pub fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            clock: Monotonic::from_micros(0),
        }
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        self.pending.retain(|_, p| !p.expires.expired(now));
        Ok(())
    }
    pub fn begin(
        &mut self,
        expected: RouterHash,
        endpoint: SocketAddr,
        message: u8,
        now: Monotonic,
    ) -> Result<u32, Error> {
        self.advance(now)?;
        if expected.as_bytes() == &[0; 32] || endpoint.port() == 0 || message > 4 {
            return Err(Error::Unsupported);
        }
        if self.pending.len() >= MAX_PEER_TESTS {
            return Err(Error::Capacity);
        }
        let expires = Deadline::after(now, PEER_TEST_TIMEOUT).map_err(|_| Error::Time)?;
        for _ in 0..8 {
            let bytes: [u8; 4] = random_array().map_err(|_| Error::Capacity)?;
            let nonce = u32::from_be_bytes(bytes);
            if nonce != 0 && !self.pending.contains_key(&nonce) {
                self.pending.insert(
                    nonce,
                    PendingTest {
                        expected,
                        endpoint,
                        expires,
                        message,
                    },
                );
                return Ok(nonce);
            }
        }
        Err(Error::Capacity)
    }
    /// Reply must match nonce, expected peer and address; consumes the nonce.
    pub fn answer(
        &mut self,
        nonce: u32,
        from_peer: RouterHash,
        from_addr: SocketAddr,
        message: u8,
        now: Monotonic,
    ) -> Result<u8, Error> {
        self.advance(now)?;
        let pending = self.pending.get(&nonce).ok_or(Error::UnknownNonce)?;
        if pending.expected != from_peer {
            return Err(Error::WrongPeer);
        }
        if pending.endpoint.ip() != from_addr.ip() && pending.endpoint != from_addr {
            return Err(Error::WrongAddress);
        }
        if message != pending.message.wrapping_add(1) {
            return Err(Error::Unsupported);
        }
        let msg = pending.message;
        self.pending.remove(&nonce);
        Ok(msg)
    }
    pub fn expire(&mut self, now: Monotonic) -> usize {
        let before = self.pending.len();
        if self.advance(now).is_ok() {
            before - self.pending.len()
        } else {
            0
        }
    }
    pub fn len(&self) -> usize {
        self.pending.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}
impl Default for PeerTests {
    fn default() -> Self {
        Self::new()
    }
}

/// NAT reachability per address family, updated only by explicit peer-test
/// outcome or authenticated state change.
pub struct Reachability {
    v4: ReachStatus,
    v6: ReachStatus,
    last_test: Option<(bool, Monotonic)>,
    clock: Monotonic,
}
impl Reachability {
    pub fn new() -> Self {
        Self {
            v4: ReachStatus::Unknown,
            v6: ReachStatus::Unknown,
            last_test: None,
            clock: Monotonic::from_micros(0),
        }
    }
    pub fn status(&self, ipv6: bool) -> ReachStatus {
        if ipv6 { self.v6 } else { self.v4 }
    }
    /// Record an explicit peer-test result. Wrong/unknown outcomes never
    /// set Reachable; rejection marks the family Firewalled.
    pub fn record_test(&mut self, ipv6: bool, success: bool, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        self.last_test = Some((success, now));
        let status = if success {
            ReachStatus::Reachable
        } else {
            ReachStatus::Firewalled
        };
        if ipv6 {
            self.v6 = status;
        } else {
            self.v4 = status;
        }
        Ok(())
    }
    pub fn last_test(&self) -> Option<(bool, Monotonic)> {
        self.last_test
    }
    /// Out-of-session packets must be bounded; unauthenticated traffic can
    /// only be handled when small enough not to amplify.
    pub fn accept_unsolicited_len(len: usize, has_valid_token: bool) -> bool {
        if !(24..=1500).contains(&len) {
            return false;
        }
        has_valid_token || len <= 64
    }
}
impl Default for Reachability {
    fn default() -> Self {
        Self::new()
    }
}
