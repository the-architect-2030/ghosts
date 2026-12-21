//! Bounded TCP tunnel forwarder configuration, ACL and connection lifecycle
//! (offline engine). Socket adapters plug into the injected connection step.
use ghosts_i2p_core::{
    time::{Monotonic, TimeError},
    wire::DestinationHash,
};
use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

pub const MAX_FORWARDS: usize = 128;
pub const MAX_CONNECTIONS: usize = 1024;
pub const MAX_PER_FORWARD: usize = 64;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Duplicate,
    Capacity,
    Quota,
    Forbidden,
    Unknown,
    Closed,
    Time(TimeError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tcp tunnel: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<TimeError> for Error {
    fn from(e: TimeError) -> Self {
        Self::Time(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Client forwarder: remote I2P destination and port.
    Destination { hash: DestinationHash, port: u16 },
    /// Server forwarder: local TCP target.
    Local(SocketAddr),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardConfig {
    pub name: String,
    pub listen: SocketAddr,
    pub target: Target,
    pub max_connections: usize,
    pub allowed_peers: Option<Vec<DestinationHash>>,
}
impl ForwardConfig {
    fn validate(&self) -> Result<(), Error> {
        if self.name.is_empty()
            || self.name.len() > 64
            || self.listen.port() == 0
            || !(1..=MAX_PER_FORWARD).contains(&self.max_connections)
        {
            return Err(Error::Invalid);
        }
        match &self.target {
            Target::Destination { hash, port } => {
                if port == &0 || hash.as_bytes() == &[0; 32] {
                    return Err(Error::Invalid);
                }
            }
            Target::Local(addr) => {
                if addr.port() == 0 {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(())
    }
}

pub struct Connection {
    pub id: u32,
    pub forward: u16,
    pub peer: Option<DestinationHash>,
    pub seen: Monotonic,
}
pub struct TcpForwarder {
    forwards: BTreeMap<u16, ForwardConfig>,
    next_id: u16,
    connections: BTreeMap<u32, Connection>,
    next_connection: u32,
    max_connections: usize,
    clock: Monotonic,
    closed: bool,
}
impl TcpForwarder {
    pub fn new(max_connections: usize) -> Result<Self, Error> {
        if !(1..=MAX_CONNECTIONS).contains(&max_connections) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            forwards: BTreeMap::new(),
            next_id: 1,
            connections: BTreeMap::new(),
            next_connection: 1,
            max_connections,
            clock: Monotonic::from_micros(0),
            closed: false,
        })
    }
    pub fn register(&mut self, config: ForwardConfig) -> Result<u16, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        config.validate()?;
        if self.forwards.len() >= MAX_FORWARDS {
            return Err(Error::Capacity);
        }
        if self
            .forwards
            .values()
            .any(|c| c.name == config.name || c.listen == config.listen)
        {
            return Err(Error::Duplicate);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Error::Capacity)?;
        self.forwards.insert(id, config);
        Ok(id)
    }
    pub fn remove(&mut self, id: u16) -> bool {
        if self.forwards.remove(&id).is_some() {
            self.connections.retain(|_, c| c.forward != id);
            true
        } else {
            false
        }
    }
    pub fn forward(&self, id: u16) -> Option<&ForwardConfig> {
        self.forwards.get(&id)
    }
    pub fn open(
        &mut self,
        forward: u16,
        peer: Option<DestinationHash>,
        now: Monotonic,
    ) -> Result<u32, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.clock {
            return Err(Error::Time(TimeError::ClockRegression));
        }
        self.clock = now;
        if self.expire(now) > 0 {
            // expiry complete before admission
        }
        let config = self.forwards.get(&forward).ok_or(Error::Unknown)?;
        if let Some(allowed) = &config.allowed_peers {
            let Some(peer) = peer else {
                return Err(Error::Forbidden);
            };
            if !allowed.contains(&peer) {
                return Err(Error::Forbidden);
            }
        }
        if self.connections.len() >= self.max_connections
            || self
                .connections
                .values()
                .filter(|c| c.forward == forward)
                .count()
                >= config.max_connections
        {
            return Err(Error::Quota);
        }
        let id = self.next_connection;
        self.next_connection = self.next_connection.checked_add(1).ok_or(Error::Capacity)?;
        self.connections.insert(
            id,
            Connection {
                id,
                forward,
                peer,
                seen: now,
            },
        );
        Ok(id)
    }
    pub fn touch(&mut self, id: u32, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time(TimeError::ClockRegression));
        }
        self.clock = now;
        let c = self.connections.get_mut(&id).ok_or(Error::Unknown)?;
        c.seen = now;
        Ok(())
    }
    pub fn close(&mut self, id: u32) -> bool {
        self.connections.remove(&id).is_some()
    }
    pub fn expire(&mut self, now: Monotonic) -> usize {
        let before = self.connections.len();
        self.connections
            .retain(|_, c| now.elapsed_since(c.seen).is_ok_and(|d| d < IDLE_TIMEOUT));
        before - self.connections.len()
    }
    pub fn connections(&self) -> usize {
        self.connections.len()
    }
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.connections.clear();
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}
