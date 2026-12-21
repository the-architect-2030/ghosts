//! Bounded UDP tunnel listener/flow table and reply routing (offline engine).
use ghosts_i2p_core::{
    time::{Monotonic, TimeError},
    wire::DestinationHash,
};
use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

pub const MAX_FLOWS: usize = 1024;
pub const MAX_PER_CLIENT: usize = 4;
pub const MAX_DATAGRAM: usize = 32768;
pub const FLOW_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Duplicate,
    Capacity,
    Quota,
    TooLarge,
    Unknown,
    Closed,
    Time(TimeError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "udp tunnel: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<TimeError> for Error {
    fn from(e: TimeError) -> Self {
        Self::Time(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub local: SocketAddr,
    pub target: DestinationHash,
    pub target_port: u16,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub destination: DestinationHash,
    pub from_port: u16,
    pub to_port: u16,
    pub payload: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    pub client: SocketAddr,
    pub payload: Vec<u8>,
}
struct Flow {
    listener: u16,
    client: SocketAddr,
    remote: DestinationHash,
    remote_port: u16,
    seen: Monotonic,
}
pub struct UdpForwarder {
    listeners: BTreeMap<u16, Listener>,
    next_listener: u16,
    flows: BTreeMap<(u16, SocketAddr), Flow>,
    clock: Monotonic,
    closed: bool,
}
impl UdpForwarder {
    pub fn new() -> Self {
        Self {
            listeners: BTreeMap::new(),
            next_listener: 1,
            flows: BTreeMap::new(),
            clock: Monotonic::from_micros(0),
            closed: false,
        }
    }
    pub fn add_listener(&mut self, listener: Listener) -> Result<u16, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if listener.local.port() == 0
            || listener.target_port == 0
            || listener.target.as_bytes() == &[0; 32]
        {
            return Err(Error::Invalid);
        }
        if self.listeners.len() >= 128 || self.listeners.values().any(|l| l.local == listener.local)
        {
            return Err(if self.listeners.len() >= 128 {
                Error::Capacity
            } else {
                Error::Duplicate
            });
        }
        let id = self.next_listener;
        self.next_listener = self.next_listener.checked_add(1).ok_or(Error::Capacity)?;
        self.listeners.insert(id, listener);
        Ok(id)
    }
    pub fn listener(&self, id: u16) -> Option<&Listener> {
        self.listeners.get(&id)
    }
    pub fn remove_listener(&mut self, id: u16) -> bool {
        if self.listeners.remove(&id).is_some() {
            self.flows.retain(|_, f| f.listener != id);
            true
        } else {
            false
        }
    }
    /// Local UDP datagram -> bounded I2P datagram flow. `from_port` is the
    /// listener's local port; `client` is the local source endpoint.
    pub fn send(
        &mut self,
        listener: u16,
        client: SocketAddr,
        payload: &[u8],
        now: Monotonic,
    ) -> Result<Outgoing, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.clock {
            return Err(Error::Time(TimeError::ClockRegression));
        }
        if payload.is_empty() || payload.len() > MAX_DATAGRAM {
            return Err(Error::TooLarge);
        }
        self.clock = now;
        self.expire(now);
        let l = self.listeners.get(&listener).ok_or(Error::Unknown)?;
        let key = (listener, client);
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= MAX_FLOWS {
                return Err(Error::Capacity);
            }
            if self
                .flows
                .values()
                .filter(|f| f.listener == listener && f.client == client)
                .count()
                >= MAX_PER_CLIENT
            {
                return Err(Error::Quota);
            }
            self.flows.insert(
                key,
                Flow {
                    listener,
                    client,
                    remote: l.target,
                    remote_port: l.target_port,
                    seen: now,
                },
            );
        } else if let Some(flow) = self.flows.get_mut(&key) {
            flow.seen = now;
        }
        let l = self.listeners.get(&listener).ok_or(Error::Unknown)?;
        Ok(Outgoing {
            destination: l.target,
            from_port: l.local.port(),
            to_port: l.target_port,
            payload: payload.to_vec(),
        })
    }
    /// Authenticated incoming datagram -> local client endpoint, only for an
    /// existing live flow to that listener/remote.
    pub fn receive(
        &mut self,
        peer: &DestinationHash,
        to_port: u16,
        payload: &[u8],
        now: Monotonic,
    ) -> Result<Option<Incoming>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.clock {
            return Err(Error::Time(TimeError::ClockRegression));
        }
        if payload.len() > MAX_DATAGRAM {
            return Err(Error::TooLarge);
        }
        self.clock = now;
        self.expire(now);
        for flow in self.flows.values_mut() {
            if let Some(listener) = self.listeners.get(&flow.listener)
                && listener.local.port() == to_port
                && flow.remote == *peer
                && flow.remote_port == listener.target_port
            {
                flow.seen = now;
                return Ok(Some(Incoming {
                    client: flow.client,
                    payload: payload.to_vec(),
                }));
            }
        }
        Ok(None)
    }
    pub fn expire(&mut self, now: Monotonic) -> usize {
        let before = self.flows.len();
        self.flows
            .retain(|_, f| now.elapsed_since(f.seen).is_ok_and(|d| d < FLOW_IDLE));
        before - self.flows.len()
    }
    pub fn flows(&self) -> usize {
        self.flows.len()
    }
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.flows.clear();
        self.listeners.clear();
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}
impl Default for UdpForwarder {
    fn default() -> Self {
        Self::new()
    }
}
