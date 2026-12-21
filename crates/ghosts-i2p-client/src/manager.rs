//! Typed client service/destination/stream registry and teardown lifecycle.
//! No sockets or global singletons; services are explicitly owned by Manager.
use ghosts_i2p_core::wire::DestinationHash;

pub const MAX_SERVICES: usize = 64;
pub type ServiceId = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Destination,
    Stream,
    Listener,
    Sam,
    HttpProxy,
    SocksProxy,
    I2cp,
    Forward,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    Running,
    Failed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Capacity,
    DuplicateName,
    Unknown,
    InvalidName,
    Closed,
    AlreadyRunning,
    NotRunning,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "client manager: {self:?}")
    }
}
impl std::error::Error for Error {}

pub struct Service {
    id: ServiceId,
    name: String,
    kind: ServiceKind,
    destination: Option<DestinationHash>,
    state: ServiceState,
}
impl Service {
    pub fn id(&self) -> ServiceId {
        self.id
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> ServiceKind {
        self.kind
    }
    pub fn destination(&self) -> Option<DestinationHash> {
        self.destination
    }
    pub fn state(&self) -> ServiceState {
        self.state
    }
}

/// One lifecycle owner for embedded and daemon modes. Dropping it tears down
/// every running service; callers hold no callbacks across teardown.
pub struct Manager {
    services: Vec<Service>,
    next_id: ServiceId,
    closed: bool,
}
impl Manager {
    pub fn new() -> Self {
        Self {
            services: Vec::new(),
            next_id: 1,
            closed: false,
        }
    }
    pub fn register(
        &mut self,
        name: &str,
        kind: ServiceKind,
        destination: Option<DestinationHash>,
    ) -> Result<ServiceId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if name.is_empty() || name.len() > 128 || !name.is_ascii() {
            return Err(Error::InvalidName);
        }
        if self.services.len() >= MAX_SERVICES {
            return Err(Error::Capacity);
        }
        if self.services.iter().any(|s| s.name == name) {
            return Err(Error::DuplicateName);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Error::Capacity)?;
        self.services.push(Service {
            id,
            name: name.to_owned(),
            kind,
            destination,
            state: ServiceState::Stopped,
        });
        Ok(id)
    }
    pub fn start(&mut self, id: ServiceId) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let s = self
            .services
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(Error::Unknown)?;
        if s.state == ServiceState::Running {
            return Err(Error::AlreadyRunning);
        }
        s.state = ServiceState::Running;
        Ok(())
    }
    pub fn stop(&mut self, id: ServiceId) -> Result<(), Error> {
        let s = self
            .services
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(Error::Unknown)?;
        if s.state != ServiceState::Running {
            return Err(Error::NotRunning);
        }
        s.state = ServiceState::Stopped;
        Ok(())
    }
    pub fn fail(&mut self, id: ServiceId) -> Result<(), Error> {
        let s = self
            .services
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(Error::Unknown)?;
        s.state = ServiceState::Failed;
        Ok(())
    }
    pub fn service(&self, id: ServiceId) -> Option<&Service> {
        self.services.iter().find(|s| s.id == id)
    }
    pub fn services(&self) -> &[Service] {
        &self.services
    }
    pub fn running(&self) -> usize {
        self.services
            .iter()
            .filter(|s| s.state == ServiceState::Running)
            .count()
    }
    /// Stop all services and reject new registrations/starts. Idempotent.
    pub fn shutdown(&mut self) {
        self.closed = true;
        for s in &mut self.services {
            if s.state == ServiceState::Running {
                s.state = ServiceState::Stopped;
            }
        }
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}
impl Default for Manager {
    fn default() -> Self {
        Self::new()
    }
}
impl Drop for Manager {
    fn drop(&mut self) {
        self.shutdown();
    }
}
