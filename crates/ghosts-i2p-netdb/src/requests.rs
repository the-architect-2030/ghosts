//! Explicit offline lookup state machine. No sockets, hidden timers or callbacks.
use crate::store::Key;
use ghosts_i2p_core::{
    time::{Deadline, Monotonic},
    wire::{RouterHash, TunnelId},
};
use ghosts_i2p_protocol::i2np::{Lookup, LookupKind, SearchReply};
use std::{
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

pub const MAX_ATTEMPTS: usize = 5;
pub const MAX_CANDIDATES: usize = 16;
const TIMEOUT: Duration = Duration::from_millis(9500);
const WAIT: Duration = Duration::from_millis(1200);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Closed,
    Clock,
    Unknown,
    WrongReply,
    Limit,
    StaleAttempt,
    InvalidRoute,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lookup: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Local correlation, never serialized. Generation distinguishes restarted
/// lookups of the same key, even if the initial peer is reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    key: Key,
    generation: u64,
}
impl Ticket {
    pub fn key(self) -> Key {
        self.key
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    ticket: Ticket,
    peer: RouterHash,
    number: u8,
}
impl Attempt {
    pub fn ticket(self) -> Ticket {
        self.ticket
    }
    pub fn peer(self) -> RouterHash {
        self.peer
    }
    pub fn number(self) -> u8 {
        self.number
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Send(Attempt),
    Waiting,
    Exhausted,
    TimedOut,
}

struct Pending {
    ticket: Ticket,
    deadline: Deadline,
    queue: VecDeque<RouterHash>,
    tried: Vec<RouterHash>,
    issued: bool,
    flight: Option<(Attempt, Deadline)>,
}
impl Pending {
    fn enqueue(&mut self, peer: RouterHash) {
        if self.queue.len() < MAX_CANDIDATES
            && !self.queue.contains(&peer)
            && !self.tried.contains(&peer)
        {
            self.queue.push_back(peer);
        }
    }
    /// Closer floodfills learned from a search reply jump ahead of stale
    /// initial seeds; the queue remains bounded.
    fn enqueue_front(&mut self, peer: RouterHash) {
        if !self.queue.contains(&peer) && !self.tried.contains(&peer) {
            self.queue.push_front(peer);
            while self.queue.len() > MAX_CANDIDATES {
                self.queue.pop_back();
            }
        }
    }
}

pub struct Requests {
    local: RouterHash,
    clock: Monotonic,
    capacity: usize,
    next: u64,
    pending: BTreeMap<Key, Pending>,
    closed: bool,
}
impl Requests {
    pub fn new(local: RouterHash, capacity: usize) -> Result<Self, Error> {
        if !(1..=1024).contains(&capacity) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            local,
            clock: Monotonic::from_micros(0),
            capacity,
            next: 0,
            pending: BTreeMap::new(),
            closed: false,
        })
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.clock {
            return Err(Error::Clock);
        }
        self.clock = now;
        Ok(())
    }
    fn get(&mut self, ticket: Ticket) -> Result<&mut Pending, Error> {
        self.pending
            .get_mut(&ticket.key)
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::Unknown)
    }
    /// Repeated callers share one ticket, without extending its lifetime.
    /// Seeds must come from validated local state; no untrusted lookup fallback.
    pub fn start(
        &mut self,
        key: Key,
        seeds: &[RouterHash],
        now: Monotonic,
    ) -> Result<Ticket, Error> {
        self.advance(now)?;
        if seeds.len() > MAX_CANDIDATES {
            return Err(Error::Limit);
        }
        if let Some(request) = self.pending.get(&key) {
            if !request.deadline.expired(now) {
                return Ok(request.ticket);
            }
            self.pending.remove(&key);
        }
        if self.pending.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        let deadline = Deadline::after(now, TIMEOUT).map_err(|_| Error::Clock)?;
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        let ticket = Ticket {
            key,
            generation: self.next,
        };
        let mut request = Pending {
            ticket,
            deadline,
            queue: VecDeque::new(),
            tried: Vec::new(),
            issued: false,
            flight: None,
        };
        for &peer in seeds {
            if self.allowed(peer) {
                request.enqueue(peer);
            }
        }
        self.pending.insert(key, request);
        Ok(ticket)
    }
    fn allowed(&self, peer: RouterHash) -> bool {
        peer != self.local && peer.as_bytes() != &[0; 32]
    }

    /// Each step emits at most one action. No recursive retries.
    pub fn step(&mut self, ticket: Ticket, now: Monotonic) -> Result<Step, Error> {
        self.advance(now)?;
        let p = self.get(ticket)?;
        if p.deadline.expired(now) {
            self.pending.remove(&ticket.key);
            return Ok(Step::TimedOut);
        }
        if p.flight.is_some_and(|(_, until)| !until.expired(now)) {
            return Ok(Step::Waiting);
        }
        if p.tried.len() == MAX_ATTEMPTS || p.queue.is_empty() {
            self.pending.remove(&ticket.key);
            return Ok(Step::Exhausted);
        }
        let wait =
            Deadline::after(now, WAIT.min(p.deadline.remaining(now))).map_err(|_| Error::Clock)?;
        let peer = p.queue.pop_front().expect("nonempty candidate queue");
        p.tried.push(peer);
        let attempt = Attempt {
            ticket,
            peer,
            number: p.tried.len() as u8,
        };
        p.issued = false;
        p.flight = Some((attempt, wait));
        Ok(Step::Send(attempt))
    }

    fn active(&mut self, attempt: Attempt, now: Monotonic) -> Result<&mut Pending, Error> {
        self.advance(now)?;
        let p = self.get(attempt.ticket)?;
        if !p
            .flight
            .is_some_and(|(a, end)| a == attempt && !end.expired(now))
        {
            return Err(Error::StaleAttempt);
        }
        Ok(p)
    }

    /// Issue one direct (non-tunneled, unencrypted reply) RouterInfo query per
    /// current attempt. Used when the caller has an authenticated transport
    /// connection to `attempt.peer()` and no reply tunnel yet.
    pub fn direct_router_query(
        &mut self,
        attempt: Attempt,
        now: Monotonic,
    ) -> Result<Lookup<'static>, Error> {
        self.direct_router_lookup(attempt, now, LookupKind::RouterInfo)
    }

    /// Issue one direct exploratory RouterInfo lookup per current attempt.
    /// Exploratory lookups ask floodfills for close non-floodfill routers,
    /// which are queued as new RouterInfo discovery targets.
    pub fn direct_exploratory_query(
        &mut self,
        attempt: Attempt,
        now: Monotonic,
    ) -> Result<Lookup<'static>, Error> {
        self.direct_router_lookup(attempt, now, LookupKind::Exploratory)
    }

    fn direct_router_lookup(
        &mut self,
        attempt: Attempt,
        now: Monotonic,
        kind: LookupKind,
    ) -> Result<Lookup<'static>, Error> {
        self.advance(now)?;
        let local = self.local;
        let Key::Router(key) = attempt.ticket.key else {
            return Err(Error::InvalidRoute);
        };
        if key.as_bytes() == &[0; 32] || attempt.peer == local {
            return Err(Error::InvalidRoute);
        }
        let p = self.active(attempt, now)?;
        if p.issued {
            return Err(Error::StaleAttempt);
        }
        p.issued = true;
        Ok(Lookup {
            key,
            from: local,
            kind,
            tunnel: None,
            excluded: p.tried[..p.tried.len() - 1].to_vec(),
            encryption: None,
        })
    }

    /// Issue one direct (non-tunneled, unencrypted reply) LeaseSet query per
    /// current attempt.
    pub fn direct_lease_set_query(
        &mut self,
        attempt: Attempt,
        now: Monotonic,
    ) -> Result<Lookup<'static>, Error> {
        self.advance(now)?;
        let local = self.local;
        let Key::LeaseSet(key) = attempt.ticket.key else {
            return Err(Error::InvalidRoute);
        };
        if key.as_bytes() == &[0; 32] || attempt.peer == local {
            return Err(Error::InvalidRoute);
        }
        let p = self.active(attempt, now)?;
        if p.issued {
            return Err(Error::StaleAttempt);
        }
        p.issued = true;
        Ok(Lookup {
            key,
            from: local,
            kind: LookupKind::LeaseSet,
            tunnel: None,
            excluded: p.tried[..p.tried.len() - 1].to_vec(),
            encryption: None,
        })
    }

    /// Issue no more than one tunneled LeaseSet query per current attempt.
    /// The reply tunnel gateway and ID are the only return address on the wire.
    pub fn lease_set_query(
        &mut self,
        attempt: Attempt,
        gateway: RouterHash,
        tunnel: TunnelId,
        now: Monotonic,
    ) -> Result<Lookup<'static>, Error> {
        if !self.allowed(gateway) || gateway == attempt.peer || tunnel.value() == 0 {
            return Err(Error::InvalidRoute);
        }
        let Key::LeaseSet(key) = attempt.ticket.key else {
            return Err(Error::InvalidRoute);
        };
        let p = self.active(attempt, now)?;
        if p.issued {
            return Err(Error::StaleAttempt);
        }
        p.issued = true;
        Ok(Lookup {
            key,
            from: gateway,
            kind: LookupKind::LeaseSet,
            tunnel: Some(tunnel),
            excluded: p.tried[..p.tried.len() - 1].to_vec(),
            encryption: None,
        })
    }

    /// Issue no more than one tunneled RouterInfo query per current attempt.
    /// The supplied inbound gateway is the only return address on the wire.
    /// LeaseSet lookups need a separate encrypted-reply path.
    pub fn router_query(
        &mut self,
        attempt: Attempt,
        gateway: RouterHash,
        tunnel: TunnelId,
        now: Monotonic,
    ) -> Result<Lookup<'static>, Error> {
        if !self.allowed(gateway) || gateway == attempt.peer || tunnel.value() == 0 {
            return Err(Error::InvalidRoute);
        }
        let Key::Router(key) = attempt.ticket.key else {
            return Err(Error::InvalidRoute);
        };
        let p = self.active(attempt, now)?;
        if p.issued {
            return Err(Error::StaleAttempt);
        }
        p.issued = true;
        Ok(Lookup {
            key,
            from: gateway,
            kind: LookupKind::RouterInfo,
            tunnel: Some(tunnel),
            excluded: p.tried[..p.tried.len() - 1].to_vec(),
            encryption: None,
        })
    }

    /// Validate both authenticated transport source and reply fields. The
    /// caller's policy must independently recognize each suggested peer.
    pub fn search_reply(
        &mut self,
        attempt: Attempt,
        source: RouterHash,
        reply: &SearchReply,
        now: Monotonic,
        eligible: impl Fn(RouterHash) -> bool,
    ) -> Result<(), Error> {
        let local = self.local;
        let p = self.active(attempt, now)?;
        let expected = match attempt.ticket.key {
            Key::Router(hash) | Key::LeaseSet(hash) => hash,
        };
        if source != attempt.peer || reply.from != source || reply.key != expected {
            return Err(Error::WrongReply);
        }
        if reply.routers.len() > MAX_CANDIDATES {
            return Err(Error::Limit);
        }
        for &peer in reply.routers.iter().rev() {
            if peer != local && peer.as_bytes() != &[0; 32] && eligible(peer) {
                p.enqueue_front(peer);
            }
        }
        p.flight = None;
        Ok(())
    }

    pub fn failed(&mut self, attempt: Attempt, now: Monotonic) -> Result<(), Error> {
        self.active(attempt, now)?.flight = None;
        Ok(())
    }

    /// Complete only after admission to the signed-record cache. This API
    /// cannot be satisfied by an arbitrary payload or search reply.
    pub fn complete(
        &mut self,
        ticket: Ticket,
        store: &mut crate::store::Store,
        wall: ghosts_i2p_core::time::Timestamp,
        now: Monotonic,
    ) -> Result<bool, Error> {
        self.advance(now)?;
        if self.get(ticket)?.deadline.expired(now) {
            return Err(Error::StaleAttempt);
        }
        if store
            .get(ticket.key, wall)
            .map_err(|_| Error::Clock)?
            .is_none()
        {
            return Ok(false);
        }
        self.pending.remove(&ticket.key);
        Ok(true)
    }

    pub fn expire(&mut self, now: Monotonic) -> Result<Vec<Ticket>, Error> {
        self.advance(now)?;
        let mut expired = Vec::new();
        self.pending.retain(|_, p| {
            if p.deadline.expired(now) {
                expired.push(p.ticket);
                false
            } else {
                true
            }
        });
        Ok(expired)
    }
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.get(ticket)?;
        self.pending.remove(&ticket.key);
        Ok(())
    }
    pub fn shutdown(&mut self) -> Vec<Ticket> {
        self.closed = true;
        std::mem::take(&mut self.pending)
            .into_values()
            .map(|p| p.ticket)
            .collect()
    }
}
