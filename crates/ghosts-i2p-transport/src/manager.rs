//! Single-owner offline transport supervisor. Emits frames, never dials.
//! Only explicit NTCP2/SSU2 selections can be reserved.
use ghosts_i2p_core::{
    limits::{Budget, Permit, Quota, TokenBucket},
    time::{Monotonic, Timestamp},
    wire::RouterHash,
};
use ghosts_i2p_protocol::i2np::{Format, Message, TimeStatus, time_status};
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ntcp2,
    Ssu2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Closed,
    Policy,
    Capacity,
    Peer,
    Stale,
    WrongTransport,
    WrongIdentity,
    Backpressure,
    Clock,
    Frame,
    Expired,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transport: {self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    peer: RouterHash,
    generation: u64,
}
impl Handle {
    pub fn peer(self) -> RouterHash {
        self.peer
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub sessions: usize,
    pub queued_per_peer: usize,
    pub global_bytes_per_second: u64,
    pub peer_bytes_per_second: u64,
    pub burst: u64,
    pub allow_ntcp2: bool,
    pub allow_ssu2: bool,
}

/// Holds a refundable memory/queue permit through the adapter handoff. The
/// bytes are wiped when dropped, including on cancellation and shutdown.
pub struct Frame {
    peer: RouterHash,
    mode: Mode,
    bytes: Zeroizing<Vec<u8>>,
    expires: Timestamp,
    _permit: Permit,
}
impl Frame {
    pub fn peer(&self) -> RouterHash {
        self.peer
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn expires(&self) -> Timestamp {
        self.expires
    }
}
struct Session {
    handle: Handle,
    mode: Mode,
    established: bool,
    started: Monotonic,
    queue: VecDeque<Frame>,
    rate: TokenBucket,
}

pub struct Manager {
    local: RouterHash,
    policy: Policy,
    budget: Budget,
    clock: Monotonic,
    sessions: BTreeMap<RouterHash, Session>,
    order: VecDeque<RouterHash>,
    rate: TokenBucket,
    generation: u64,
    closed: bool,
}
impl Manager {
    pub fn new(
        local: RouterHash,
        policy: Policy,
        budget: Budget,
        now: Monotonic,
    ) -> Result<Self, Error> {
        if !(1..=4096).contains(&policy.sessions)
            || !(1..=150).contains(&policy.queued_per_peer)
            || policy.peer_bytes_per_second == 0
            || policy.burst < 9
            || (!policy.allow_ntcp2 && !policy.allow_ssu2)
        {
            return Err(Error::Policy);
        }
        let rate = TokenBucket::new(policy.burst, policy.global_bytes_per_second, now)
            .map_err(|_| Error::Policy)?;
        Ok(Self {
            local,
            policy,
            budget,
            clock: now,
            sessions: BTreeMap::new(),
            order: VecDeque::new(),
            rate,
            generation: 0,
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
    /// Apply an operator/I2PControl global bandwidth change at the current
    /// monotonic time. Per-peer and burst limits remain bounded by policy.
    pub fn set_global_rate(&mut self, bytes_per_second: u64, now: Monotonic) -> Result<(), Error> {
        self.advance(now)?;
        if bytes_per_second == 0 {
            return Err(Error::Policy);
        }
        let rate = TokenBucket::new(self.policy.burst, bytes_per_second, now)
            .map_err(|_| Error::Policy)?;
        self.policy.global_bytes_per_second = bytes_per_second;
        self.rate = rate;
        Ok(())
    }

    /// Reap stalled authentication without extending deadlines on duplicate
    /// reservations. A late completion carries a stale generation.
    pub fn expire_connecting(&mut self, now: Monotonic) -> Result<usize, Error> {
        self.advance(now)?;
        let before = self.sessions.len();
        self.sessions
            .retain(|_, s| s.established || now.micros() - s.started.micros() < 10_000_000);
        self.order.retain(|peer| self.sessions.contains_key(peer));
        Ok(before - self.sessions.len())
    }

    /// Duplicate requests reuse a single reservation. A different transport
    /// requires explicit disconnect and a new generation.
    pub fn reserve(
        &mut self,
        peer: RouterHash,
        mode: Mode,
        now: Monotonic,
    ) -> Result<Handle, Error> {
        self.advance(now)?;
        if self.local == peer || peer.as_bytes() == &[0; 32] {
            return Err(Error::Peer);
        }
        if (mode == Mode::Ntcp2 && !self.policy.allow_ntcp2)
            || (mode == Mode::Ssu2 && !self.policy.allow_ssu2)
        {
            return Err(Error::WrongTransport);
        }
        if self
            .sessions
            .get(&peer)
            .is_some_and(|s| !s.established && now.micros() - s.started.micros() >= 10_000_000)
            || self.sessions.len() >= self.policy.sessions
        {
            self.expire_connecting(now)?;
        }
        if let Some(s) = self.sessions.get(&peer) {
            return if s.mode == mode {
                Ok(s.handle)
            } else {
                Err(Error::WrongTransport)
            };
        }
        if self.sessions.len() >= self.policy.sessions {
            return Err(Error::Capacity);
        }
        self.generation = self.generation.checked_add(1).ok_or(Error::Capacity)?;
        let handle = Handle {
            peer,
            generation: self.generation,
        };
        let rate = TokenBucket::new(self.policy.burst, self.policy.peer_bytes_per_second, now)
            .map_err(|_| Error::Policy)?;
        self.sessions.insert(
            peer,
            Session {
                handle,
                mode,
                established: false,
                started: now,
                queue: VecDeque::new(),
                rate,
            },
        );
        self.order.push_back(peer);
        Ok(handle)
    }

    fn session(&mut self, h: Handle) -> Result<&mut Session, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        self.sessions
            .get_mut(&h.peer)
            .filter(|s| s.handle == h)
            .ok_or(Error::Stale)
    }
    /// Adapter boundary: authentication itself belongs to M27/M28.
    pub fn established(
        &mut self,
        h: Handle,
        authenticated: RouterHash,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.advance(now)?;
        if now.micros() - self.session(h)?.started.micros() >= 10_000_000
            && !self.session(h)?.established
        {
            self.disconnect(h)?;
            return Err(Error::Expired);
        }
        if authenticated != h.peer {
            self.disconnect(h)?;
            return Err(Error::WrongIdentity);
        }
        self.session(h)?.established = true;
        Ok(())
    }
    pub fn enqueue(
        &mut self,
        h: Handle,
        message: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), Error> {
        if self.session(h)?.queue.len() >= self.policy.queued_per_peer {
            return Err(Error::Backpressure);
        }
        // The reference I2NP gate tolerates 60 s lateness after compact second
        // conversion and rejects more than 180 s into the future.
        match time_status(message.expires(), wall) {
            TimeStatus::Valid => {}
            TimeStatus::Expired => return Err(Error::Expired),
            TimeStatus::Future => return Err(Error::Frame),
        }
        let size = 9 + message.payload().len() as u64;
        if size > self.policy.burst {
            return Err(Error::Frame);
        }
        let permit = self
            .budget
            .reserve(Quota::new(size, 1, 0, 0, 0, 0))
            .map_err(|_| Error::Backpressure)?;
        let bytes = Zeroizing::new(
            message
                .encode(Format::Transport)
                .map_err(|_| Error::Frame)?,
        );
        let expires = Timestamp::from_millis(message.expires().seconds() * 1000);
        let mode = self.session(h)?.mode;
        self.session(h)?.queue.push_back(Frame {
            peer: h.peer,
            mode,
            bytes,
            expires,
            _permit: permit,
        });
        Ok(())
    }
    /// Round-robin, at most one visit per session and one delivery per call.
    /// Expired frames are refunded. A peer stall never debits global credit.
    pub fn next_frame(
        &mut self,
        now: Monotonic,
        wall: Timestamp,
    ) -> Result<Option<(Handle, Frame)>, Error> {
        self.expire_connecting(now)?;
        self.rate.take(0, now).map_err(|_| Error::Clock)?;
        for _ in 0..self.order.len() {
            let peer = self.order.pop_front().expect("order length is fixed");
            self.order.push_back(peer);
            let s = self
                .sessions
                .get_mut(&peer)
                .expect("order contains active handles");
            s.queue
                .retain(|frame| time_status(frame.expires, wall) == TimeStatus::Valid);
            if !s.established {
                continue;
            }
            let Some(frame) = s.queue.front() else {
                continue;
            };
            let size = frame.bytes.len() as u64;
            s.rate.take(0, now).map_err(|_| Error::Clock)?;
            if size > s.rate.available() {
                continue;
            }
            if size > self.rate.available() {
                // Preserve this turn while global credit refills. Repeated
                // short frames cannot consume all tokens ahead of it.
                self.order.rotate_right(1);
                return Ok(None);
            }
            s.rate.take(size, now).map_err(|_| Error::Clock)?;
            self.rate.take(size, now).map_err(|_| Error::Clock)?;
            return Ok(Some((
                s.handle,
                s.queue.pop_front().expect("front already checked"),
            )));
        }
        Ok(None)
    }
    pub fn disconnect(&mut self, h: Handle) -> Result<usize, Error> {
        let dropped = self.session(h)?.queue.len();
        self.sessions.remove(&h.peer);
        self.order.retain(|p| *p != h.peer);
        Ok(dropped)
    }
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.sessions.clear();
        self.order.clear();
    }
}
