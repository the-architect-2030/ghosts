//! Confirmation tracking for one externally authenticated session generation.
//! This layer does not authenticate the caller, derive keys or dispatch messages.
use crate::garlic::{self, Clove};
use crate::ratchet::{self, POSITIONS, Payload, Position, Receiver};
use ghosts_i2p_core::{
    time::{Deadline, Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_protocol::i2np::MAX_MESSAGE;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroU64,
    time::Duration,
};
use zeroize::Zeroizing;

const MAX_PENDING: usize = 256;
const MAX_STATUS_IDS: usize = 4096;
const WAIT: Duration = Duration::from_secs(4);

/// Trusted local generation, never taken from remote wire fields.
pub type SessionId = NonZeroU64;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Receipt {
    Ack(Position),
    Status(MessageId),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Session,
    Closed,
    Time,
    Capacity,
    Invalid,
    Reused,
    Payload(ratchet::Error),
    Status(crate::garlic::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "receipts: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    NotRequested,
    /// Receive-only grace period: no outbound key remains.
    Unavailable,
    Queued,
    /// The inbound position is already spent. No older response was evicted.
    Full,
}

struct Queued {
    position: Position,
    until: Deadline,
}

/// Dropping a prepared block leaves the queue intact. Commit only after
/// handing off the entire block to the outbound payload builder.
#[must_use]
pub struct AckBatch<'a> {
    queue: &'a mut VecDeque<Queued>,
    bytes: Vec<u8>,
    count: usize,
}
impl AckBatch<'_> {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn commit(self) {
        self.queue.drain(..self.count);
    }
}

/// A complete plaintext ready for immediate encryption. Dropping this guard
/// leaves both the response FIFO and the requested receipt untouched.
#[must_use]
pub struct Prepared<'a> {
    tracker: &'a mut Tracker,
    bytes: Zeroizing<Vec<u8>>,
    responses: usize,
    request: Option<Position>,
}
impl Prepared<'_> {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn commit(self) {
        if let Some(pos) = self.request {
            self.tracker
                .register(Receipt::Ack(pos), self.tracker.clock)
                .expect("preflight with exclusive borrow");
        }
        self.tracker.responses.drain(..self.responses);
    }
}

pub struct Received<'a> {
    pub response: Response,
    /// Untrusted payload fields are not confirmations.
    pub payload: Payload<'a>,
    /// Only these outstanding requests transitioned to confirmed.
    pub confirmed: Vec<Receipt>,
}

pub struct Tracker {
    session: SessionId,
    receiver: Receiver,
    send_tagset: u16,
    issued: [u64; POSITIONS / 64],
    statuses: BTreeSet<MessageId>,
    pending: BTreeMap<Receipt, Deadline>,
    responses: VecDeque<Queued>,
    clock: Monotonic,
    closed: bool,
    receive_only: bool,
}
impl Tracker {
    /// Use distinct generations across sessions, even with identical tagset IDs.
    pub fn new(session: SessionId, send_tagset: u16, receive_tagset: u16) -> Self {
        Self {
            session,
            receiver: Receiver::new(receive_tagset),
            send_tagset,
            issued: [0; POSITIONS / 64],
            statuses: BTreeSet::new(),
            pending: BTreeMap::new(),
            responses: VecDeque::new(),
            clock: Monotonic::from_micros(0),
            closed: false,
            receive_only: false,
        }
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        // Equal lifetimes and monotonic insertion keep deadlines ordered.
        while self
            .responses
            .front()
            .is_some_and(|item| item.until.expired(now))
        {
            self.responses.pop_front();
        }
        Ok(())
    }
    fn check_position(&self, pos: Position) -> Result<(), Error> {
        let n = usize::from(pos.index);
        if pos.tagset != self.send_tagset || n >= POSITIONS {
            return Err(Error::Invalid);
        }
        if self.issued[n / 64] & (1u64 << (n % 64)) != 0 {
            return Err(Error::Reused);
        }
        Ok(())
    }

    /// Build required cloves and an optional ACK request first. Only whole
    /// queued ACK pairs may fill spare space. The budget excludes AEAD framing.
    pub fn prepare(
        &mut self,
        cloves: &[Clove<'_>],
        request: Option<Position>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Prepared<'_>, Error> {
        self.advance(now)?;
        let budget = budget.min(MAX_MESSAGE);
        let count = cloves
            .len()
            .checked_add(usize::from(request.is_some()))
            .ok_or(Error::Capacity)?;
        if count > ratchet::MAX_BLOCKS {
            return Err(Error::Capacity);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(budget));
        if let Some(pos) = request {
            if self.pending.len() >= MAX_PENDING || budget < 4 {
                return Err(Error::Capacity);
            }
            self.check_position(pos)?;
            Deadline::after(now, WAIT).map_err(|_| Error::Time)?;
            bytes.extend_from_slice(&[9, 0, 1, 0]);
        }
        let mut ids = BTreeSet::new();
        let mut statuses = BTreeSet::new();
        for clove in cloves {
            if !ids.insert(clove.message.id()) {
                return Err(Error::Invalid);
            }
            if let Some(id) = clove.local_status(wall).map_err(Error::Status)?
                && !statuses.insert(id)
            {
                return Err(Error::Invalid);
            }
            let body = garlic::encode_modern(clove, wall)
                .map_err(|e| Error::Payload(ratchet::Error::Garlic(e)))?;
            if body.len() + 3 > budget - bytes.len() {
                return Err(Error::Capacity);
            }
            bytes.push(11);
            bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&body);
        }
        let remaining = budget - bytes.len();
        let mut responses = 0;
        if count < ratchet::MAX_BLOCKS && remaining >= 7 && !self.responses.is_empty() {
            let (block, n) =
                ratchet::ack_block(self.responses.iter().map(|item| item.position), remaining)
                    .map_err(Error::Payload)?;
            bytes.extend_from_slice(&block);
            responses = n;
        }
        if bytes.is_empty() {
            return Err(Error::Capacity);
        }
        Ok(Prepared {
            tracker: self,
            bytes,
            responses,
            request,
        })
    }

    /// Register a sent request. DeliveryStatus tokens must be independently
    /// generated by the caller. Expiry and cancellation never enable reuse.
    pub fn register(&mut self, request: Receipt, now: Monotonic) -> Result<(), Error> {
        self.advance(now)?;
        let deadline = Deadline::after(now, WAIT).map_err(|_| Error::Time)?;
        if self.pending.len() >= MAX_PENDING {
            return Err(Error::Capacity);
        }
        match request {
            Receipt::Ack(pos) => {
                self.check_position(pos)?;
                let n = usize::from(pos.index);
                self.issued[n / 64] |= 1u64 << (n % 64);
            }
            Receipt::Status(id) => {
                if id.value() == 0 {
                    return Err(Error::Invalid);
                }
                if self.statuses.len() >= MAX_STATUS_IDS {
                    return Err(Error::Capacity);
                }
                if !self.statuses.insert(id) {
                    return Err(Error::Reused);
                }
            }
        }
        self.pending.insert(request, deadline);
        Ok(())
    }

    /// Pass only authenticated plaintext and its verified receive position.
    /// Spend that position before parsing, but commit confirmations only after
    /// every local status body and the entire block stream have been checked.
    pub fn receive<'a>(
        &mut self,
        session: SessionId,
        pos: Position,
        bytes: &'a [u8],
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Received<'a>, Error> {
        if session != self.session {
            return Err(Error::Session);
        }
        self.advance(now)?;
        let payload = self
            .receiver
            .receive(pos, bytes, wall)
            .map_err(Error::Payload)?;
        self.accept(pos, payload, wall, now)
    }

    /// Existing sessions spend a unique AEAD key before entering here; the
    /// single-tagset bitmap is only needed by the raw plaintext entry point.
    pub(crate) fn accept<'a>(
        &mut self,
        pos: Position,
        payload: Payload<'a>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Received<'a>, Error> {
        self.advance(now)?;
        let mut matches: BTreeSet<_> = payload
            .acknowledgements
            .iter()
            .copied()
            .map(Receipt::Ack)
            .collect();
        for clove in &payload.cloves {
            if let Some(id) = clove.local_status(wall).map_err(Error::Status)?
                && !matches.insert(Receipt::Status(id))
            {
                return Err(Error::Invalid);
            }
        }
        let response = if !payload.ack_requested {
            Response::NotRequested
        } else if self.receive_only {
            Response::Unavailable
        } else if self.responses.len() >= ratchet::MAX_ACKS {
            Response::Full
        } else {
            let until = Deadline::after(now, WAIT).map_err(|_| Error::Time)?;
            self.responses.push_back(Queued {
                position: pos,
                until,
            });
            Response::Queued
        };
        let confirmed = matches
            .into_iter()
            .filter(|r| self.pending.get(r).is_some_and(|end| !end.expired(now)))
            .collect::<Vec<_>>();
        for r in &confirmed {
            self.pending.remove(r);
        }
        Ok(Received {
            payload,
            confirmed,
            response,
        })
    }

    /// Prepare one FIFO block for immediate handoff. The exclusive borrow
    /// prevents cancellation or a second handoff until this batch is resolved.
    pub fn prepare_acks(
        &mut self,
        budget: usize,
        now: Monotonic,
    ) -> Result<Option<AckBatch<'_>>, Error> {
        self.advance(now)?;
        if self.responses.is_empty() {
            return Ok(None);
        }
        if budget < 7 {
            return Err(Error::Capacity);
        }
        let (bytes, count) =
            ratchet::ack_block(self.responses.iter().map(|item| item.position), budget)
                .map_err(Error::Payload)?;
        Ok(Some(AckBatch {
            queue: &mut self.responses,
            bytes,
            count,
        }))
    }

    /// Cancellation does not reopen a spent receive position.
    pub fn cancel_response(&mut self, pos: Position) -> bool {
        let before = self.responses.len();
        self.responses.retain(|item| item.position != pos);
        before != self.responses.len()
    }

    /// Collect timed-out requests explicitly, so new registrations cannot
    /// silently discard timeout notifications. Run before admitting more work.
    pub fn expire(&mut self, now: Monotonic) -> Result<Vec<Receipt>, Error> {
        self.advance(now)?;
        let mut expired = Vec::new();
        self.pending.retain(|r, end| {
            if end.expired(now) {
                expired.push(*r);
                false
            } else {
                true
            }
        });
        Ok(expired)
    }
    pub fn cancel(&mut self, request: Receipt) -> bool {
        self.pending.remove(&request).is_some()
    }
    pub(crate) fn rotate_send(&mut self, id: u16) {
        self.send_tagset = id;
        self.issued.fill(0);
        self.receive_only = false;
    }
    pub(crate) fn stop_responses(&mut self) {
        self.receive_only = true;
        self.responses.clear();
    }
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.pending.clear();
        self.responses.clear();
        self.statuses.clear();
    }
}
