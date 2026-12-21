//! Explicit dispatch for IK replies to one local static identity.
use crate::{
    ratchet::existing::{
        DEFAULT_RECEIVE_WINDOW, Error,
        handshake::{self, Reply, Waiting},
        table::Table,
    },
    receipts::SessionId,
};
use ghosts_i2p_core::time::{Monotonic, Timestamp};
use ghosts_i2p_crypto::modern::x25519::{X25519Private, X25519Public};
use ghosts_i2p_protocol::i2np::Message;

struct Attempt {
    peer: X25519Public,
    started: Monotonic,
    waiting: Waiting,
}
/// Keep the peer pin with the transcript. Allocate session generations in
/// completion order, since replies may arrive out of order.
pub struct Replies<'a> {
    identity: &'a X25519Private,
    pending: Vec<Attempt>,
    clock: Monotonic,
}
impl<'a> Replies<'a> {
    pub fn new(identity: &'a X25519Private, now: Monotonic) -> Self {
        Self {
            identity,
            pending: Vec::new(),
            clock: now,
        }
    }
    pub fn expire(&mut self, now: Monotonic) -> Result<usize, Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        let before = self.pending.len();
        self.pending
            .retain(|attempt| handshake::timely(attempt.started, now).is_ok());
        Ok(before - self.pending.len())
    }
    pub fn cancel(&mut self, peer: &X25519Public) -> bool {
        let before = self.pending.len();
        self.pending.retain(|a| a.peer != *peer);
        self.pending.len() != before
    }
    /// Reserve exactly one attempt per pinned peer before handing off bytes.
    pub fn begin(
        &mut self,
        peer: &X25519Public,
        message: Message<'_>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Vec<u8>, Error> {
        self.expire(now)?;
        if self.pending.iter().any(|a| a.peer == *peer) {
            return Err(Error::Collision);
        }
        if self.pending.len() >= 32 {
            return Err(Error::Capacity);
        }
        let (first, waiting) = handshake::initiate(self.identity, peer, message, wall, now)?;
        let wire = first.encode(budget)?;
        if self
            .pending
            .iter()
            .any(|a| waiting.tags().iter().any(|t| a.waiting.tags().contains(t)))
        {
            return Err(Error::Collision);
        }
        self.pending.push(Attempt {
            peer: *peer,
            started: now,
            waiting,
        });
        Ok(wire)
    }
    /// A structurally valid matching reply consumes the attempt on authentication
    /// failure. Never dispatch before the table has committed the session.
    pub fn open<T>(
        &mut self,
        table: &mut Table,
        outer: &Message<'_>,
        id: SessionId,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(X25519Public, Message<'_>) -> T,
    ) -> Result<T, Error> {
        self.expire(now)?;
        let reply = Reply::parse(outer, wall)?;
        let tag = reply.tag();
        let index = self
            .pending
            .iter()
            .position(|a| a.waiting.tags().contains(&tag))
            .ok_or(Error::Authentication)?;
        table.check_install(id, now)?;
        // Retire every sibling tag together with its single transcript.
        let attempt = self.pending.swap_remove(index);
        attempt
            .waiting
            .complete(&reply, id, wall, now, |session, message| {
                table.adopt(session, now)?;
                Ok(consume(attempt.peer, message))
            })
    }
}

/// One immutable NSR payload. Retransmission never repeats an AEAD operation.
/// Drop the flight on authenticated confirmation or abandonment.
pub struct ReplyFlight {
    wire: Vec<u8>,
    start: Monotonic,
    last: Monotonic,
    expires: Timestamp,
    remaining: usize,
}
impl ReplyFlight {
    pub fn prepare(
        accepted: handshake::Accepted,
        message: Message<'_>,
        id: SessionId,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(Self, crate::ratchet::existing::Existing), Error> {
        Self::prepare_with_window(
            accepted,
            message,
            id,
            budget,
            wall,
            now,
            DEFAULT_RECEIVE_WINDOW,
        )
    }
    /// Prepare one retransmittable NSR with the configured established receive
    /// tag window.
    pub fn prepare_with_window(
        accepted: handshake::Accepted,
        message: Message<'_>,
        id: SessionId,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
        window: usize,
    ) -> Result<(Self, crate::ratchet::existing::Existing), Error> {
        let expires = message.expires();
        let (reply, session) = accepted.respond_with_window(message, id, wall, now, window)?;
        let wire = reply.encode(budget)?;
        Ok((
            Self {
                wire,
                start: now,
                last: now,
                expires,
                remaining: handshake::REPLY_WINDOW,
            },
            session,
        ))
    }
    /// The initial handoff counts against the local twelve-send limit.
    pub fn transmit(&mut self, wall: Timestamp, now: Monotonic) -> Result<&[u8], Error> {
        if now < self.last {
            return Err(Error::Time);
        }
        self.last = now;
        handshake::timely(self.start, now)?;
        if wall >= self.expires {
            self.remaining = 0;
            return Err(Error::Time);
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::Exhausted)?;
        Ok(&self.wire)
    }
}
