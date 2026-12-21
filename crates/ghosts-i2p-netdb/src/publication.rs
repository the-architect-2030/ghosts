//! Single outstanding publication with bounded, distinct peer attempts.
//! A delivery status is receipt evidence only, never proof of replication.
use ghosts_i2p_core::{
    time::{Deadline, Monotonic},
    wire::{MessageId, RouterHash},
};
use ghosts_i2p_crypto::modern::rng::random_array;
use ghosts_i2p_protocol::i2np::{Message, Payload};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Closed,
    Waiting,
    Limit,
    Peer,
    Entropy,
    Clock,
    Unexpected,
    Expired,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "publication: {self:?}")
    }
}
impl std::error::Error for Error {}

struct Flight {
    peer: RouterHash,
    token: MessageId,
    end: Deadline,
}
pub struct Publication {
    local: RouterHash,
    clock: Monotonic,
    timeout: Duration,
    used: Vec<(RouterHash, MessageId)>,
    current: Option<Flight>,
    closed: bool,
}

impl Publication {
    pub fn new(local: RouterHash, timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(Error::Limit);
        }
        Ok(Self {
            local,
            clock: Monotonic::from_micros(0),
            timeout,
            used: Vec::new(),
            current: None,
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
    pub fn begin(&mut self, peer: RouterHash, now: Monotonic) -> Result<MessageId, Error> {
        self.advance(now)?;
        if self.current.as_ref().is_some_and(|f| !f.end.expired(now)) {
            return Err(Error::Waiting);
        }
        if self.used.len() >= 15 {
            return Err(Error::Limit);
        }
        if peer == self.local
            || peer.as_bytes() == &[0; 32]
            || self.used.iter().any(|(p, _)| *p == peer)
        {
            return Err(Error::Peer);
        }
        let end = Deadline::after(now, self.timeout).map_err(|_| Error::Clock)?;
        for _ in 0..8 {
            let token = MessageId::new(u32::from_be_bytes(
                random_array().map_err(|_| Error::Entropy)?,
            ));
            if token.value() != 0 && !self.used.iter().any(|(_, id)| *id == token) {
                self.current = Some(Flight { peer, token, end });
                self.used.push((peer, token));
                return Ok(token);
            }
        }
        Err(Error::Entropy)
    }

    /// Call only with an authenticated source. Do not trust a peer-supplied
    /// tunnel origin or a timestamp as the source of the acknowledgement.
    pub fn acknowledge(
        &mut self,
        source: RouterHash,
        message: &Message<'_>,
        wall: ghosts_i2p_core::time::Timestamp,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let f = self.current.as_ref().ok_or(Error::Unexpected)?;
        if f.end.expired(now) {
            return Err(Error::Expired);
        }
        if source != f.peer || message.kind() != ghosts_i2p_protocol::i2np::Kind::DeliveryStatus {
            return Err(Error::Unexpected);
        }
        let Payload::DeliveryStatus { id, .. } =
            message.decode(wall).map_err(|_| Error::Unexpected)?
        else {
            return Err(Error::Unexpected);
        };
        if id != f.token {
            return Err(Error::Unexpected);
        }
        self.cancel();
        Ok(())
    }
    pub fn cancel(&mut self) {
        self.closed = true;
        self.current = None;
    }
}
