//! Existing-session codec. Requires a fresh authenticated final
//! NSR chaining key. No automatic connections or implicit rekey.
pub mod handshake;
#[cfg(test)]
mod java_profile;
mod rotation;
pub use rotation::Control;
pub mod table;
use crate::{
    garlic::Clove,
    ratchet::{POSITIONS, Position},
    receipts::{self, Prepared, Receipt, Received, SessionId, Tracker},
};
use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_crypto::symmetric::{
    chacha::{aead_decrypt, aead_encrypt},
    kdf::hkdf_sha256,
    nonce::noise_nonce,
};
use ghosts_i2p_protocol::i2np::{Kind, MAX_PAYLOAD, Message, Payload};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const OVERHEAD: usize = 4 + 8 + 16;
/// Default established-session receive tag window.
pub const DEFAULT_RECEIVE_WINDOW: usize = 32;
/// Minimum configurable receive tag window (`crypto.ratchet.inboundTags`).
pub const MIN_RECEIVE_WINDOW: usize = 24;
/// Maximum configurable receive tag window (`crypto.ratchet.inboundTags`).
pub const MAX_RECEIVE_WINDOW: usize = 800;
type Key = Zeroizing<[u8; 32]>;
#[derive(Clone, Copy)]
pub enum Role {
    Initiator,
    Responder,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Time,
    Exhausted,
    Closed,
    Capacity,
    Generation,
    Collision,
    Rotation,
    Entropy,
    Authentication,
    InvalidKey,
    Window,
    Payload(receipts::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "existing session: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<receipts::Error> for Error {
    fn from(e: receipts::Error) -> Self {
        Self::Payload(e)
    }
}
fn split(salt: &[u8], input: &[u8], label: &[u8]) -> (Key, Key) {
    let mut out = Zeroizing::new([0; 64]);
    hkdf_sha256(salt, input, label, &mut out[..]).expect("fixed HKDF output");
    (
        Zeroizing::new(out[..32].try_into().expect("left half")),
        Zeroizing::new(out[32..].try_into().expect("right half")),
    )
}

struct Step {
    key: Key,
    index: u16,
}
struct Chain {
    root: Key,
    id: u16,
    tags: Key,
    constant: Key,
    keys: Key,
    next: u16,
}
impl Chain {
    fn new(root: &Key, seed: Key) -> Self {
        let (next_root, chain) = split(&root[..], &seed[..], b"KDFDHRatchetStep");
        let (initial, keys) = split(&chain[..], &[], b"TagAndKeyGenKeys");
        let (tags, constant) = split(&initial[..], &[], b"STInitialization");
        Self {
            root: next_root,
            id: 0,
            tags,
            constant,
            keys,
            next: 0,
        }
    }
    fn take(&mut self) -> Result<([u8; 8], Step), Error> {
        let index = self.next;
        if usize::from(index) >= POSITIONS {
            return Err(Error::Exhausted);
        }
        let (tags, tag) = split(&self.tags[..], &self.constant[..], b"SessionTagKeyGen");
        let (keys, key) = split(&self.keys[..], &[], b"SymmetricRatchet");
        self.tags = tags;
        self.keys = keys;
        self.next += 1;
        let tag = tag[..8].try_into().expect("tag prefix");
        if tag == [0; 8] {
            return Err(Error::InvalidKey);
        }
        Ok((tag, Step { index, key }))
    }
}
struct Incoming {
    chain: Chain,
    slots: BTreeMap<[u8; 8], Step>,
    window: usize,
}
impl Incoming {
    fn new(chain: Chain, window: usize) -> Result<Self, Error> {
        if !(MIN_RECEIVE_WINDOW..=MAX_RECEIVE_WINDOW).contains(&window) {
            return Err(Error::Window);
        }
        let mut incoming = Self {
            chain,
            slots: BTreeMap::new(),
            window,
        };
        incoming.extend(0)?;
        Ok(incoming)
    }
    fn extend(&mut self, base: usize) -> Result<(), Error> {
        let min = base.saturating_sub(self.window);
        self.slots.retain(|_, s| usize::from(s.index) >= min);
        while usize::from(self.chain.next) < (base + self.window).min(POSITIONS) {
            let (tag, step) = self.chain.take()?;
            match self.slots.entry(tag) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(step);
                }
                std::collections::btree_map::Entry::Occupied(_) => return Err(Error::Collision),
            }
        }
        Ok(())
    }
    fn open(&mut self, bytes: &[u8]) -> Result<(Position, Zeroizing<Vec<u8>>), Error> {
        if !(27..=MAX_PAYLOAD - 4).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        let tag: &[u8; 8] = bytes.first_chunk().expect("checked minimum");
        let step = self.slots.get(tag).ok_or(Error::Authentication)?;
        let index = step.index;
        let plain = Zeroizing::new(
            aead_decrypt(&step.key, &noise_nonce(index.into()), tag, &bytes[8..])
                .map_err(|_| Error::Authentication)?,
        );
        // Never drop a valid key or expand the lookup window on a failed tag.
        self.slots.remove(tag);
        self.extend(usize::from(index) + 1)?;
        Ok((
            Position {
                tagset: self.chain.id,
                index,
            },
            plain,
        ))
    }
}

/// A dropped outbound guard burns its key, while retaining pending ACKs.
/// Hand the bytes to the queue before committing; never replay the ciphertext.
#[must_use]
pub struct Outgoing<'a> {
    prepared: Prepared<'a>,
    position: Position,
    wire: Vec<u8>,
}
impl Outgoing<'_> {
    /// I2NP Garlic payload including the four-byte length, without I2NP header.
    pub fn bytes(&self) -> &[u8] {
        &self.wire
    }
    pub fn position(&self) -> Position {
        self.position
    }
    pub fn commit(self) {
        self.prepared.commit();
    }
}

/// Single generation. Never initialize the same role twice from the same key.
pub struct Existing {
    session: SessionId,
    tracker: Tracker,
    send: Option<Chain>,
    receive: Option<Incoming>,
    rotation: rotation::State,
    closed: bool,
    start: Monotonic,
    last: Monotonic,
}
impl Existing {
    pub fn new(
        root: Zeroizing<[u8; 32]>,
        role: Role,
        session: SessionId,
        now: Monotonic,
    ) -> Result<Self, Error> {
        Self::new_with_window(root, role, session, now, DEFAULT_RECEIVE_WINDOW)
    }

    /// Build an established session with an explicit bounded receive tag
    /// window. `crypto.ratchet.inboundTags` uses 24..=800; zero selects the
    /// default caller-side value.
    pub fn new_with_window(
        root: Zeroizing<[u8; 32]>,
        role: Role,
        session: SessionId,
        now: Monotonic,
        window: usize,
    ) -> Result<Self, Error> {
        if *root == [0; 32] {
            return Err(Error::InvalidKey);
        }
        let (a, b) = split(&root[..], &[], &[]);
        let (tx, rx) = match role {
            Role::Initiator => (a, b),
            Role::Responder => (b, a),
        };
        let receive = Incoming::new(Chain::new(&root, rx), window)?;
        Ok(Self {
            session,
            tracker: Tracker::new(session, 0, 0),
            send: Some(Chain::new(&root, tx)),
            receive: Some(receive),
            rotation: rotation::State::default(),
            closed: false,
            start: now,
            last: now,
        })
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.last {
            return Err(Error::Time);
        }
        self.last = now;
        let age = now.micros() - self.start.micros();
        self.rotation.advance(now, age);
        if age >= 480_000_000 {
            self.send = None;
            self.tracker.stop_responses();
        }
        if age >= 600_000_000 {
            self.receive = None;
        }
        Ok(())
    }
    /// Current send tagset and next index, used by a live owner to decide when
    /// to propose a NextKey rotation before tag exhaustion.
    pub fn send_position(&self) -> Option<Position> {
        self.send.as_ref().map(|chain| Position {
            tagset: chain.id,
            index: chain.next,
        })
    }
    /// Whether an outbound chain is currently usable (not closed or past the
    /// 480-second send expiry).
    pub fn can_send(&self) -> bool {
        self.send.is_some() && !self.closed
    }
    /// Seal a termination control block on the current send chain and close the
    /// session locally. Dropping the returned ciphertext loses the notification.
    pub fn terminate(&mut self, budget: usize, now: Monotonic) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        let wire = {
            let send = self.send.as_mut().ok_or(Error::Time)?;
            if budget < OVERHEAD + 3 {
                return Err(Error::Length);
            }
            send.encrypt(&[4, 0, 0])?
        };
        self.shutdown();
        Ok(wire)
    }
    /// Budget is the maximum I2NP Garlic payload size, including length, tag and MAC.
    pub fn seal(
        &mut self,
        cloves: &[Clove<'_>],
        ask: bool,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Outgoing<'_>, Error> {
        self.advance(now)?;
        let send = self.send.as_mut().ok_or(Error::Time)?;
        let room = budget
            .min(MAX_PAYLOAD)
            .checked_sub(OVERHEAD)
            .ok_or(Error::Length)?;
        if usize::from(send.next) >= POSITIONS {
            return Err(Error::Exhausted);
        }
        let position = Position {
            tagset: send.id,
            index: send.next,
        };
        let prepared = self
            .tracker
            .prepare(cloves, ask.then_some(position), room, wall, now)?;
        let wire = send.encrypt(prepared.bytes())?;
        Ok(Outgoing {
            prepared,
            position,
            wire,
        })
    }
    /// Deliver only verified and fully framed plaintext. The callback borrows
    /// the wiped-on-drop buffer, and cannot retain references to it.
    pub fn open<T>(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Received<'_>) -> T,
    ) -> Result<T, Error> {
        self.advance(now)?;
        if self.receive.is_none() {
            return Err(Error::Time);
        }
        if self
            .send
            .as_ref()
            .is_some_and(|chain| usize::from(chain.next) >= POSITIONS)
        {
            self.tracker.stop_responses();
        }
        if message.kind() != Kind::Garlic {
            return Err(Error::Length);
        }
        let Payload::Garlic(bytes) = message.decode(wall).map_err(|_| Error::Length)? else {
            return Err(Error::Length);
        };
        let (pos, plain) = self.decrypt(bytes)?;
        let payload =
            super::parse(&plain, wall).map_err(|e| Error::Payload(receipts::Error::Payload(e)))?;
        let termination = payload.termination;
        let changes = self.stage(pos, &payload, now)?;
        let received = self.tracker.accept(pos, payload, wall, now)?;
        self.apply(changes);
        let result = consume(received);
        if termination {
            self.shutdown();
        }
        Ok(result)
    }
    /// Allocate a fresh local DeliveryStatus token. Pass it to the operation
    /// requesting the receipt and cancel if that operation is abandoned.
    pub fn request_status(&mut self, now: Monotonic) -> Result<MessageId, Error> {
        self.advance(now)?;
        if self.send.is_none() {
            return Err(Error::Time);
        }
        for _ in 0..8 {
            let bytes =
                ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| Error::Entropy)?;
            let id = MessageId::new(u32::from_be_bytes(bytes));
            if id.value() == 0 {
                continue;
            }
            match self.tracker.register(Receipt::Status(id), now) {
                Ok(()) => return Ok(id),
                Err(receipts::Error::Reused) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Entropy)
    }
    pub fn cancel_status(&mut self, id: MessageId) -> bool {
        self.tracker.cancel(Receipt::Status(id))
    }
    /// Immediately drop both chains, skipped keys and queued work. Terminal.
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.send = None;
        self.receive = None;
        self.rotation = rotation::State::default();
        self.tracker.shutdown();
    }
    /// Drive this on idle sessions too. Timeout notifications remain collectable
    /// after the receive deadline, even if a late packet triggered cleanup.
    pub fn expire(&mut self, now: Monotonic) -> Result<Vec<Receipt>, Error> {
        self.advance(now)?;
        Ok(self.tracker.expire(now)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn last_tag_does_not_wrap() {
        let mut chain = Chain::new(&Zeroizing::new([7; 32]), Zeroizing::new([9; 32]));
        chain.next = (POSITIONS - 1) as u16;
        assert_eq!(chain.take().unwrap().1.index, 8191);
        assert_eq!(chain.take().err(), Some(Error::Exhausted));
    }

    #[test]
    fn termination_block_closes_both_chains_after_delivery() {
        use crate::ratchet::existing::Role;
        use crate::receipts::SessionId;
        use ghosts_i2p_protocol::i2np::{Kind, Message};
        let wall = Timestamp::from_millis(100_000);
        let t = Monotonic::from_micros(0);
        let mut a =
            Existing::new(Zeroizing::new([5; 32]), Role::Initiator, SessionId::MIN, t).unwrap();
        let mut b =
            Existing::new(Zeroizing::new([5; 32]), Role::Responder, SessionId::MIN, t).unwrap();
        let wire = a.send.as_mut().unwrap().encrypt(&[4, 0, 0]).unwrap();
        let message = Message::new(
            Kind::Garlic,
            MessageId::new(1),
            Timestamp::from_millis(200_000),
            &wire,
        )
        .unwrap();
        let mut delivered = false;
        b.open(&message, wall, t, |received| {
            delivered = received.payload.termination;
        })
        .unwrap();
        assert!(delivered);
        assert!(b.send.is_none() && b.receive.is_none());
        assert_eq!(b.seal(&[], false, 48, wall, t).err(), Some(Error::Closed));
        let next = a.send.as_mut().unwrap().encrypt(&[4, 0, 0]).unwrap();
        let next = Message::new(
            Kind::Garlic,
            MessageId::new(2),
            Timestamp::from_millis(200_000),
            &next,
        )
        .unwrap();
        assert!(b.open(&next, wall, t, |_| panic!()).is_err());
    }
}
