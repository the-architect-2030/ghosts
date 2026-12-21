//! Pinned HandleNextKey and CreatePayload. Directional XDH changes are
//! staged until the entire authenticated block stream passes validation.
use super::{
    Chain, Error, Existing, Incoming, Monotonic, OVERHEAD, Position, aead_encrypt, noise_nonce,
    split,
};
use crate::ratchet::{NextKey, Payload};
use ghosts_i2p_crypto::modern::x25519::{X25519Private as Private, X25519Public as Public};
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[derive(Clone, Copy)]
pub enum Control {
    /// Start or retransmit a forward proposal on a fresh message key.
    Forward,
    /// Send the cached reply to the most recent forward proposal.
    Reverse,
}
#[derive(Default)]
pub(super) struct State {
    waiting: Option<Private>,
    tx_local: Option<Private>,
    tx_remote: Option<Public>,
    rx_local: Option<Private>,
    rx_remote: Option<Public>,
    reply: Option<Vec<u8>>,
    previous: Option<(Incoming, Monotonic)>,
}
impl State {
    pub(super) fn advance(&mut self, now: Monotonic, age: u64) {
        if self.previous.as_ref().is_some_and(|(_, end)| now >= *end) {
            self.previous = None;
        }
        if age >= 480_000_000 {
            self.waiting = None;
            self.tx_local = None;
            self.tx_remote = None;
            self.rx_local = None;
            self.rx_remote = None;
            self.reply = None;
        }
        if age >= 600_000_000 {
            self.previous = None;
        }
    }
}
fn generate() -> Result<Private, Error> {
    Private::generate().map_err(|_| Error::Entropy)
}
fn block(id: u16, flags: u8, public: Option<Public>) -> Vec<u8> {
    let mut out = vec![7, 0, if public.is_some() { 35 } else { 3 }, flags];
    out.extend_from_slice(&id.to_be_bytes());
    if let Some(p) = public {
        out.extend_from_slice(p.as_bytes());
    }
    out
}
impl Chain {
    fn successor(&self) -> Result<u16, Error> {
        self.id.checked_add(1).ok_or(Error::Exhausted)
    }
    fn derive(&self, local: &Private, remote: Public) -> Result<Self, Error> {
        let shared = local.diffie_hellman(&remote).ok_or(Error::InvalidKey)?;
        let (seed, _) = split(shared.as_bytes(), &[], b"XDHRatchetTagSet");
        let mut chain = Self::new(&self.root, seed);
        chain.id = self.successor()?;
        Ok(chain)
    }
    pub(super) fn encrypt(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let (tag, step) = self.take()?;
        let cipher = aead_encrypt(&step.key, &noise_nonce(step.index.into()), &tag, plain)
            .map_err(|_| Error::Authentication)?;
        let mut wire = Vec::with_capacity(12 + cipher.len());
        wire.extend_from_slice(&((8 + cipher.len()) as u32).to_be_bytes());
        wire.extend_from_slice(&tag);
        wire.extend_from_slice(&cipher);
        Ok(wire)
    }
}
struct ReceiveChange {
    incoming: Incoming,
    local: Option<Private>,
    remote: Option<Public>,
    reply: Vec<u8>,
    until: Monotonic,
}
pub(super) struct Changes {
    receive: Option<ReceiveChange>,
    send: Option<(Chain, Option<Public>)>,
}
impl Existing {
    pub(super) fn owns(&self, tag: &[u8; 8]) -> bool {
        self.receive
            .as_ref()
            .is_some_and(|r| r.slots.contains_key(tag))
            || self
                .rotation
                .previous
                .as_ref()
                .is_some_and(|(r, _)| r.slots.contains_key(tag))
    }
    pub(super) fn decrypt(
        &mut self,
        bytes: &[u8],
    ) -> Result<(Position, zeroize::Zeroizing<Vec<u8>>), Error> {
        let tag = bytes.first_chunk::<8>().ok_or(Error::Length)?;
        let current = self.receive.as_mut().ok_or(Error::Time)?;
        if let Some((old, _)) = &mut self.rotation.previous
            && old.slots.contains_key(tag)
        {
            if current.slots.contains_key(tag) {
                return Err(Error::Collision);
            }
            return old.open(bytes);
        }
        let result = current.open(bytes)?;
        self.rotation.reply = None;
        Ok(result)
    }
    /// Emit a dedicated next-key block. Retries consume a fresh nonce and
    /// retain the same X25519 proposal until the peer replies.
    pub fn control(
        &mut self,
        control: Control,
        budget: usize,
        now: Monotonic,
    ) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        let send = self.send.as_mut().ok_or(Error::Time)?;
        let state = &mut self.rotation;
        let bytes = match control {
            Control::Forward => {
                let next = send.successor()?;
                let fresh = next == 1 || next.is_multiple_of(2);
                if budget < OVERHEAD + if fresh { 38 } else { 6 } {
                    return Err(Error::Length);
                }
                if state.waiting.is_none() {
                    state.waiting = Some(if fresh {
                        generate()?
                    } else {
                        state.tx_local.take().ok_or(Error::Rotation)?
                    });
                }
                let local = state.waiting.as_ref().ok_or(Error::Rotation)?;
                block(
                    next / 2,
                    if next == 1 {
                        5
                    } else if fresh {
                        1
                    } else {
                        4
                    },
                    fresh.then(|| local.public_key()),
                )
            }
            Control::Reverse => state.reply.clone().ok_or(Error::Rotation)?,
        };
        if budget < OVERHEAD + bytes.len() {
            return Err(Error::Length);
        }
        send.encrypt(&bytes)
    }
    fn forward(&self, key: &NextKey<'_>, now: Monotonic) -> Result<ReceiveChange, Error> {
        let receive = self.receive.as_ref().ok_or(Error::Time)?;
        let current = &receive.chain;
        let next = current.successor()?;
        let new_local = next % 2 == 1;
        let new_remote = next == 1 || !new_local;
        if key.id != next / 2
            || key.request_reverse != new_local
            || key.public.is_some() != new_remote
        {
            return Err(Error::Rotation);
        }
        let local = if new_local { Some(generate()?) } else { None };
        let remote = key.public.map(|bytes| Public::from_bytes(*bytes));
        let private = local
            .as_ref()
            .or(self.rotation.rx_local.as_ref())
            .ok_or(Error::Rotation)?;
        let peer = remote.or(self.rotation.rx_remote).ok_or(Error::Rotation)?;
        let mut incoming = Incoming {
            chain: current.derive(private, peer)?,
            slots: BTreeMap::new(),
            window: receive.window,
        };
        incoming.extend(0)?;
        if incoming.slots.keys().any(|tag| self.owns(tag)) {
            return Err(Error::Collision);
        }
        let reply = block(
            (next - 1) / 2,
            if new_local { 3 } else { 2 },
            local.as_ref().map(Private::public_key),
        );
        let until =
            Monotonic::from_micros(now.micros().checked_add(180_000_000).ok_or(Error::Time)?);
        Ok(ReceiveChange {
            incoming,
            local,
            remote,
            reply,
            until,
        })
    }
    fn reverse(&self, key: &NextKey<'_>) -> Result<(Chain, Option<Public>), Error> {
        let send = self.send.as_ref().ok_or(Error::Time)?;
        let next = send.successor()?;
        if key.id != (next - 1) / 2 || key.public.is_some() != (next % 2 == 1) {
            return Err(Error::Rotation);
        }
        let private = self.rotation.waiting.as_ref().ok_or(Error::Rotation)?;
        let remote = key.public.map(|bytes| Public::from_bytes(*bytes));
        let peer = remote.or(self.rotation.tx_remote).ok_or(Error::Rotation)?;
        Ok((send.derive(private, peer)?, remote))
    }
    pub(super) fn stage(
        &self,
        pos: Position,
        payload: &Payload<'_>,
        now: Monotonic,
    ) -> Result<Changes, Error> {
        let current = self.receive.as_ref().ok_or(Error::Time)?.chain.id;
        // A retransmission on the prior set cannot advance the chain twice.
        let receive = if pos.tagset == current && self.send.is_some() {
            payload
                .forward
                .as_ref()
                .map(|k| self.forward(k, now))
                .transpose()?
        } else {
            None
        };
        let send = if self.rotation.waiting.is_some() {
            payload
                .reverse
                .as_ref()
                .map(|k| self.reverse(k))
                .transpose()?
        } else {
            None
        };
        Ok(Changes { receive, send })
    }
    pub(super) fn apply(&mut self, changes: Changes) {
        let state = &mut self.rotation;
        if let Some(change) = changes.receive {
            let mut old = self
                .receive
                .replace(change.incoming)
                .expect("validated active chain");
            old.chain.root.zeroize();
            state.previous = Some((old, change.until));
            state.rx_local = change.local;
            state.rx_remote = change.remote;
            state.reply = Some(change.reply);
        }
        if let Some((chain, remote)) = changes.send {
            state.tx_local = if chain.id.is_multiple_of(2) {
                state.waiting.take()
            } else {
                state.waiting = None;
                None
            };
            state.tx_remote = remote;
            self.tracker.rotate_send(chain.id);
            self.send = Some(chain);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Role;
    use super::*;
    use crate::receipts::SessionId;
    use ghosts_i2p_core::{time::Timestamp, wire::MessageId};
    use ghosts_i2p_protocol::i2np::{Kind, Message};
    use zeroize::Zeroizing;
    #[test]
    fn invalid_authenticated_proposals_are_spent_and_do_not_install() {
        let t = Monotonic::from_micros(0);
        let wall = Timestamp::from_millis(1000);
        let peer = |role| Existing::new(Zeroizing::new([6; 32]), role, SessionId::MIN, t).unwrap();
        let mut a = peer(Role::Initiator);
        let mut b = peer(Role::Responder);
        for (id, flags, bytes, expected) in [
            (1, 5, [7; 32], Error::Rotation),
            (0, 1, [7; 32], Error::Rotation),
            (0, 5, [0; 32], Error::InvalidKey),
        ] {
            let raw = block(id, flags, Some(Public::from_bytes(bytes)));
            let wire = a.send.as_mut().unwrap().encrypt(&raw).unwrap();
            let msg = Message::new(
                Kind::Garlic,
                MessageId::new(1),
                Timestamp::from_millis(2000),
                &wire,
            )
            .unwrap();
            assert_eq!(b.open(&msg, wall, t, |_| panic!()), Err(expected));
            assert_eq!(
                b.open(&msg, wall, t, |_| panic!()),
                Err(Error::Authentication)
            );
            assert_eq!(b.control(Control::Reverse, 66, t), Err(Error::Rotation));
            assert_eq!(b.receive.as_ref().unwrap().chain.id, 0);
        }
    }
}
