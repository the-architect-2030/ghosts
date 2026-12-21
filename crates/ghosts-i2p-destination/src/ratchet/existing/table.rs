//! Bounded established-session dispatch. No fallback between envelope modes.
use super::{
    Clove, Error, Existing, Key, Message, Monotonic, Outgoing, Payload, Receipt, Received, Role,
    SessionId, Timestamp,
};
use ghosts_i2p_core::wire::MessageId;
use ghosts_i2p_protocol::i2np::Kind;
use std::collections::{BTreeMap, BTreeSet};

const MAX_ACTIVE: usize = 32;
const MAX_GENERATIONS: usize = 256;

/// A local epoch. Supply fresh roots and increasing generation IDs. The
/// history is bounded; retire the epoch rather than forgetting old tags.
#[derive(Default)]
pub struct Table {
    active: BTreeMap<SessionId, Existing>,
    initial_tags: BTreeSet<[u8; 8]>,
    highest: Option<SessionId>,
    last: Option<Monotonic>,
    closed: bool,
}
impl Table {
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.last.is_some_and(|last| now < last) {
            return Err(Error::Time);
        }
        self.last = Some(now);
        for session in self.active.values_mut() {
            session.advance(now)?;
        }
        Ok(())
    }
    /// Never replace a live session. Keep both initial tags after removal
    /// to reject accidental root reuse in either direction within this epoch.
    pub fn install(
        &mut self,
        root: Key,
        role: Role,
        id: SessionId,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.check_install(id, now)?;
        self.insert(Existing::new(root, role, id, now)?)
    }
    /// Install a fresh session with an explicit configured receive window.
    pub fn install_with_window(
        &mut self,
        root: Key,
        role: Role,
        id: SessionId,
        now: Monotonic,
        window: usize,
    ) -> Result<(), Error> {
        self.check_install(id, now)?;
        self.insert(Existing::new_with_window(root, role, id, now, window)?)
    }
    /// Move a just-completed handshake into the table without exporting its root.
    pub fn adopt(&mut self, mut session: Existing, now: Monotonic) -> Result<(), Error> {
        self.check_install(session.session, now)?;
        session.advance(now)?;
        let tx = session.send.as_ref().ok_or(Error::Time)?;
        let rx = session.receive.as_ref().ok_or(Error::Time)?;
        if tx.id != 0
            || tx.next != 0
            || rx.chain.id != 0
            || rx.chain.next as usize != rx.window
            || rx.slots.len() != rx.window
        {
            return Err(Error::Generation);
        }
        self.insert(session)
    }
    pub(crate) fn check_install(&mut self, id: SessionId, now: Monotonic) -> Result<(), Error> {
        self.advance(now)?;
        if self.highest.is_some_and(|old| id <= old) {
            return Err(Error::Generation);
        }
        if self.active.len() >= MAX_ACTIVE || self.initial_tags.len() >= 2 * MAX_GENERATIONS {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    fn insert(&mut self, session: Existing) -> Result<(), Error> {
        let id = session.session;
        let slots = &session.receive.as_ref().ok_or(Error::InvalidKey)?.slots;
        let first = slots
            .iter()
            .find(|(_, step)| step.index == 0)
            .map(|(tag, _)| *tag)
            .ok_or(Error::InvalidKey)?;
        let send = session.send.as_ref().ok_or(Error::InvalidKey)?;
        let (_, out) = super::split(&send.tags[..], &send.constant[..], b"SessionTagKeyGen");
        let outbound: [u8; 8] = out[..8].try_into().expect("tag prefix");
        if outbound == [0; 8]
            || slots.contains_key(&outbound)
            || self.initial_tags.contains(&outbound)
            || self.initial_tags.contains(&first)
        {
            return Err(Error::Collision);
        }
        if self
            .active
            .values()
            .any(|s| slots.keys().any(|tag| s.owns(tag)))
        {
            return Err(Error::Collision);
        }
        self.initial_tags.extend([first, outbound]);
        self.highest = Some(id);
        self.active.insert(id, session);
        Ok(())
    }
    pub fn seal(
        &mut self,
        id: SessionId,
        cloves: &[Clove<'_>],
        ask: bool,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Outgoing<'_>, Error> {
        self.advance(now)?;
        self.active
            .get_mut(&id)
            .ok_or(Error::Generation)?
            .seal(cloves, ask, budget, wall, now)
    }
    pub fn contains(&self, id: SessionId) -> bool {
        self.active.contains_key(&id)
    }
    pub fn send_position(&self, id: SessionId) -> Option<super::Position> {
        self.active.get(&id).and_then(Existing::send_position)
    }
    pub fn can_send(&self, id: SessionId) -> bool {
        self.active.get(&id).is_some_and(Existing::can_send)
    }
    /// Send an encrypted termination control block and remove the generation
    /// from the active table. Retired initial tags remain recorded.
    pub fn terminate(
        &mut self,
        id: SessionId,
        budget: usize,
        now: Monotonic,
    ) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        let wire = self
            .active
            .get_mut(&id)
            .ok_or(Error::Generation)?
            .terminate(budget, now)?;
        self.active.remove(&id);
        Ok(wire)
    }
    pub fn request_status(&mut self, id: SessionId, now: Monotonic) -> Result<MessageId, Error> {
        self.advance(now)?;
        self.active
            .get_mut(&id)
            .ok_or(Error::Generation)?
            .request_status(now)
    }
    pub fn cancel_status(&mut self, id: SessionId, token: MessageId) -> bool {
        self.active
            .get_mut(&id)
            .is_some_and(|s| s.cancel_status(token))
    }
    pub fn control(
        &mut self,
        id: SessionId,
        control: super::Control,
        budget: usize,
        now: Monotonic,
    ) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        self.active
            .get_mut(&id)
            .ok_or(Error::Generation)?
            .control(control, budget, now)
    }
    /// Resolve a unique live owner before any AEAD attempt. Only an authenticated
    /// payload may expose its local generation to the delivery callback.
    pub fn open<T>(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(SessionId, Received<'_>) -> T,
    ) -> Result<T, Error> {
        self.advance(now)?;
        if message.kind() != Kind::Garlic {
            return Err(Error::Length);
        }
        let Payload::Garlic(body) = message.decode(wall).map_err(|_| Error::Length)? else {
            return Err(Error::Length);
        };
        let tag = body.first_chunk::<8>().ok_or(Error::Length)?;
        let mut owners = self.active.values_mut().filter(|s| s.owns(tag));
        let owner = owners.next().ok_or(Error::Authentication)?;
        if owners.next().is_some() {
            return Err(Error::Collision);
        }
        let id = owner.session;
        owner.open(message, wall, now, |received| consume(id, received))
    }
    /// Idle maintenance drains notifications before releasing expired slots.
    pub fn expire(&mut self, now: Monotonic) -> Result<Vec<(SessionId, Receipt)>, Error> {
        self.advance(now)?;
        let mut timeouts = Vec::new();
        for (&id, session) in &mut self.active {
            timeouts.extend(
                session
                    .expire(now)?
                    .into_iter()
                    .map(|receipt| (id, receipt)),
            );
        }
        self.active.retain(|_, session| session.receive.is_some());
        Ok(timeouts)
    }
    /// Explicit removal cancels pending receipts as well as queued responses.
    pub fn remove(&mut self, id: SessionId) -> bool {
        self.active.remove(&id).is_some()
    }
    pub fn shutdown(&mut self) {
        self.active.clear();
        self.initial_tags.clear();
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghosts_i2p_core::wire::MessageId;
    use zeroize::Zeroizing;
    #[test]
    fn ambiguous_live_tag_is_rejected_before_dispatch() {
        let mut table = Table::default();
        let now = Monotonic::from_micros(0);
        let wall = Timestamp::from_millis(100_000);
        let a = SessionId::MIN;
        let b = SessionId::new(2).unwrap();
        for (id, seed) in [(a, 1), (b, 2)] {
            table
                .install(Zeroizing::new([seed; 32]), Role::Responder, id, now)
                .unwrap();
        }
        let mut sender = Existing::new(Zeroizing::new([1; 32]), Role::Initiator, a, now).unwrap();
        let wire = sender.seal(&[], true, 32, wall, now).unwrap();
        let msg = Message::new(
            Kind::Garlic,
            MessageId::new(1),
            Timestamp::from_millis(110_000),
            wire.bytes(),
        )
        .unwrap();
        let tag = wire.bytes()[4..12].try_into().unwrap();
        let slots = &mut table
            .active
            .get_mut(&b)
            .unwrap()
            .receive
            .as_mut()
            .unwrap()
            .slots;
        let (_, step) = slots.pop_first().unwrap();
        slots.insert(tag, step);
        assert_eq!(
            table.open(&msg, wall, now, |_, _| panic!()),
            Err(Error::Collision)
        );
        table.remove(b);
        assert_eq!(table.open(&msg, wall, now, |id, _| id), Ok(a));
    }
}
