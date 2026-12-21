//! One local clove per envelope. Select the mode from trusted context.
//! Noise N provides confidentiality to a router, not sender identity.
pub mod lookup;
use crate::garlic::{self, Clove, Delivery};
use ghosts_i2p_core::time::{Monotonic, Timestamp};
use ghosts_i2p_crypto::{
    modern::x25519::{X25519Private, X25519Public},
    noise::init_noise_n,
    symmetric::chacha::{aead_decrypt, aead_encrypt},
};
use ghosts_i2p_protocol::i2np::{Kind, MAX_PAYLOAD, Message, Payload};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Authentication,
    Entropy,
    Length,
    Invalid,
    Replay,
    Time,
    Capacity,
    Collision,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "one-way garlic: {self:?}")
    }
}
impl std::error::Error for Error {}

pub(super) fn encode(
    message: Message<'_>,
    wall: Timestamp,
    router: bool,
    budget: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let clove = Clove {
        delivery: Delivery::Local,
        message,
    };
    encode_cloves(&[clove], wall, router, budget)
}

/// Frame one or more modern garlic cloves with an optional DateTime block.
/// Used by destination NS payloads that attach a LeaseSet clove ahead of data.
pub(crate) fn encode_cloves(
    cloves: &[Clove<'_>],
    wall: Timestamp,
    router: bool,
    budget: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if cloves.is_empty() {
        return Err(Error::Invalid);
    }
    let datetime: usize = if router { 7 } else { 0 };
    let mut bodies = Vec::with_capacity(cloves.len());
    let mut len = datetime;
    for clove in cloves {
        let body = garlic::encode_modern(clove, wall).map_err(|_| Error::Invalid)?;
        len = len.checked_add(3 + body.len()).ok_or(Error::Length)?;
        bodies.push(body);
    }
    let overhead = if router { 52 } else { 28 };
    if len + overhead > budget.min(MAX_PAYLOAD) {
        return Err(Error::Length);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    if router {
        let secs = u32::try_from(wall.seconds()).map_err(|_| Error::Time)?;
        out.extend_from_slice(&[0, 0, 4]);
        out.extend_from_slice(&secs.to_be_bytes());
    }
    for body in bodies {
        out.push(11);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
    }
    Ok(out)
}
fn frame(prefix: &[u8], cipher: &[u8]) -> Vec<u8> {
    let len = prefix.len() + cipher.len();
    let mut wire = Vec::with_capacity(4 + len);
    wire.extend_from_slice(&(len as u32).to_be_bytes());
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(cipher);
    wire
}
fn parts<'a, const N: usize>(
    outer: &Message<'a>,
    wall: Timestamp,
) -> Result<(&'a [u8; N], &'a [u8]), Error> {
    if outer.kind() != ghosts_i2p_protocol::i2np::Kind::Garlic {
        return Err(Error::Invalid);
    }
    let Payload::Garlic(data) = outer.decode(wall).map_err(|_| Error::Invalid)? else {
        return Err(Error::Invalid);
    };
    let (prefix, cipher) = data.split_first_chunk().ok_or(Error::Length)?;
    if cipher.len() < 16 {
        return Err(Error::Length);
    }
    Ok((prefix, cipher))
}
pub(super) fn local(plain: &[u8], wall: Timestamp) -> Result<(Option<u32>, Message<'_>), Error> {
    let mut blocks = super::parse(plain, wall).map_err(|_| Error::Invalid)?;
    if blocks.cloves.len() != 1
        || blocks.ack_requested
        || !blocks.acknowledgements.is_empty()
        || blocks.forward.is_some()
        || blocks.reverse.is_some()
    {
        return Err(Error::Invalid);
    }
    let clove = blocks.cloves.pop().ok_or(Error::Invalid)?;
    if clove.delivery != Delivery::Local {
        return Err(Error::Invalid);
    }
    clove.local_status(wall).map_err(|_| Error::Invalid)?;
    Ok((blocks.datetime, clove.message))
}

/// Handshake payload parser: accept DateTime/control blocks and one or more
/// Local/Destination cloves. Returns the last non-DatabaseStore clove (the
/// application message) when a LeaseSet clove is attached ahead of it.
pub(super) fn handshake_local(
    plain: &[u8],
    wall: Timestamp,
) -> Result<(Option<u32>, Message<'_>), Error> {
    let mut blocks = super::parse(plain, wall).map_err(|_| Error::Invalid)?;
    if blocks.cloves.is_empty() {
        return Err(Error::Invalid);
    }
    for clove in &blocks.cloves {
        if !matches!(clove.delivery, Delivery::Local | Delivery::Destination(_)) {
            return Err(Error::Invalid);
        }
        clove.local_status(wall).map_err(|_| Error::Invalid)?;
    }
    let index = blocks
        .cloves
        .iter()
        .rposition(|clove| clove.message.kind() != ghosts_i2p_protocol::i2np::Kind::DatabaseStore)
        .unwrap_or(0);
    let clove = blocks.cloves.swap_remove(index);
    clove.local_status(wall).map_err(|_| Error::Invalid)?;
    Ok((blocks.datetime, clove.message))
}

/// Import a fresh key/tag pair exactly once per endpoint. The nonce is fixed.
pub struct ReplyKey {
    key: Zeroizing<[u8; 32]>,
    tag: [u8; 8],
}
impl ReplyKey {
    pub fn new(key: Zeroizing<[u8; 32]>, tag: [u8; 8]) -> Result<Self, Error> {
        if *key == [0; 32] || tag == [0; 8] {
            return Err(Error::Invalid);
        }
        Ok(Self { key, tag })
    }
    /// Consume the key even if construction fails. Budget includes Garlic length.
    pub fn seal(
        self,
        message: Message<'_>,
        wall: Timestamp,
        budget: usize,
    ) -> Result<Vec<u8>, Error> {
        let plain = encode(message, wall, false, budget)?;
        let cipher = aead_encrypt(&self.key, &[0; 12], &self.tag, &plain)
            .map_err(|_| Error::Authentication)?;
        Ok(frame(&self.tag, &cipher))
    }
    pub fn expect(self, now: Monotonic, until: Monotonic) -> Result<PendingReply, Error> {
        if until <= now {
            return Err(Error::Time);
        }
        Ok(PendingReply {
            key: Some(self),
            last: now,
            until,
        })
    }
}
pub struct PendingReply {
    key: Option<ReplyKey>,
    last: Monotonic,
    until: Monotonic,
}
impl PendingReply {
    /// Return true once the key is spent or expired, wiping it on timeout.
    pub fn expire(&mut self, now: Monotonic) -> Result<bool, Error> {
        if now < self.last {
            return Err(Error::Time);
        }
        self.last = now;
        if now >= self.until {
            self.key = None;
        }
        Ok(self.key.is_none())
    }
    pub fn open<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Message<'_>) -> T,
    ) -> Result<T, Error> {
        if self.expire(now)? {
            return Err(if now >= self.until {
                Error::Time
            } else {
                Error::Replay
            });
        }
        let key = self.key.as_ref().ok_or(Error::Replay)?;
        let (tag, cipher) = parts::<8>(outer, wall)?;
        if tag != &key.tag {
            return Err(Error::Authentication);
        }
        let plain = Zeroizing::new(
            aead_decrypt(&key.key, &[0; 12], tag, cipher).map_err(|_| Error::Authentication)?,
        );
        self.key = None;
        let (date, message) = local(&plain, wall)?;
        if date.is_some() {
            return Err(Error::Invalid);
        }
        Ok(consume(message))
    }
}

// RouterContext::HandleCloveI2NPMessage (38bf40e0). Restrict this to
// router delivery: a forwarded encrypted receipt can legitimately be Garlic.
fn check_router_clove(message: &Message<'_>) -> Result<(), Error> {
    match message.kind() {
        Kind::Garlic => Err(Error::Invalid),
        // Tunnel tests carry a four-byte ID and an eight-byte timestamp.
        Kind::TunnelTest if message.payload().len() < 12 => Err(Error::Invalid),
        _ => Ok(()),
    }
}

/// Generate a fresh ephemeral key for each independent Noise N message.
pub fn seal_router(
    peer: &X25519Public,
    message: Message<'_>,
    wall: Timestamp,
    budget: usize,
) -> Result<Vec<u8>, Error> {
    check_router_clove(&message)?;
    let plain = encode(message, wall, true, budget)?;
    seal_router_plain(peer, &plain)
}

fn seal_router_plain(peer: &X25519Public, plain: &[u8]) -> Result<Vec<u8>, Error> {
    let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
    let public = ephemeral.public_key();
    let secret = ephemeral
        .diffie_hellman(peer)
        .ok_or(Error::Authentication)?;
    let mut state = init_noise_n(peer.as_bytes());
    state.mix_hash(public.as_bytes());
    state.mix_key(secret.as_bytes());
    let cipher = state
        .encrypt_and_hash(plain)
        .map_err(|_| Error::Authentication)?;
    Ok(frame(public.as_bytes(), &cipher))
}

/// Keep a single cache for the lifetime of the router key. No persistence.
pub struct RouterReceiver {
    key: X25519Private,
    seen: BTreeMap<[u8; 32], u64>,
    last: Timestamp,
}
impl RouterReceiver {
    pub fn new(key: X25519Private) -> Self {
        Self {
            key,
            seen: BTreeMap::new(),
            last: Timestamp::from_millis(0),
        }
    }
    pub fn open<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        consume: impl FnOnce(Message<'_>) -> T,
    ) -> Result<T, Error> {
        if wall < self.last {
            return Err(Error::Time);
        }
        self.last = wall;
        let (ephemeral, cipher) = parts::<32>(outer, wall)?;
        self.seen.retain(|_, end| wall.seconds() <= *end);
        if self.seen.contains_key(ephemeral) {
            return Err(Error::Replay);
        }
        if self.seen.len() >= 1024 {
            return Err(Error::Capacity);
        }
        let secret = self
            .key
            .diffie_hellman(&X25519Public::from_bytes(*ephemeral))
            .ok_or(Error::Authentication)?;
        let mut state = init_noise_n(self.key.public_key().as_bytes());
        state.mix_hash(ephemeral);
        state.mix_key(secret.as_bytes());
        let plain = Zeroizing::new(
            state
                .decrypt_and_hash(cipher)
                .map_err(|_| Error::Authentication)?,
        );
        let (date, message) = local(&plain, wall)?;
        let date = date.ok_or(Error::Invalid)?;
        check_router_clove(&message)?;
        self.seen.insert(*ephemeral, u64::from(date) + 60);
        Ok(consume(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghosts_i2p_core::wire::MessageId;
    #[test]
    fn authenticated_invalid_plaintext_spends_reply() {
        let wall = Timestamp::from_millis(1_000);
        let now = Monotonic::from_micros(0);
        let mut pending = ReplyKey::new(Zeroizing::new([7; 32]), [4; 8])
            .unwrap()
            .expect(now, Monotonic::from_micros(1))
            .unwrap();
        let cipher = aead_encrypt(&[7; 32], &[0; 12], &[4; 8], &[9, 0, 1, 0]).unwrap();
        let wire = frame(&[4; 8], &cipher);
        let outer = Message::new(
            Kind::Garlic,
            MessageId::new(1),
            Timestamp::from_millis(2_000),
            &wire,
        )
        .unwrap();
        assert_eq!(
            pending.open(&outer, wall, now, |_| panic!()),
            Err(Error::Invalid)
        );
        assert_eq!(pending.expire(now), Ok(true));
    }
    #[test]
    fn router_checks_clove_before_dispatch() {
        let wall = Timestamp::from_millis(100_000);
        let end = Timestamp::from_millis(120_000);
        let key = X25519Private::from_bytes(&[3; 32]);
        let peer = key.public_key();
        let mut rx = RouterReceiver::new(key);
        let message =
            |kind, len| Message::new(kind, MessageId::new(1), end, &[0; 12][..len]).unwrap();
        // Construct authenticated input independently of the outbound policy.
        for (kind, len) in
            std::iter::once((Kind::Garlic, 4)).chain((0..12).map(|n| (Kind::TunnelTest, n)))
        {
            let plain = encode(message(kind, len), wall, true, 128).unwrap();
            let wire = seal_router_plain(&peer, &plain).unwrap();
            let outer = Message::new(Kind::Garlic, MessageId::new(2), end, &wire).unwrap();
            assert_eq!(
                rx.open(&outer, wall, |_| panic!("invalid clove dispatched")),
                Err(Error::Invalid)
            );
            assert_eq!(
                seal_router(&peer, message(kind, len), wall, 128),
                Err(Error::Invalid)
            );
        }
        assert!(rx.seen.is_empty());
        let wire = seal_router(&peer, message(Kind::TunnelTest, 12), wall, 128).unwrap();
        let outer = Message::new(Kind::Garlic, MessageId::new(2), end, &wire).unwrap();
        assert_eq!(rx.open(&outer, wall, |m| m.kind()), Ok(Kind::TunnelTest));
    }
    #[test]
    fn full_replay_cache_never_evicts_live_entries() {
        let wall = Timestamp::from_millis(100_000);
        let key = X25519Private::from_bytes(&[3; 32]);
        let end = Timestamp::from_millis(120_000);
        let msg = Message::new(Kind::Data, MessageId::new(1), end, &[0; 4]).unwrap();
        let wire = seal_router(&key.public_key(), msg, wall, 128).unwrap();
        let outer = Message::new(Kind::Garlic, MessageId::new(2), end, &wire).unwrap();
        let mut rx = RouterReceiver::new(key);
        for n in 0..1024u32 {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            rx.seen.insert(id, 100);
        }
        assert_eq!(rx.open(&outer, wall, |_| panic!()), Err(Error::Capacity));
        rx.open(&outer, Timestamp::from_millis(101_000), |_| ())
            .unwrap();
        assert_eq!(rx.seen.len(), 1);
    }
}
