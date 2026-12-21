//! Parse already decrypted garlic plaintext. Never infer encryption or session
//! type from input bytes. The caller authenticates and authorizes delivery.
pub mod replies;
pub mod tagged;
use ghosts_i2p_core::{
    time::Timestamp,
    wire::{ByteCursor, DestinationHash, RouterHash, TruncatedInput, TunnelId},
};
use ghosts_i2p_protocol::i2np::{self, Format, MAX_MESSAGE, Message};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Length,
    Flags,
    Address,
    Certificate,
    Duplicate,
    Capacity,
    Time,
    Message(i2np::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "garlic: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<TruncatedInput> for Error {
    fn from(_: TruncatedInput) -> Self {
        Self::Truncated
    }
}
impl From<i2np::Error> for Error {
    fn from(e: i2np::Error) -> Self {
        Self::Message(e)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Local,
    Destination(DestinationHash),
    Router(RouterHash),
    Tunnel { gateway: RouterHash, id: TunnelId },
}

fn instructions(c: &mut ByteCursor<'_>) -> Result<Delivery, Error> {
    let flags = c.read_u8()?;
    // No encrypted, delayed or reserved instructions in this subset.
    if flags & !0x60 != 0 {
        return Err(Error::Flags);
    }
    if flags == 0 {
        return Ok(Delivery::Local);
    }
    let hash = c.read_array::<32>()?;
    if hash == [0; 32] {
        return Err(Error::Address);
    }
    Ok(match flags {
        0x20 => Delivery::Destination(DestinationHash::from_bytes(hash)),
        0x40 => Delivery::Router(RouterHash::from_bytes(hash)),
        _ => {
            // Garlic places the gateway hash BEFORE the tunnel ID.
            let id = TunnelId::new(c.read_u32_be()?);
            if id.value() == 0 {
                return Err(Error::Address);
            }
            Delivery::Tunnel {
                gateway: RouterHash::from_bytes(hash),
                id,
            }
        }
    })
}

pub struct Clove<'a> {
    pub delivery: Delivery,
    pub message: Message<'a>,
}

/// One externally delimited ECIES clove block. No legacy suffix is expected.
pub fn modern(bytes: &[u8], now: Timestamp) -> Result<Clove<'_>, Error> {
    let mut c = ByteCursor::new(bytes);
    let delivery = instructions(&mut c)?;
    let message = Message::parse(Format::Transport, c.read_bytes(c.remaining())?)?;
    message.check_time(now)?;
    Ok(Clove { delivery, message })
}

pub struct LegacyClove<'a> {
    pub clove: Clove<'a>,
    pub id: u32,
    pub expires: Timestamp,
}
pub struct Bundle<'a> {
    pub cloves: Vec<LegacyClove<'a>>,
    pub id: u32,
    pub expires: Timestamp,
}
fn certificate(c: &mut ByteCursor<'_>) -> Result<(), Error> {
    if c.read_array::<3>()? != [0; 3] {
        return Err(Error::Certificate);
    }
    Ok(())
}
fn expiration(c: &mut ByteCursor<'_>, now: Timestamp) -> Result<Timestamp, Error> {
    let end = Timestamp::from_millis(c.read_u64_be()?);
    if ghosts_i2p_protocol::i2np::time_status(end, now)
        != ghosts_i2p_protocol::i2np::TimeStatus::Valid
    {
        return Err(Error::Time);
    }
    Ok(end)
}

/// Exact legacy payload, excluding AES framing and padding. Validate every
/// clove and the final trailer before returning any borrowed messages.
pub fn legacy(bytes: &[u8], now: Timestamp) -> Result<Bundle<'_>, Error> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::Length);
    }
    let mut c = ByteCursor::new(bytes);
    let count = usize::from(c.read_u8()?);
    // Each clove needs at least flag + full header + ID + time + null cert.
    if count == 0 || c.remaining() < count * 32 + 15 {
        return Err(Error::Length);
    }
    let mut cloves = Vec::with_capacity(count);
    let mut ids = BTreeSet::new();
    for _ in 0..count {
        let delivery = instructions(&mut c)?;
        let (message, rest) = Message::parse_full_prefix(&bytes[c.position()..])?;
        message.check_time(now)?;
        c.read_bytes(c.remaining() - rest.len())?;
        let id = c.read_u32_be()?;
        if !ids.insert(id) {
            return Err(Error::Duplicate);
        }
        let expires = expiration(&mut c, now)?;
        certificate(&mut c)?;
        cloves.push(LegacyClove {
            clove: Clove { delivery, message },
            id,
            expires,
        });
    }
    certificate(&mut c)?;
    let id = c.read_u32_be()?;
    let expires = expiration(&mut c, now)?;
    if !c.is_empty() {
        return Err(Error::Length);
    }
    Ok(Bundle {
        cloves,
        id,
        expires,
    })
}

/// Per-session duplicate filter for authenticated legacy plaintext. Bundle and
/// clove identifiers occupy different namespaces. Never evict a live ID.
pub struct LegacyReceiver {
    seen: BTreeMap<LegacyId, Timestamp>,
    capacity: usize,
    clock: Timestamp,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LegacyId {
    Bundle(u32),
    Clove(u32),
}
impl LegacyReceiver {
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if !(2..=4096).contains(&capacity) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            seen: BTreeMap::new(),
            capacity,
            clock: Timestamp::from_millis(0),
        })
    }
    /// Validate the complete bundle before recording any of its IDs. Refuse
    /// wall-clock rollback so expiry cleanup cannot make old input valid again.
    pub fn receive<'a>(&mut self, bytes: &'a [u8], now: Timestamp) -> Result<Bundle<'a>, Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        let bundle = legacy(bytes, now)?;
        for item in &bundle.cloves {
            item.clove.local_status(now)?;
        }
        if now > self.clock {
            self.clock = now;
            self.seen.retain(|_, until| *until > now);
        }
        let ids = std::iter::once((LegacyId::Bundle(bundle.id), bundle.expires)).chain(
            bundle
                .cloves
                .iter()
                .map(|c| (LegacyId::Clove(c.id), c.expires)),
        );
        if ids.clone().any(|(id, _)| self.seen.contains_key(&id)) {
            return Err(Error::Duplicate);
        }
        if self.seen.len() + 1 + bundle.cloves.len() > self.capacity {
            return Err(Error::Capacity);
        }
        self.seen.extend(ids);
        Ok(bundle)
    }
}

/// Extract only a local DeliveryStatus body. The outer I2NP ID is unrelated
/// to the receipt token. A forwarded status belongs to another destination.
impl Clove<'_> {
    pub fn local_status(
        &self,
        wall: Timestamp,
    ) -> Result<Option<ghosts_i2p_core::wire::MessageId>, Error> {
        if self.delivery != Delivery::Local || self.message.kind() != i2np::Kind::DeliveryStatus {
            return Ok(None);
        }
        let i2np::Payload::DeliveryStatus { id, timestamp } = self.message.decode(wall)? else {
            return Err(Error::Message(i2np::Error::UnsupportedPayload));
        };
        if timestamp.millis().abs_diff(wall.millis()) > 60_000 {
            return Err(Error::Time);
        }
        Ok(Some(id))
    }
}

/// Encode one modern delivery instruction and compact I2NP message, without
/// a ratchet block header. Reject expiries lost to whole-second conversion.
pub fn encode_modern(
    clove: &Clove<'_>,
    wall: Timestamp,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    clove.message.check_time(wall)?;
    if clove.message.expires().seconds() <= wall.seconds() {
        return Err(Error::Time);
    }
    clove.local_status(wall)?;
    let route = route(clove.delivery)?;
    let len = route.len() + 9 + clove.message.payload().len();
    if len > MAX_MESSAGE {
        return Err(Error::Length);
    }
    let mut body = zeroize::Zeroizing::new(Vec::with_capacity(len));
    body.extend_from_slice(&route);
    let compact = zeroize::Zeroizing::new(clove.message.encode(Format::Transport)?);
    body.extend_from_slice(&compact);
    Ok(body)
}
fn route(delivery: Delivery) -> Result<Vec<u8>, Error> {
    let (flags, hash, id) = match &delivery {
        Delivery::Local => (0, None, None),
        Delivery::Router(r) => (0x40, Some(r.as_bytes()), None),
        Delivery::Destination(d) => (0x20, Some(d.as_bytes()), None),
        Delivery::Tunnel { gateway, id } => (0x60, Some(gateway.as_bytes()), Some(*id)),
    };
    if hash.is_some_and(|h| h == &[0; 32]) || id.is_some_and(|i| i.value() == 0) {
        return Err(Error::Address);
    }
    let mut body = Vec::with_capacity(37);
    body.push(flags);
    if let Some(hash) = hash {
        body.extend_from_slice(hash);
    }
    if let Some(id) = id {
        body.extend_from_slice(&id.value().to_be_bytes());
    }
    Ok(body)
}

/// Serialize exact legacy plaintext with full I2NP headers and null certificates.
pub fn encode_legacy(
    bundle: &Bundle<'_>,
    wall: Timestamp,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    encode_with_receipt(bundle, None, wall)
}
fn encode_with_receipt(
    bundle: &Bundle<'_>,
    receipt: Option<&LegacyClove<'_>>,
    wall: Timestamp,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
    if bundle.cloves.is_empty() || bundle.cloves.len() > 255 - usize::from(receipt.is_some()) {
        return Err(Error::Length);
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(MAX_MESSAGE));
    out.push((bundle.cloves.len() + usize::from(receipt.is_some())) as u8);
    for item in receipt.into_iter().chain(&bundle.cloves) {
        let path = route(item.clove.delivery)?;
        item.clove.local_status(wall)?;
        if out.len() + path.len() + i2np::FULL_HEADER + item.clove.message.payload().len() + 30
            > MAX_MESSAGE
        {
            return Err(Error::Length);
        }
        out.extend_from_slice(&path);
        let frame = zeroize::Zeroizing::new(item.clove.message.encode(Format::Full)?);
        out.extend_from_slice(&frame);
        out.extend_from_slice(&item.id.to_be_bytes());
        out.extend_from_slice(&item.expires.millis().to_be_bytes());
        out.extend_from_slice(&[0; 3]);
    }
    out.extend_from_slice(&[0; 3]);
    out.extend_from_slice(&bundle.id.to_be_bytes());
    out.extend_from_slice(&bundle.expires.millis().to_be_bytes());
    legacy(&out, wall)?;
    Ok(out)
}
