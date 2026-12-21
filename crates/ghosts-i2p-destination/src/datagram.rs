//! M40 datagram formats, shared I2P Data message envelope and bounded session
//! table. No sockets, automatic dispatch or clearnet paths.
use ghosts_i2p_core::{
    compression::{CompressionLevel, gunzip, gzip_compress},
    time::Timestamp,
    wire::DestinationHash,
};
use ghosts_i2p_protocol::identity::{IdentityEx, PrivateKeys};
use std::{collections::BTreeMap, time::Duration};

pub const PROTOCOL_STREAMING: u8 = 6;
pub const PROTOCOL_DATAGRAM: u8 = 17;
pub const PROTOCOL_RAW: u8 = 18;
pub const PROTOCOL_DATAGRAM2: u8 = 19;
pub const PROTOCOL_DATAGRAM3: u8 = 20;
pub const MAX_DATAGRAM_SIZE: usize = 32768;
pub const MAX_SESSIONS: usize = 1024;
pub const MAX_SEND_QUEUE: usize = 64;
pub const SESSION_IDLE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Compression,
    Unsupported,
    UnsupportedProtocol,
    Identity,
    Signature,
    SenderMismatch,
    TooLarge,
    Capacity,
    Clock,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "datagram: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataMessage {
    pub from_port: u16,
    pub to_port: u16,
    pub protocol: u8,
    pub payload: Vec<u8>,
}

/// Build an I2NP Data payload: 4-byte length + gzip member whose MTIME bytes
/// carry from/to ports and whose OS byte carries the protocol selector.
pub fn encode_data_message(
    from_port: u16,
    to_port: u16,
    protocol: u8,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    if !matches!(
        protocol,
        PROTOCOL_STREAMING
            | PROTOCOL_DATAGRAM
            | PROTOCOL_RAW
            | PROTOCOL_DATAGRAM2
            | PROTOCOL_DATAGRAM3
    ) || payload.len() > MAX_DATAGRAM_SIZE
    {
        return Err(if payload.len() > MAX_DATAGRAM_SIZE {
            Error::TooLarge
        } else {
            Error::UnsupportedProtocol
        });
    }
    let mut gzip = gzip_compress(payload, CompressionLevel::Default);
    if gzip.len() < 10 {
        return Err(Error::Compression);
    }
    gzip[4..6].copy_from_slice(&from_port.to_be_bytes());
    gzip[6..8].copy_from_slice(&to_port.to_be_bytes());
    gzip[9] = protocol;
    let length = u32::try_from(gzip.len()).map_err(|_| Error::TooLarge)?;
    let mut out = Vec::with_capacity(4 + gzip.len());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&gzip);
    Ok(out)
}

pub fn decode_data_message(input: &[u8], max_output: usize) -> Result<DataMessage, Error> {
    if input.len() < 14 {
        return Err(Error::Length);
    }
    let length = usize::try_from(u32::from_be_bytes(input[..4].try_into().expect("prefix")))
        .map_err(|_| Error::Length)?;
    if length != input.len() - 4 || length < 18 {
        return Err(Error::Length);
    }
    let gzip = &input[4..];
    if gzip[0] != 0x1f || gzip[1] != 0x8b || gzip[2] != 8 {
        return Err(Error::Compression);
    }
    let from_port = u16::from_be_bytes([gzip[4], gzip[5]]);
    let to_port = u16::from_be_bytes([gzip[6], gzip[7]]);
    let protocol = gzip[9];
    if !matches!(
        protocol,
        PROTOCOL_STREAMING
            | PROTOCOL_DATAGRAM
            | PROTOCOL_RAW
            | PROTOCOL_DATAGRAM2
            | PROTOCOL_DATAGRAM3
    ) {
        return Err(Error::UnsupportedProtocol);
    }
    let payload =
        gunzip(gzip, max_output.min(MAX_DATAGRAM_SIZE)).map_err(|_| Error::Compression)?;
    Ok(DataMessage {
        from_port,
        to_port,
        protocol,
        payload,
    })
}

/// Explicitly unauthenticated raw datagram payload.
pub struct RawDatagram {
    pub payload: Vec<u8>,
}
pub fn decode_raw(payload: &[u8]) -> Result<RawDatagram, Error> {
    if payload.len() > MAX_DATAGRAM_SIZE {
        return Err(Error::TooLarge);
    }
    Ok(RawDatagram {
        payload: payload.to_vec(),
    })
}

/// Authenticated sender datagram (repliable v1 or datagram2).
pub struct SignedDatagram {
    pub sender: DestinationHash,
    pub payload: Vec<u8>,
}

/// Repliable v1: IdentityEx || signature || payload; signature covers payload.
pub fn encode_datagram1(keys: &PrivateKeys, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_DATAGRAM_SIZE {
        return Err(Error::TooLarge);
    }
    let identity = keys.identity().to_bytes();
    let signature = keys.sign(payload);
    let mut out = Vec::with_capacity(identity.len() + 64 + payload.len());
    out.extend_from_slice(&identity);
    out.extend_from_slice(&signature);
    out.extend_from_slice(payload);
    Ok(out)
}
pub fn decode_datagram1(body: &[u8]) -> Result<SignedDatagram, Error> {
    let (identity, used) = IdentityEx::from_bytes(body).map_err(|_| Error::Identity)?;
    let signature_len = identity.signature_len().map_err(|_| Error::Identity)?;
    let header = used.checked_add(signature_len).ok_or(Error::Length)?;
    if header > body.len() || body.len() - header > MAX_DATAGRAM_SIZE {
        return Err(Error::Length);
    }
    let signature = &body[used..header];
    let payload = &body[header..];
    if !identity
        .verify(payload, signature)
        .map_err(|_| Error::Identity)?
    {
        return Err(Error::Signature);
    }
    Ok(SignedDatagram {
        sender: DestinationHash::from_bytes(*identity.ident_hash().as_bytes()),
        payload: payload.to_vec(),
    })
}

/// Datagram2: IdentityEx || flags(2) || payload || signature, where the
/// signature covers recipient hash || flags || payload. Offline/options flags
/// are explicitly unsupported and fail closed.
pub fn encode_datagram2(
    keys: &PrivateKeys,
    recipient: &DestinationHash,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_DATAGRAM_SIZE {
        return Err(Error::TooLarge);
    }
    let flags = [0u8, 2u8];
    let mut signed = Vec::with_capacity(32 + 2 + payload.len());
    signed.extend_from_slice(recipient.as_bytes());
    signed.extend_from_slice(&flags);
    signed.extend_from_slice(payload);
    let signature = keys.sign(&signed);
    let identity = keys.identity().to_bytes();
    let mut out = Vec::with_capacity(identity.len() + 2 + payload.len() + 64);
    out.extend_from_slice(&identity);
    out.extend_from_slice(&flags);
    out.extend_from_slice(payload);
    out.extend_from_slice(&signature);
    Ok(out)
}
pub fn decode_datagram2(body: &[u8], recipient: &DestinationHash) -> Result<SignedDatagram, Error> {
    let (identity, used) = IdentityEx::from_bytes(body).map_err(|_| Error::Identity)?;
    let signature_len = identity.signature_len().map_err(|_| Error::Identity)?;
    let header = used.checked_add(2).ok_or(Error::Length)?;
    let end = body.len().checked_sub(signature_len).ok_or(Error::Length)?;
    if header > end || end - header > MAX_DATAGRAM_SIZE {
        return Err(Error::Length);
    }
    let flags = &body[used..header];
    if flags[1] & 0x30 != 0 {
        return Err(Error::Unsupported);
    }
    let signature = &body[end..];
    let payload = &body[header..end];
    let mut signed = Vec::with_capacity(32 + end - used);
    signed.extend_from_slice(recipient.as_bytes());
    signed.extend_from_slice(&body[used..end]);
    if !identity
        .verify(&signed, signature)
        .map_err(|_| Error::Identity)?
    {
        return Err(Error::Signature);
    }
    Ok(SignedDatagram {
        sender: DestinationHash::from_bytes(*identity.ident_hash().as_bytes()),
        payload: payload.to_vec(),
    })
}

/// Datagram3: sender hash(32) || flags(2) || payload. Authentication comes
/// from the enclosing ratchet session; the caller must supply the proven
/// sender hash and it must match the body.
pub fn encode_datagram3(sender: &DestinationHash, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_DATAGRAM_SIZE {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(34 + payload.len());
    out.extend_from_slice(sender.as_bytes());
    out.extend_from_slice(&[0, 3]);
    out.extend_from_slice(payload);
    Ok(out)
}
pub fn decode_datagram3(
    body: &[u8],
    authenticated: &DestinationHash,
) -> Result<SignedDatagram, Error> {
    if body.len() < 34 || body.len() - 34 > MAX_DATAGRAM_SIZE {
        return Err(Error::Length);
    }
    if &body[..32] != authenticated.as_bytes() {
        return Err(Error::SenderMismatch);
    }
    if body[33] & 0x10 != 0 {
        return Err(Error::Unsupported);
    }
    Ok(SignedDatagram {
        sender: *authenticated,
        payload: body[34..].to_vec(),
    })
}

/// Bounded per-peer datagram session accounting (idle 600 s, queue 64).
pub struct DatagramSessions {
    clock: Timestamp,
    sessions: BTreeMap<DestinationHash, Session>,
}
struct Session {
    version: u8,
    seen: Timestamp,
    queued: usize,
}
impl DatagramSessions {
    pub fn new() -> Self {
        Self {
            clock: Timestamp::from_millis(0),
            sessions: BTreeMap::new(),
        }
    }
    pub fn observe(
        &mut self,
        peer: DestinationHash,
        version: u8,
        now: Timestamp,
    ) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Clock);
        }
        if !(1..=3).contains(&version) {
            return Err(Error::Unsupported);
        }
        self.clock = now;
        self.expire(now);
        if !self.sessions.contains_key(&peer) && self.sessions.len() >= MAX_SESSIONS {
            return Err(Error::Capacity);
        }
        self.sessions
            .entry(peer)
            .and_modify(|s| {
                s.version = version;
                s.seen = now;
            })
            .or_insert(Session {
                version,
                seen: now,
                queued: 0,
            });
        Ok(())
    }
    pub fn queue(&mut self, peer: &DestinationHash) -> Result<(), Error> {
        let s = self.sessions.get_mut(peer).ok_or(Error::Length)?;
        if s.queued >= MAX_SEND_QUEUE {
            return Err(Error::Capacity);
        }
        s.queued += 1;
        Ok(())
    }
    pub fn dequeue(&mut self, peer: &DestinationHash) -> bool {
        if let Some(s) = self.sessions.get_mut(peer)
            && s.queued > 0
        {
            s.queued -= 1;
            return true;
        }
        false
    }
    pub fn expire(&mut self, now: Timestamp) -> usize {
        let before = self.sessions.len();
        let cutoff = now
            .millis()
            .saturating_sub(u64::try_from(SESSION_IDLE.as_millis()).unwrap_or(u64::MAX));
        self.sessions.retain(|_, s| s.seen.millis() >= cutoff);
        before - self.sessions.len()
    }
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
    pub fn version(&self, peer: &DestinationHash) -> Option<u8> {
        self.sessions.get(peer).map(|s| s.version)
    }
    pub fn queued(&self, peer: &DestinationHash) -> usize {
        self.sessions.get(peer).map_or(0, |s| s.queued)
    }
}
impl Default for DatagramSessions {
    fn default() -> Self {
        Self::new()
    }
}
