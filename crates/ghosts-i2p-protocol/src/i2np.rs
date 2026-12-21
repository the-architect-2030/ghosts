//! Bounded I2NP framing. One complete frame per input; no socket or handler
//! invocation. Compact inputs require the enclosing transport's frame boundary.
mod database;
pub use database::{
    Lookup, LookupKind, ReplyEncryption, SearchReply, Store, StoreRecord, StoreReply,
    database_store,
};
use ghosts_i2p_core::{
    time::Timestamp,
    wire::{ByteCursor, MessageId, TruncatedInput, TunnelId},
};
use ghosts_i2p_crypto::symmetric::hash::sha256;

pub const MAX_MESSAGE: usize = 62708;
pub const FULL_HEADER: usize = 16;
pub const MAX_PAYLOAD: usize = MAX_MESSAGE - FULL_HEADER;
/// Reference `I2NP_MESSAGE_CLOCK_SKEW`: messages may arrive up to 60 s late.
pub const CLOCK_SKEW_MS: u64 = 60_000;
/// Reference future horizon: three times the clock skew (180 s).
pub const FUTURE_SKEW_MS: u64 = 3 * CLOCK_SKEW_MS;

/// Result of the reference `I2NPMessage::IsExpired` time gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeStatus {
    Valid,
    Expired,
    Future,
}

/// Apply i2pd's I2NP freshness window: a message is usable from 180 s before
/// its expiration through 60 s after it. Both boundaries are inclusive, matching
/// `(ts > exp + skew) || (ts < exp - 3*skew)`. Saturating arithmetic treats a
/// timestamp near the u64 limit as valid rather than overflowing.
pub fn time_status(expires: Timestamp, now: Timestamp) -> TimeStatus {
    if now.millis() > expires.millis().saturating_add(CLOCK_SKEW_MS) {
        TimeStatus::Expired
    } else if expires.millis() > now.millis().saturating_add(FUTURE_SKEW_MS) {
        TimeStatus::Future
    } else {
        TimeStatus::Valid
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Oversized,
    Truncated,
    Length,
    Checksum,
    UnknownType(u8),
    Expired,
    Future,
    TimestampRange,
    InvalidTunnel,
    InvalidFlags,
    MessageIdMismatch,
    InvalidCount,
    UnsupportedStore(u8),
    InvalidRecord,
    StoreKeyMismatch,
    Compression,
    NestedGateway,
    UnsupportedPayload,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "I2NP: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<TruncatedInput> for Error {
    fn from(_: TruncatedInput) -> Self {
        Self::Truncated
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Full,
    /// NTCP2 and SSU2 use the same nine-byte header.
    Transport,
    /// Legacy short frames carry the message ID out of band.
    Short(MessageId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    DatabaseStore = 1,
    DatabaseLookup = 2,
    DatabaseSearchReply = 3,
    DeliveryStatus = 10,
    Garlic = 11,
    TunnelData = 18,
    TunnelGateway = 19,
    Data = 20,
    TunnelBuild = 21,
    TunnelBuildReply = 22,
    VariableTunnelBuild = 23,
    VariableTunnelBuildReply = 24,
    ShortTunnelBuild = 25,
    ShortTunnelBuildReply = 26,
    TunnelTest = 231,
}
impl TryFrom<u8> for Kind {
    type Error = Error;
    fn try_from(raw: u8) -> Result<Self, Error> {
        use Kind::*;
        Ok(match raw {
            1 => DatabaseStore,
            2 => DatabaseLookup,
            3 => DatabaseSearchReply,
            10 => DeliveryStatus,
            11 => Garlic,
            18 => TunnelData,
            19 => TunnelGateway,
            20 => Data,
            21 => TunnelBuild,
            22 => TunnelBuildReply,
            23 => VariableTunnelBuild,
            24 => VariableTunnelBuildReply,
            25 => ShortTunnelBuild,
            26 => ShortTunnelBuildReply,
            231 => TunnelTest,
            _ => return Err(Error::UnknownType(raw)),
        })
    }
}

/// A known type with checked framing. Body semantics are checked separately.
pub struct Message<'a> {
    kind: Kind,
    id: MessageId,
    expires: Timestamp,
    payload: &'a [u8],
}
impl<'a> Message<'a> {
    pub fn new(
        kind: Kind,
        id: MessageId,
        expires: Timestamp,
        payload: &'a [u8],
    ) -> Result<Self, Error> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::Oversized);
        }
        Ok(Self {
            kind,
            id,
            expires,
            payload,
        })
    }

    /// Read one self-delimiting full frame from an enclosing protocol.
    /// The caller must still validate the returned suffix. Compact formats
    /// cannot delimit themselves and therefore have no prefix API.
    pub fn parse_full_prefix(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let header = bytes.first_chunk::<FULL_HEADER>().ok_or(Error::Truncated)?;
        let size = usize::from(u16::from_be_bytes([header[13], header[14]]));
        if size > MAX_PAYLOAD {
            return Err(Error::Oversized);
        }
        let (frame, rest) = bytes
            .split_at_checked(FULL_HEADER + size)
            .ok_or(Error::Truncated)?;
        Ok((Self::parse(Format::Full, frame)?, rest))
    }

    pub fn parse(format: Format, bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::Oversized);
        }
        let mut c = ByteCursor::new(bytes);
        let kind = Kind::try_from(c.read_u8()?)?;
        let id = match format {
            Format::Short(id) => id,
            _ => MessageId::new(c.read_u32_be()?),
        };
        let expires = if format == Format::Full {
            let expires = Timestamp::from_millis(c.read_u64_be()?);
            let size = usize::from(c.read_u16_be()?);
            let checksum = c.read_u8()?;
            if c.remaining() != size {
                return Err(Error::Length);
            }
            if sha256(&bytes[FULL_HEADER..])[0] != checksum {
                return Err(Error::Checksum);
            }
            expires
        } else {
            Timestamp::from_millis(u64::from(c.read_u32_be()?) * 1000)
        };
        Self::new(kind, id, expires, &bytes[c.position()..])
    }

    /// Conversion to compact headers floors timestamps to whole seconds.
    pub fn encode(&self, format: Format) -> Result<Vec<u8>, Error> {
        let header = match format {
            Format::Full => FULL_HEADER,
            Format::Transport => 9,
            Format::Short(_) => 5,
        };
        let mut out = Vec::with_capacity(header + self.payload.len());
        out.push(self.kind as u8);
        if let Format::Short(id) = format {
            if self.id != id {
                return Err(Error::MessageIdMismatch);
            }
        } else {
            out.extend_from_slice(&self.id.value().to_be_bytes());
        }
        if format == Format::Full {
            out.extend_from_slice(&self.expires.millis().to_be_bytes());
            out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
            out.push(sha256(self.payload)[0]);
        } else {
            let secs = u32::try_from(self.expires.seconds()).map_err(|_| Error::TimestampRange)?;
            out.extend_from_slice(&secs.to_be_bytes());
        }
        out.extend_from_slice(self.payload);
        Ok(out)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn id(&self) -> MessageId {
        self.id
    }
    pub fn expires(&self) -> Timestamp {
        self.expires
    }
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Reference dispatch gate (`I2NPMessage::IsExpired`): up to 60 s late is
    /// accepted, more than 180 s into the future is rejected.
    pub fn check_time(&self, now: Timestamp) -> Result<(), Error> {
        match time_status(self.expires, now) {
            TimeStatus::Valid => Ok(()),
            TimeStatus::Expired => Err(Error::Expired),
            TimeStatus::Future => Err(Error::Future),
        }
    }

    /// Decode at most one layer. Build records remain opaque until M29+.
    pub fn decode(&self, now: Timestamp) -> Result<Payload<'a>, Error> {
        self.check_time(now)?;
        let mut c = ByteCursor::new(self.payload);
        let decoded = match self.kind {
            Kind::DeliveryStatus => Payload::DeliveryStatus {
                id: MessageId::new(c.read_u32_be()?),
                timestamp: Timestamp::from_millis(c.read_u64_be()?),
            },
            Kind::Data | Kind::Garlic => {
                let len = c.read_u32_be()? as usize;
                let body = c.read_bytes(len)?;
                if self.kind == Kind::Data {
                    Payload::Data(body)
                } else {
                    Payload::Garlic(body)
                }
            }
            Kind::TunnelData => Payload::TunnelData {
                tunnel: tunnel(&mut c)?,
                block: c.read_bytes(1024)?,
            },
            Kind::TunnelGateway => {
                let tunnel = tunnel(&mut c)?;
                let len = c.read_u16_be()?;
                let inner = Self::parse(Format::Full, c.read_bytes(len.into())?)?;
                inner.check_time(now)?;
                if inner.kind == Kind::TunnelGateway {
                    return Err(Error::NestedGateway);
                }
                Payload::TunnelGateway { tunnel, inner }
            }
            Kind::DatabaseSearchReply => Payload::SearchReply(SearchReply::parse(&mut c)?),
            Kind::DatabaseLookup => Payload::Lookup(Lookup::parse(&mut c)?),
            Kind::DatabaseStore => Payload::Store(Store::parse(&mut c)?),
            _ => return Err(Error::UnsupportedPayload),
        };
        c.finish().map_err(|_| Error::Length)?;
        Ok(decoded)
    }
}

fn tunnel(c: &mut ByteCursor<'_>) -> Result<TunnelId, Error> {
    let id = c.read_u32_be()?;
    if id == 0 {
        return Err(Error::InvalidTunnel);
    }
    Ok(TunnelId::new(id))
}

/// No Debug: encrypted lookup reply material may contain a session key.
pub enum Payload<'a> {
    DeliveryStatus {
        id: MessageId,
        timestamp: Timestamp,
    },
    Data(&'a [u8]),
    Garlic(&'a [u8]),
    TunnelData {
        tunnel: TunnelId,
        block: &'a [u8],
    },
    TunnelGateway {
        tunnel: TunnelId,
        inner: Message<'a>,
    },
    SearchReply(SearchReply),
    Lookup(Lookup<'a>),
    Store(Store<'a>),
}

pub fn delivery_status(id: MessageId, timestamp: Timestamp) -> [u8; 12] {
    let mut out = [0; 12];
    out[..4].copy_from_slice(&id.value().to_be_bytes());
    out[4..].copy_from_slice(&timestamp.millis().to_be_bytes());
    out
}

/// Data and Garlic share a u32 length frame. Garlic ciphertext is opaque.
pub fn length_frame(data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > MAX_PAYLOAD - 4 {
        return Err(Error::Oversized);
    }
    let mut out = Vec::with_capacity(data.len() + 4);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

pub fn tunnel_gateway(id: TunnelId, inner: &Message<'_>) -> Result<Vec<u8>, Error> {
    if id.value() == 0 {
        return Err(Error::InvalidTunnel);
    }
    if inner.kind == Kind::TunnelGateway {
        return Err(Error::NestedGateway);
    }
    if inner.payload.len() > MAX_PAYLOAD - 6 - FULL_HEADER {
        return Err(Error::Oversized);
    }
    let bytes = inner.encode(Format::Full)?;
    let mut out = Vec::with_capacity(6 + bytes.len());
    out.extend_from_slice(&id.value().to_be_bytes());
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(out)
}

pub fn tunnel_data(id: TunnelId, block: &[u8; 1024]) -> Result<[u8; 1028], Error> {
    if id.value() == 0 {
        return Err(Error::InvalidTunnel);
    }
    let mut out = [0; 1028];
    out[..4].copy_from_slice(&id.value().to_be_bytes());
    out[4..].copy_from_slice(block);
    Ok(out)
}
