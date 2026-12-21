//! Database payloads are structural only. No automatic insertion or replies.
use super::{Error, tunnel};
use crate::{
    lease_set::{self, EncryptedLeaseSet, LeaseSet, MetaLeaseSet},
    router_info::{self, RouterInfo},
};
use ghosts_i2p_core::{
    compression::{CompressionLevel, gunzip, gzip_compress, gzip_stored},
    wire::{ByteCursor, Hash32, RouterHash, TunnelId},
};

pub struct SearchReply {
    pub key: Hash32,
    pub routers: Vec<RouterHash>,
    pub from: RouterHash,
}
impl SearchReply {
    pub(super) fn parse(c: &mut ByteCursor<'_>) -> Result<Self, Error> {
        let key = c.read_fixed()?;
        let count = c.read_u8()?;
        let routers = routers(c, count.into())?;
        let from = RouterHash::from_bytes(c.read_array()?);
        Ok(Self { key, routers, from })
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let count = u8::try_from(self.routers.len()).map_err(|_| Error::InvalidCount)?;
        let mut out = Vec::with_capacity(65 + 32 * self.routers.len());
        out.extend_from_slice(self.key.as_bytes());
        out.push(count);
        for hash in &self.routers {
            out.extend_from_slice(hash.as_bytes());
        }
        out.extend_from_slice(self.from.as_bytes());
        Ok(out)
    }
}
fn routers(c: &mut ByteCursor<'_>, count: usize) -> Result<Vec<RouterHash>, Error> {
    if count > 512 {
        return Err(Error::InvalidCount);
    }
    let bytes = c.read_bytes(32 * count)?;
    Ok(bytes
        .as_chunks::<32>()
        .0
        .iter()
        .copied()
        .map(RouterHash::from_bytes)
        .collect())
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LookupKind {
    Normal,
    LeaseSet,
    RouterInfo,
    Exploratory,
}

pub enum ReplyEncryption<'a> {
    Legacy {
        session: &'a [u8; 32],
        tags: &'a [[u8; 32]],
    },
    Ecies {
        session: &'a [u8; 32],
        tags: &'a [[u8; 8]],
    },
}

pub struct Lookup<'a> {
    pub key: Hash32,
    pub from: RouterHash,
    pub kind: LookupKind,
    pub tunnel: Option<TunnelId>,
    pub excluded: Vec<RouterHash>,
    pub encryption: Option<ReplyEncryption<'a>>,
}
impl<'a> Lookup<'a> {
    pub(super) fn parse(c: &mut ByteCursor<'a>) -> Result<Self, Error> {
        let key = c.read_fixed()?;
        let from = RouterHash::from_bytes(c.read_array()?);
        let flags = c.read_u8()?;
        let mode = flags & 0x12;
        if flags & !0x1f != 0 || mode == 0x12 || (mode != 0 && flags & 1 == 0) {
            return Err(Error::InvalidFlags);
        }
        let kind = match flags & 12 {
            0 => LookupKind::Normal,
            4 => LookupKind::LeaseSet,
            8 => LookupKind::RouterInfo,
            _ => LookupKind::Exploratory,
        };
        let tunnel = if flags & 1 != 0 {
            Some(tunnel(c)?)
        } else {
            None
        };
        let count = c.read_u16_be()?;
        let excluded = routers(c, count.into())?;
        let encryption = if mode != 0 {
            let session = c.read_bytes(32)?.try_into().expect("fixed session key");
            let n = usize::from(c.read_u8()?);
            if n == 0 {
                return Err(Error::InvalidCount);
            }
            Some(if mode == 0x10 {
                ReplyEncryption::Ecies {
                    session,
                    tags: c.read_bytes(8 * n)?.as_chunks::<8>().0,
                }
            } else {
                ReplyEncryption::Legacy {
                    session,
                    tags: c.read_bytes(32 * n)?.as_chunks::<32>().0,
                }
            })
        } else {
            None
        };
        Ok(Self {
            key,
            from,
            kind,
            tunnel,
            excluded,
            encryption,
        })
    }
}

pub struct StoreReply {
    pub token: u32,
    /// Zero on the wire means a direct reply.
    pub tunnel: Option<TunnelId>,
    pub gateway: RouterHash,
}
pub enum StoreRecord<'a> {
    /// Decompressed bytes; parse on demand to avoid a self-referential view.
    Router(Vec<u8>),
    Leases(Box<LeaseSet<'a>>),
    EncryptedLeaseSet(Box<EncryptedLeaseSet<'a>>),
    MetaLeaseSet(Box<MetaLeaseSet<'a>>),
}
pub struct Store<'a> {
    pub key: Hash32,
    pub reply: Option<StoreReply>,
    pub record: StoreRecord<'a>,
}
impl<'a> Store<'a> {
    pub(super) fn parse(c: &mut ByteCursor<'a>) -> Result<Self, Error> {
        let key = c.read_fixed()?;
        let kind = c.read_u8()?;
        let token = c.read_u32_be()?;
        let reply = if token != 0 {
            let raw = c.read_u32_be()?;
            let tunnel = (raw != 0).then_some(TunnelId::new(raw));
            Some(StoreReply {
                token,
                tunnel,
                gateway: RouterHash::from_bytes(c.read_array()?),
            })
        } else {
            None
        };
        let record = match kind {
            0 => {
                let len = c.read_u16_be()?;
                let raw = gunzip(c.read_bytes(len.into())?, router_info::MAX_RECORD_LEN)
                    .map_err(|_| Error::Compression)?;
                let ri = RouterInfo::parse(&raw).map_err(|_| Error::InvalidRecord)?;
                if ri.identity().ident_hash() != &key {
                    return Err(Error::StoreKeyMismatch);
                }
                StoreRecord::Router(raw)
            }
            lease_set::LEGACY | lease_set::STANDARD => {
                let lease = LeaseSet::parse(kind, c.read_bytes(c.remaining())?)
                    .map_err(|_| Error::InvalidRecord)?;
                if lease.identity().ident_hash() != &key {
                    return Err(Error::StoreKeyMismatch);
                }
                StoreRecord::Leases(Box::new(lease))
            }
            lease_set::ENCRYPTED => {
                let encrypted = EncryptedLeaseSet::parse(c.read_bytes(c.remaining())?)
                    .map_err(|_| Error::InvalidRecord)?;
                if encrypted.store_hash() != *key.as_bytes() {
                    return Err(Error::StoreKeyMismatch);
                }
                StoreRecord::EncryptedLeaseSet(Box::new(encrypted))
            }
            lease_set::META => {
                let meta = MetaLeaseSet::parse(c.read_bytes(c.remaining())?)
                    .map_err(|_| Error::InvalidRecord)?;
                if meta.identity().ident_hash() != &key {
                    return Err(Error::StoreKeyMismatch);
                }
                StoreRecord::MetaLeaseSet(Box::new(meta))
            }
            other => return Err(Error::UnsupportedStore(other)),
        };
        Ok(Self { key, reply, record })
    }
}

impl Lookup<'_> {
    /// The returned buffer can contain a session key and is wiped on drop.
    /// Build the exact capacity before copying secrets to avoid reallocations.
    pub fn encode(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        if self.excluded.len() > 512 {
            return Err(Error::InvalidCount);
        }
        let mut flags = match self.kind {
            LookupKind::Normal => 0,
            LookupKind::LeaseSet => 4,
            LookupKind::RouterInfo => 8,
            LookupKind::Exploratory => 12,
        };
        if let Some(id) = self.tunnel {
            if id.value() == 0 {
                return Err(Error::InvalidTunnel);
            }
            flags |= 1;
        }
        let extra = match &self.encryption {
            Some(ReplyEncryption::Legacy { session, tags }) => {
                Some((2, session, tags.len(), tags.as_flattened()))
            }
            Some(ReplyEncryption::Ecies { session, tags }) => {
                Some((16, session, tags.len(), tags.as_flattened()))
            }
            None => None,
        };
        let mut size = 67 + 32 * self.excluded.len() + usize::from(self.tunnel.is_some()) * 4;
        if let Some((mode, _, count, bytes)) = extra {
            if self.tunnel.is_none() {
                return Err(Error::InvalidFlags);
            }
            if !(1..=255).contains(&count) {
                return Err(Error::InvalidCount);
            }
            flags |= mode;
            size += 33 + bytes.len();
        }
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(size));
        out.extend_from_slice(self.key.as_bytes());
        out.extend_from_slice(self.from.as_bytes());
        out.push(flags);
        if let Some(tunnel) = self.tunnel {
            out.extend_from_slice(&tunnel.value().to_be_bytes());
        }
        out.extend_from_slice(&(self.excluded.len() as u16).to_be_bytes());
        for hash in &self.excluded {
            out.extend_from_slice(hash.as_bytes());
        }
        if let Some((_, session, count, bytes)) = extra {
            out.extend_from_slice(*session);
            out.push(count as u8);
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }
}

/// i2pd's DatabaseStore fit threshold: header plus raw record at or below this
/// size is sent as a stored gzip member (no compression), which stays inside one
/// tunnel message. Larger records are deflated so the short I2NP message can hold
/// them. See `I2NPProtocol.cpp` `CreateDatabaseStoreMsg`.
const STORE_UNCOMPRESSED_FIT: usize = 940;
/// Short I2NP message buffer (4096) minus the nine-byte I2NP header.
const MAX_SHORT_PAYLOAD: usize = 4096 - 9;

/// Encodes a RouterInfo store body with the reference's packet-fit rule and
/// rejects bodies that cannot fit a short I2NP message. `header` counts every
/// payload byte before the gzip member, including its length field.
fn compress_router_store(record: &[u8], header: usize) -> Result<Vec<u8>, Error> {
    let budget = MAX_SHORT_PAYLOAD
        .checked_sub(header)
        .ok_or(Error::Oversized)?;
    let gzip = if record.len().saturating_add(header) <= STORE_UNCOMPRESSED_FIT {
        gzip_stored(record)
    } else {
        gzip_compress(record, CompressionLevel::Default)
    };
    if gzip.len() > budget {
        return Err(Error::Oversized);
    }
    Ok(gzip)
}

/// Frame an already serialized record. Derives the store key from the exact
/// identity bytes. This is not a substitute for signature or publication checks.
pub fn database_store(
    kind: u8,
    record: &[u8],
    reply: Option<&StoreReply>,
) -> Result<Vec<u8>, Error> {
    let key = match kind {
        0 => *RouterInfo::parse(record)
            .map_err(|_| Error::InvalidRecord)?
            .identity()
            .ident_hash(),
        lease_set::LEGACY | lease_set::STANDARD => {
            let set = LeaseSet::parse(kind, record).map_err(|_| Error::InvalidRecord)?;
            if set.flags().is_some_and(|flags| flags & 6 != 0) {
                return Err(Error::InvalidFlags);
            }
            *set.identity().ident_hash()
        }
        lease_set::ENCRYPTED => EncryptedLeaseSet::parse(record)
            .map_err(|_| Error::InvalidRecord)?
            .store_hash()
            .into(),
        lease_set::META => *MetaLeaseSet::parse(record)
            .map_err(|_| Error::InvalidRecord)?
            .identity()
            .ident_hash(),
        other => return Err(Error::UnsupportedStore(other)),
    };
    let mut out = key.as_bytes().to_vec();
    out.push(kind);
    if let Some(reply) = reply {
        if reply.token == 0 {
            return Err(Error::InvalidFlags);
        }
        if reply.tunnel.is_some_and(|id| id.value() == 0) {
            return Err(Error::InvalidTunnel);
        }
        out.extend_from_slice(&reply.token.to_be_bytes());
        out.extend_from_slice(&reply.tunnel.map_or(0, TunnelId::value).to_be_bytes());
        out.extend_from_slice(reply.gateway.as_bytes());
    } else {
        out.extend_from_slice(&[0; 4]);
    }
    if kind == 0 {
        let gzip = compress_router_store(record, out.len() + 2)?;
        out.extend_from_slice(&(gzip.len() as u16).to_be_bytes());
        out.extend_from_slice(&gzip);
    } else {
        out.extend_from_slice(record);
    }
    Ok(out)
}
