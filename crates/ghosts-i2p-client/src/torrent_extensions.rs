//! Bounded BEP10 extended handshake, BEP9 ut_metadata, i2p_pex and i2p_dht
//! extension payload codecs matching i2pd's torrent extensions.
use crate::torrent::{
    Bencode, Error, MAX_BENCODE_BYTES, MAX_NUM_PIECES, REQUEST_BLOCK_SIZE, bencode_encode,
    bencode_parse_prefix,
};
use std::collections::BTreeMap;

pub const EXTENSION_NAME_UT_METADATA: &str = "ut_metadata";
pub const EXTENSION_NAME_I2P_PEX: &str = "i2p_pex";
pub const EXTENSION_NAME_I2P_DHT: &str = "i2p_dht";
pub const EXTENSION_MSGID_UT_METADATA: u8 = 1;
pub const EXTENSION_MSGID_I2P_PEX: u8 = 2;
pub const EXTENSION_MSGID_I2P_DHT: u8 = 3;
pub const MAX_EXTENSION_MAP_ENTRIES: usize = 32;
pub const MIN_REQQ: usize = 16;
pub const MAX_REQQ: usize = 256;
pub const DEFAULT_REQQ: usize = 64;
pub const MAX_PEX_PEERS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedHandshake {
    pub m: BTreeMap<String, i64>,
    pub metadata_size: Option<usize>,
    pub reqq: Option<usize>,
    pub version: Option<String>,
}

fn dict_get<'a>(map: &'a BTreeMap<Vec<u8>, Bencode>, key: &[u8]) -> Option<&'a Bencode> {
    map.get(key)
}
fn bytes(value: &Bencode) -> Option<&[u8]> {
    match value {
        Bencode::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}
fn int(value: &Bencode) -> Option<i64> {
    match value {
        Bencode::Int(value) => Some(*value),
        _ => None,
    }
}

impl ExtendedHandshake {
    pub fn local(metadata_size: Option<usize>, dht: bool) -> Self {
        let mut m = BTreeMap::new();
        m.insert(
            EXTENSION_NAME_UT_METADATA.to_owned(),
            i64::from(EXTENSION_MSGID_UT_METADATA),
        );
        m.insert(
            EXTENSION_NAME_I2P_PEX.to_owned(),
            i64::from(EXTENSION_MSGID_I2P_PEX),
        );
        if dht {
            m.insert(
                EXTENSION_NAME_I2P_DHT.to_owned(),
                i64::from(EXTENSION_MSGID_I2P_DHT),
            );
        }
        Self {
            m,
            metadata_size,
            reqq: Some(DEFAULT_REQQ),
            version: Some("ghosts-i2p".to_owned()),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.m.len() > MAX_EXTENSION_MAP_ENTRIES {
            return Err(Error::Limit);
        }
        let mut root = BTreeMap::new();
        let mut m = BTreeMap::new();
        for (name, id) in &self.m {
            if name.is_empty() || name.len() > 64 || !(0..=255).contains(id) {
                return Err(Error::Peer);
            }
            m.insert(name.as_bytes().to_vec(), Bencode::Int(*id));
        }
        root.insert(b"m".to_vec(), Bencode::Dict(m));
        if let Some(size) = self.metadata_size {
            if size > MAX_BENCODE_BYTES || size > MAX_NUM_PIECES * 20 {
                return Err(Error::Limit);
            }
            root.insert(b"metadata_size".to_vec(), Bencode::Int(size as i64));
        }
        if let Some(reqq) = self.reqq {
            if !(MIN_REQQ..=MAX_REQQ).contains(&reqq) {
                return Err(Error::Peer);
            }
            root.insert(b"reqq".to_vec(), Bencode::Int(reqq as i64));
        }
        if let Some(version) = &self.version {
            if version.len() > 64 || version.chars().any(char::is_control) {
                return Err(Error::Peer);
            }
            root.insert(b"v".to_vec(), Bencode::Bytes(version.as_bytes().to_vec()));
        }
        bencode_encode(&Bencode::Dict(root))
    }

    pub fn parse(payload: &[u8]) -> Result<Self, Error> {
        if payload.is_empty() || payload.len() > MAX_BENCODE_BYTES {
            return Err(Error::Limit);
        }
        let Bencode::Dict(root) = crate::torrent::bencode_parse(payload)? else {
            return Err(Error::Peer);
        };
        let mut m = BTreeMap::new();
        if let Some(value) = dict_get(&root, b"m") {
            let Bencode::Dict(entries) = value else {
                return Err(Error::Peer);
            };
            if entries.len() > MAX_EXTENSION_MAP_ENTRIES {
                return Err(Error::Limit);
            }
            for (name, id) in entries {
                let id = int(id)
                    .filter(|id| (0..=255).contains(id))
                    .ok_or(Error::Peer)?;
                if name.is_empty() || name.len() > 64 {
                    return Err(Error::Peer);
                }
                let name = std::str::from_utf8(name).map_err(|_| Error::Peer)?;
                m.insert(name.to_owned(), id);
            }
        }
        let metadata_size = match dict_get(&root, b"metadata_size") {
            Some(value) => {
                let size = int(value).ok_or(Error::Peer)?;
                if size < 0 {
                    return Err(Error::Peer);
                }
                let size = usize::try_from(size).map_err(|_| Error::Limit)?;
                if size > MAX_BENCODE_BYTES || size > MAX_NUM_PIECES * 20 {
                    return Err(Error::Limit);
                }
                (size != 0).then_some(size)
            }
            None => None,
        };
        let reqq = match dict_get(&root, b"reqq") {
            Some(value) => {
                let queue = int(value).ok_or(Error::Peer)?;
                let queue = usize::try_from(queue.max(0)).map_err(|_| Error::Limit)?;
                Some(queue.clamp(MIN_REQQ, MAX_REQQ))
            }
            None => None,
        };
        let version = match dict_get(&root, b"v") {
            Some(value) => {
                let text = bytes(value).ok_or(Error::Peer)?;
                let text = std::str::from_utf8(text).map_err(|_| Error::Peer)?;
                if text.len() > 64 || text.chars().any(char::is_control) {
                    return Err(Error::Peer);
                }
                Some(text.to_owned())
            }
            None => None,
        };
        Ok(Self {
            m,
            metadata_size,
            reqq,
            version,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtMetadataMessage {
    Request {
        piece: usize,
    },
    Data {
        piece: usize,
        total_size: usize,
        data: Vec<u8>,
    },
    Reject {
        piece: usize,
    },
}

impl UtMetadataMessage {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut map = BTreeMap::new();
        let (msg_type, piece) = match self {
            Self::Request { piece } => (0i64, *piece),
            Self::Data { piece, .. } => (1, *piece),
            Self::Reject { piece } => (2, *piece),
        };
        if piece >= MAX_NUM_PIECES {
            return Err(Error::Limit);
        }
        map.insert(b"msg_type".to_vec(), Bencode::Int(msg_type));
        map.insert(b"piece".to_vec(), Bencode::Int(piece as i64));
        if let Self::Data {
            total_size, data, ..
        } = self
        {
            if *total_size == 0 || *total_size > MAX_BENCODE_BYTES {
                return Err(Error::Limit);
            }
            let start = piece.checked_mul(REQUEST_BLOCK_SIZE).ok_or(Error::Limit)?;
            if start + data.len() > *total_size {
                return Err(Error::Peer);
            }
            let expected = (*total_size - start).min(REQUEST_BLOCK_SIZE);
            if data.len() != expected {
                return Err(Error::Peer);
            }
            map.insert(b"total_size".to_vec(), Bencode::Int(*total_size as i64));
            let mut out = bencode_encode(&Bencode::Dict(map))?;
            out.extend_from_slice(data);
            if out.len() > MAX_BENCODE_BYTES + REQUEST_BLOCK_SIZE {
                return Err(Error::Limit);
            }
            return Ok(out);
        }
        bencode_encode(&Bencode::Dict(map))
    }

    pub fn parse(payload: &[u8]) -> Result<Self, Error> {
        if payload.is_empty() || payload.len() > MAX_BENCODE_BYTES + REQUEST_BLOCK_SIZE {
            return Err(Error::Limit);
        }
        let (value, used) = bencode_parse_prefix(payload)?;
        let Bencode::Dict(map) = value else {
            return Err(Error::Peer);
        };
        let msg_type = dict_get(&map, b"msg_type")
            .and_then(int)
            .ok_or(Error::Peer)?;
        let piece = dict_get(&map, b"piece")
            .and_then(int)
            .filter(|piece| *piece >= 0)
            .and_then(|piece| usize::try_from(piece).ok())
            .filter(|piece| *piece < MAX_NUM_PIECES)
            .ok_or(Error::Peer)?;
        let trailing = &payload[used..];
        match msg_type {
            0 => {
                if !trailing.is_empty() {
                    return Err(Error::Peer);
                }
                Ok(Self::Request { piece })
            }
            2 => {
                if !trailing.is_empty() {
                    return Err(Error::Peer);
                }
                Ok(Self::Reject { piece })
            }
            1 => {
                let total_size = dict_get(&map, b"total_size")
                    .and_then(int)
                    .filter(|size| *size > 0)
                    .and_then(|size| usize::try_from(size).ok())
                    .filter(|size| *size <= MAX_BENCODE_BYTES)
                    .ok_or(Error::Peer)?;
                let start = piece.checked_mul(REQUEST_BLOCK_SIZE).ok_or(Error::Limit)?;
                if start > total_size {
                    return Err(Error::Peer);
                }
                let expected = (total_size - start).min(REQUEST_BLOCK_SIZE);
                if trailing.len() != expected {
                    return Err(Error::Peer);
                }
                Ok(Self::Data {
                    piece,
                    total_size,
                    data: trailing.to_vec(),
                })
            }
            _ => Err(Error::Peer),
        }
    }

    /// Build the next ut_metadata reply for a metadata blob and piece index.
    pub fn reply(metadata: &[u8], piece: usize) -> Result<Vec<u8>, Error> {
        let total_size = metadata.len();
        if total_size == 0 || total_size > MAX_BENCODE_BYTES || piece >= MAX_NUM_PIECES {
            return Err(Error::Limit);
        }
        let start = piece.checked_mul(REQUEST_BLOCK_SIZE).ok_or(Error::Limit)?;
        if start >= total_size {
            return Self::Reject { piece }.encode();
        }
        let end = (start + REQUEST_BLOCK_SIZE).min(total_size);
        Self::Data {
            piece,
            total_size,
            data: metadata[start..end].to_vec(),
        }
        .encode()
    }
}

pub fn encode_i2p_pex(peers: &[[u8; 32]]) -> Result<Vec<u8>, Error> {
    if peers.len() > MAX_PEX_PEERS {
        return Err(Error::Limit);
    }
    let mut added = Vec::with_capacity(peers.len() * 32);
    for peer in peers {
        added.extend_from_slice(peer);
    }
    let mut map = BTreeMap::new();
    map.insert(b"added".to_vec(), Bencode::Bytes(added));
    bencode_encode(&Bencode::Dict(map))
}

pub fn parse_i2p_pex(payload: &[u8]) -> Result<Vec<[u8; 32]>, Error> {
    if payload.is_empty() || payload.len() > MAX_BENCODE_BYTES {
        return Err(Error::Limit);
    }
    let Bencode::Dict(map) = crate::torrent::bencode_parse(payload)? else {
        return Err(Error::Peer);
    };
    let Some(value) = dict_get(&map, b"added") else {
        return Ok(Vec::new());
    };
    let added = bytes(value).ok_or(Error::Peer)?;
    if !added.len().is_multiple_of(32) {
        return Err(Error::Peer);
    }
    if added.len() / 32 > MAX_PEX_PEERS {
        return Err(Error::Limit);
    }
    let mut peers = Vec::with_capacity(added.len() / 32);
    for chunk in added.as_chunks::<32>().0 {
        if !peers.contains(chunk) {
            peers.push(*chunk);
        }
    }
    Ok(peers)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I2pDhtPorts {
    pub port: u16,
    pub rport: Option<u16>,
}

pub fn encode_i2p_dht(ports: I2pDhtPorts) -> Result<Vec<u8>, Error> {
    if ports.port == 0 || ports.rport == Some(0) {
        return Err(Error::Peer);
    }
    let mut map = BTreeMap::new();
    map.insert(b"port".to_vec(), Bencode::Int(i64::from(ports.port)));
    if let Some(rport) = ports.rport {
        map.insert(b"rport".to_vec(), Bencode::Int(i64::from(rport)));
    }
    bencode_encode(&Bencode::Dict(map))
}

pub fn parse_i2p_dht(payload: &[u8]) -> Result<I2pDhtPorts, Error> {
    if payload.is_empty() || payload.len() > MAX_BENCODE_BYTES {
        return Err(Error::Limit);
    }
    let Bencode::Dict(map) = crate::torrent::bencode_parse(payload)? else {
        return Err(Error::Peer);
    };
    let port = match dict_get(&map, b"port") {
        Some(value) => int(value)
            .filter(|port| (1..=65535).contains(port))
            .and_then(|port| u16::try_from(port).ok())
            .ok_or(Error::Peer)?,
        None => return Err(Error::Peer),
    };
    let rport = match dict_get(&map, b"rport") {
        Some(value) => Some(
            int(value)
                .filter(|port| (1..=65535).contains(port))
                .and_then(|port| u16::try_from(port).ok())
                .ok_or(Error::Peer)?,
        ),
        None => None,
    };
    Ok(I2pDhtPorts { port, rport })
}
