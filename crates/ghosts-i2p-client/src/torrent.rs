//! Bounded offline BitTorrent-over-I2P protocol engine for the i2pd-compatible
//! torrent service: strict bencode, metainfo parsing/info-hash, tracker
//! announce URL/response handling, peer-wire handshake/messages and piece
//! bitfield/verification state. Live I2P stream/DHT/RPC/web wiring composes
//! this engine above the injected transport boundary.
use ghosts_i2p_crypto::symmetric::hash::sha1;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const REQUEST_BLOCK_SIZE: usize = 16_384;
pub const MIN_PIECE_LENGTH: u32 = 16 * 1024;
pub const MAX_PIECE_LENGTH: u32 = 256 * 1024 * 1024;
pub const MAX_NUM_PIECES: usize = 1_048_576;
pub const MAX_FILES: usize = 10_000;
pub const MAX_BENCODE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BENCODE_DEPTH: usize = 16;
pub const MAX_PEER_PAYLOAD: usize = 2 * 1024 * 1024;
pub const HANDSHAKE_LENGTH: usize = 68;
pub const PEER_ID_LENGTH: usize = 20;
pub const MIN_TRACKER_INTERVAL_SECS: u64 = 15;
pub const MAX_TRACKER_INTERVAL_SECS: u64 = 24 * 3600;
pub const MAX_TRACKERS: usize = 64;
pub const MAX_TRACKER_PEERS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Bencode,
    Depth,
    Limit,
    MalformedMetaInfo,
    UnsupportedVersion,
    Tracker,
    Peer,
    State,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "torrent: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bencode {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Bencode>),
    Dict(BTreeMap<Vec<u8>, Bencode>),
}
impl Bencode {
    fn dict_get(&self, key: &[u8]) -> Option<&Bencode> {
        match self {
            Bencode::Dict(map) => map.get(key),
            _ => None,
        }
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Bencode::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match self {
            Bencode::Int(value) => Some(*value),
            _ => None,
        }
    }
}

struct BencodeParser<'a> {
    input: &'a [u8],
    pos: usize,
}
impl<'a> BencodeParser<'a> {
    fn parse(input: &'a [u8]) -> Result<(Bencode, usize), Error> {
        if input.len() > MAX_BENCODE_BYTES {
            return Err(Error::Limit);
        }
        let mut parser = Self { input, pos: 0 };
        let value = parser.value(0)?;
        Ok((value, parser.pos))
    }
    fn value(&mut self, depth: usize) -> Result<Bencode, Error> {
        if depth > MAX_BENCODE_DEPTH {
            return Err(Error::Depth);
        }
        match self.input.get(self.pos).copied().ok_or(Error::Bencode)? {
            b'i' => self.integer(),
            b'l' => self.list(depth),
            b'd' => self.dict(depth),
            b'0'..=b'9' => self.byte_string(),
            _ => Err(Error::Bencode),
        }
    }
    fn integer(&mut self) -> Result<Bencode, Error> {
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.input.len() && self.input[self.pos] != b'e' {
            if !self.input[self.pos].is_ascii_digit() && self.input[self.pos] != b'-' {
                return Err(Error::Bencode);
            }
            self.pos += 1;
            if self.pos - start > 19 {
                return Err(Error::Limit);
            }
        }
        if self.pos >= self.input.len() || self.pos == start {
            return Err(Error::Bencode);
        }
        let text = std::str::from_utf8(&self.input[start..self.pos]).map_err(|_| Error::Bencode)?;
        if text.starts_with('-') && text.len() == 1
            || text.starts_with('+')
            || (text.starts_with('0') && text.len() > 1)
            || (text.starts_with("-0"))
        {
            return Err(Error::Bencode);
        }
        let value = text.parse::<i64>().map_err(|_| Error::Bencode)?;
        self.pos += 1;
        Ok(Bencode::Int(value))
    }
    fn byte_string(&mut self) -> Result<Bencode, Error> {
        let start = self.pos;
        while self.pos < self.input.len() && self.input[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start || self.input.get(self.pos) != Some(&b':') {
            return Err(Error::Bencode);
        }
        let text = std::str::from_utf8(&self.input[start..self.pos]).map_err(|_| Error::Bencode)?;
        if text.len() > 1 && text.starts_with('0') {
            return Err(Error::Bencode);
        }
        let len = text.parse::<usize>().map_err(|_| Error::Limit)?;
        self.pos += 1;
        let end = self.pos.checked_add(len).ok_or(Error::Limit)?;
        if end > self.input.len() {
            return Err(Error::Bencode);
        }
        let bytes = self.input[self.pos..end].to_vec();
        self.pos = end;
        Ok(Bencode::Bytes(bytes))
    }
    fn list(&mut self, depth: usize) -> Result<Bencode, Error> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            match self.input.get(self.pos).copied().ok_or(Error::Bencode)? {
                b'e' => {
                    self.pos += 1;
                    return Ok(Bencode::List(items));
                }
                _ => {
                    if items.len() >= MAX_NUM_PIECES {
                        return Err(Error::Limit);
                    }
                    items.push(self.value(depth + 1)?);
                }
            }
        }
    }
    fn dict(&mut self, depth: usize) -> Result<Bencode, Error> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        let mut last: Option<Vec<u8>> = None;
        loop {
            match self.input.get(self.pos).copied().ok_or(Error::Bencode)? {
                b'e' => {
                    self.pos += 1;
                    return Ok(Bencode::Dict(map));
                }
                b'0'..=b'9' => {
                    let Bencode::Bytes(key) = self.byte_string()? else {
                        return Err(Error::Bencode);
                    };
                    if last.as_ref().is_some_and(|prev| *prev >= key) {
                        return Err(Error::Bencode);
                    }
                    if map.len() >= 65_536 {
                        return Err(Error::Limit);
                    }
                    let value = self.value(depth + 1)?;
                    last = Some(key.clone());
                    map.insert(key, value);
                }
                _ => return Err(Error::Bencode),
            }
        }
    }
}

pub fn bencode_parse(input: &[u8]) -> Result<Bencode, Error> {
    let (value, used) = BencodeParser::parse(input)?;
    if used != input.len() {
        return Err(Error::Bencode);
    }
    Ok(value)
}

/// Parse one leading bencode value and return the exact bytes consumed. Used
/// for BEP9 metadata dictionaries followed by raw piece data.
pub fn bencode_parse_prefix(input: &[u8]) -> Result<(Bencode, usize), Error> {
    BencodeParser::parse(input)
}

pub fn bencode_encode(value: &Bencode) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 0)?;
    Ok(out)
}
fn encode_into(value: &Bencode, out: &mut Vec<u8>, depth: usize) -> Result<(), Error> {
    if depth > MAX_BENCODE_DEPTH || out.len() > MAX_BENCODE_BYTES {
        return Err(Error::Limit);
    }
    match value {
        Bencode::Int(v) => {
            out.push(b'i');
            out.extend_from_slice(v.to_string().as_bytes());
            out.push(b'e');
        }
        Bencode::Bytes(bytes) => {
            if out.len().saturating_add(bytes.len()).saturating_add(24) > MAX_BENCODE_BYTES {
                return Err(Error::Limit);
            }
            out.extend_from_slice(bytes.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(bytes);
        }
        Bencode::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out, depth + 1)?;
            }
            out.push(b'e');
        }
        Bencode::Dict(map) => {
            out.push(b'd');
            for (key, item) in map {
                encode_into(&Bencode::Bytes(key.clone()), out, depth + 1)?;
                encode_into(item, out, depth + 1)?;
            }
            out.push(b'e');
        }
    }
    Ok(())
}

pub(crate) fn valid_component(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty()
        || bytes.len() > 255
        || bytes == b"."
        || bytes == b".."
        || bytes
            .iter()
            .any(|b| *b < 0x20 || *b == 0x7f || matches!(*b, b'/' | b'\\' | b':'))
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    Some(text.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFile {
    pub path: Vec<String>,
    pub length: u64,
    pub offset: u64,
    pub padding: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentMeta {
    pub info_hash: [u8; 20],
    pub name: String,
    pub piece_length: u32,
    pub total_length: u64,
    pub pieces: Vec<[u8; 20]>,
    pub files: Vec<TorrentFile>,
    pub announce: Option<String>,
    pub trackers: Vec<String>,
    pub private: bool,
    pub single_file: bool,
    pub info_bytes: Vec<u8>,
}
impl TorrentMeta {
    pub fn num_pieces(&self) -> usize {
        self.pieces.len()
    }
    pub fn piece_size(&self, index: usize) -> Option<usize> {
        if index >= self.pieces.len() {
            return None;
        }
        let start = (index as u64).checked_mul(u64::from(self.piece_length))?;
        let remain = self.total_length.saturating_sub(start);
        usize::try_from(remain.min(u64::from(self.piece_length))).ok()
    }
    pub fn at_offset(&self, offset: u64, len: usize) -> Option<(&TorrentFile, u64)> {
        let end = offset.checked_add(len as u64)?;
        if end > self.total_length {
            return None;
        }
        self.files.iter().find_map(|file| {
            let file_end = file.offset.checked_add(file.length)?;
            (offset >= file.offset && end <= file_end).then_some((file, offset - file.offset))
        })
    }
}

fn find_info_slice(input: &[u8]) -> Result<&[u8], Error> {
    let mut pos = 0usize;
    let value = |pos: &mut usize| -> Result<(usize, usize), Error> {
        let mut parser = BencodeParser { input, pos: *pos };
        let start = parser.pos;
        let _ = parser.value(0)?;
        *pos = parser.pos;
        Ok((start, *pos))
    };
    if input.first() != Some(&b'd') {
        return Err(Error::MalformedMetaInfo);
    }
    pos += 1;
    while input.get(pos).copied().ok_or(Error::Bencode)? != b'e' {
        let (key_start, key_end) = value(&mut pos)?;
        let Bencode::Bytes(key) = bencode_parse(&input[key_start..key_end])? else {
            return Err(Error::Bencode);
        };
        let (val_start, val_end) = value(&mut pos)?;
        if key == b"info" {
            return Ok(&input[val_start..val_end]);
        }
    }
    Err(Error::MalformedMetaInfo)
}

pub(crate) fn valid_tracker(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || !value.is_ascii()
        || value.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    let (scheme, rest) = value.split_once("://").unwrap_or(("", ""));
    if !matches!(scheme, "http" | "https" | "udp") || rest.is_empty() {
        return false;
    }
    let host = value
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or_else(|| {
            value
                .split_once("://")
                .map(|(_, r)| r)
                .unwrap_or("")
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("")
        });
    let host_no_port = host.split(':').next().unwrap_or("");
    !host_no_port.is_empty()
        && host_no_port.len() <= 255
        && host_no_port
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

pub fn parse_metainfo(input: &[u8]) -> Result<TorrentMeta, Error> {
    if input.is_empty() || input.len() > MAX_BENCODE_BYTES {
        return Err(Error::Limit);
    }
    let value = bencode_parse(input)?;
    let info_slice = find_info_slice(input)?;
    let info = bencode_parse(info_slice)?;
    let mut info_hash = [0u8; 20];
    info_hash.copy_from_slice(&sha1(info_slice));
    let name = info
        .dict_get(b"name")
        .and_then(Bencode::bytes)
        .and_then(valid_component)
        .ok_or(Error::MalformedMetaInfo)?;
    let piece_length = info
        .dict_get(b"piece length")
        .and_then(Bencode::int)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| (MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(v))
        .ok_or(Error::UnsupportedVersion)?;
    let pieces_raw = info
        .dict_get(b"pieces")
        .and_then(Bencode::bytes)
        .ok_or(Error::MalformedMetaInfo)?;
    if pieces_raw.len() % 20 != 0 || pieces_raw.len() / 20 > MAX_NUM_PIECES {
        return Err(Error::MalformedMetaInfo);
    }
    let pieces: Vec<[u8; 20]> = pieces_raw.as_chunks::<20>().0.to_vec();
    let mut files = Vec::new();
    let mut total_length = 0u64;
    let single_file;
    if let Some(length) = info.dict_get(b"length") {
        let length = length
            .int()
            .and_then(|v| u64::try_from(v).ok())
            .ok_or(Error::MalformedMetaInfo)?;
        single_file = true;
        files.push(TorrentFile {
            path: vec![name.clone()],
            length,
            offset: 0,
            padding: false,
        });
        total_length = length;
    } else {
        single_file = false;
        let Some(Bencode::List(list)) = info.dict_get(b"files") else {
            return Err(Error::MalformedMetaInfo);
        };
        if list.is_empty() || list.len() > MAX_FILES {
            return Err(Error::MalformedMetaInfo);
        }
        for item in list {
            let Some(Bencode::List(path_list)) = item.dict_get(b"path") else {
                return Err(Error::MalformedMetaInfo);
            };
            if path_list.is_empty() || path_list.len() > 128 {
                return Err(Error::MalformedMetaInfo);
            }
            let mut path = Vec::with_capacity(path_list.len());
            for comp in path_list {
                let comp = comp
                    .bytes()
                    .and_then(valid_component)
                    .ok_or(Error::MalformedMetaInfo)?;
                path.push(comp);
            }
            let length = item
                .dict_get(b"length")
                .and_then(Bencode::int)
                .and_then(|v| u64::try_from(v).ok())
                .ok_or(Error::MalformedMetaInfo)?;
            let offset = total_length;
            total_length = total_length.checked_add(length).ok_or(Error::Limit)?;
            let padding = path.iter().any(|p| p == ".pad");
            files.push(TorrentFile {
                path,
                length,
                offset,
                padding,
            });
        }
    }
    if total_length == 0 {
        return Err(Error::MalformedMetaInfo);
    }
    let expected_pieces = total_length.div_ceil(u64::from(piece_length));
    if expected_pieces != pieces.len() as u64 || pieces.len() > MAX_NUM_PIECES {
        return Err(Error::MalformedMetaInfo);
    }
    let mut trackers = Vec::new();
    let announce = value
        .dict_get(b"announce")
        .and_then(Bencode::bytes)
        .and_then(|b| std::str::from_utf8(b).ok())
        .filter(|s| valid_tracker(s))
        .map(str::to_owned);
    if let Some(announce) = announce.clone()
        && trackers.len() < MAX_TRACKERS
    {
        trackers.push(announce);
    }
    if let Some(Bencode::List(lists)) = value.dict_get(b"announce-list") {
        for list in lists {
            let Bencode::List(entries) = list else {
                return Err(Error::MalformedMetaInfo);
            };
            for entry in entries {
                if let Some(url) = entry
                    .bytes()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .filter(|s| valid_tracker(s))
                    && trackers.len() < MAX_TRACKERS
                    && !trackers.iter().any(|existing| existing == url)
                {
                    trackers.push(url.to_owned());
                }
            }
        }
    }
    let private = match info.dict_get(b"private") {
        Some(value) => match value.int() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(Error::MalformedMetaInfo),
        },
        None => false,
    };
    Ok(TorrentMeta {
        info_hash,
        name,
        piece_length,
        total_length,
        pieces,
        files,
        announce,
        trackers,
        private,
        single_file,
        info_bytes: info_slice.to_vec(),
    })
}

pub fn percent_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnounceEvent {
    None,
    Completed,
    Started,
    Stopped,
}
impl AnnounceEvent {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Completed => Some("completed"),
            Self::Started => Some("started"),
            Self::Stopped => Some("stopped"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerRequest<'a> {
    pub info_hash: [u8; 20],
    pub peer_id: &'a str,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: AnnounceEvent,
    pub ip: Option<&'a str>,
    pub port: u16,
    pub num_want: Option<u32>,
}

/// Build an announce URL query matching i2pd's I2P tracker format (`info_hash`
/// is hex `%xx` encoded, peers are 32-byte destination hashes).
pub fn build_tracker_url(base: &str, request: &TrackerRequest<'_>) -> Result<String, Error> {
    if !valid_tracker(base) {
        return Err(Error::Tracker);
    }
    let mut url = base.to_owned();
    url.push(if url.contains('?') { '&' } else { '?' });
    let info_hash = request
        .info_hash
        .iter()
        .map(|b| format!("%{b:02x}"))
        .collect::<String>();
    url.push_str("info_hash=");
    url.push_str(&info_hash);
    url.push_str("&peer_id=");
    url.push_str(&percent_encode_bytes(request.peer_id.as_bytes()));
    url.push_str(&format!(
        "&port={}&uploaded={}&downloaded={}&left={}&compact=1",
        request.port, request.uploaded, request.downloaded, request.left
    ));
    if let Some(event) = request.event.as_str() {
        url.push_str("&event=");
        url.push_str(event);
    }
    if let Some(ip) = request.ip {
        url.push_str("&ip=");
        url.push_str(&percent_encode_bytes(ip.as_bytes()));
    }
    if let Some(num_want) = request.num_want {
        url.push_str(&format!("&numwant={num_want}"));
    }
    if url.len() > 4096 {
        return Err(Error::Limit);
    }
    Ok(url)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerResponse {
    pub interval_ms: u64,
    pub complete: u64,
    pub incomplete: u64,
    pub peers: Vec<[u8; 32]>,
    pub ipv4_peers: Vec<(IpAddr, u16)>,
    pub error: Option<String>,
}

pub fn parse_tracker_response(input: &[u8]) -> Result<TrackerResponse, Error> {
    let value = bencode_parse(input)?;
    if !matches!(value, Bencode::Dict(_)) {
        return Err(Error::Tracker);
    }
    let mut response = TrackerResponse {
        interval_ms: MIN_TRACKER_INTERVAL_SECS * 1000,
        complete: 0,
        incomplete: 0,
        peers: Vec::new(),
        ipv4_peers: Vec::new(),
        error: None,
    };
    if let Some(failure) = value.dict_get(b"failure reason").and_then(Bencode::bytes) {
        let text = String::from_utf8_lossy(failure);
        let bounded: String = text.chars().take(256).collect();
        response.error = Some(bounded);
        return Ok(response);
    }
    if let Some(interval) = value.dict_get(b"interval").and_then(Bencode::int) {
        if interval <= 0 {
            return Err(Error::Tracker);
        }
        let seconds = (interval as u64).clamp(MIN_TRACKER_INTERVAL_SECS, MAX_TRACKER_INTERVAL_SECS);
        response.interval_ms = seconds * 1000;
    }
    response.complete = value
        .dict_get(b"complete")
        .and_then(Bencode::int)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    response.incomplete = value
        .dict_get(b"incomplete")
        .and_then(Bencode::int)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    if let Some(Bencode::Bytes(raw)) = value.dict_get(b"peers") {
        // i2pd I2P trackers return concatenated 32-byte destination hashes.
        if raw.len() % 32 == 0 {
            for chunk in raw.as_chunks::<32>().0 {
                if response.peers.len() >= MAX_TRACKER_PEERS {
                    return Err(Error::Limit);
                }
                response.peers.push(*chunk);
            }
        } else if raw.len() % 6 == 0 {
            // Standard compact IPv4 peers (6 bytes each).
            for chunk in raw.as_chunks::<6>().0 {
                if response.ipv4_peers.len() >= MAX_TRACKER_PEERS {
                    return Err(Error::Limit);
                }
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                    chunk[0], chunk[1], chunk[2], chunk[3],
                ));
                let port = u16::from_be_bytes([chunk[4], chunk[5]]);
                if port != 0 {
                    response.ipv4_peers.push((ip, port));
                }
            }
        } else {
            return Err(Error::Tracker);
        }
    }
    Ok(response)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHandshake {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub reserved: [u8; 8],
}
impl PeerHandshake {
    pub fn encode(&self) -> [u8; HANDSHAKE_LENGTH] {
        let mut out = [0u8; HANDSHAKE_LENGTH];
        out[0] = 19;
        out[1..20].copy_from_slice(b"BitTorrent protocol");
        out[20..28].copy_from_slice(&self.reserved);
        out[28..48].copy_from_slice(&self.info_hash);
        out[48..68].copy_from_slice(&self.peer_id);
        out
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        if input.len() != HANDSHAKE_LENGTH
            || input[0] != 19
            || &input[1..20] != b"BitTorrent protocol"
        {
            return Err(Error::Peer);
        }
        Ok(Self {
            reserved: input[20..28].try_into().expect("8"),
            info_hash: input[28..48].try_into().expect("20"),
            peer_id: input[48..68].try_into().expect("20"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRequest {
    pub index: u32,
    pub begin: u32,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerMessage {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request(BlockRequest),
    Piece {
        index: u32,
        begin: u32,
        block: Vec<u8>,
    },
    Cancel(BlockRequest),
    HaveAll,
    HaveNone,
    SuggestPiece(u32),
    RejectRequest(BlockRequest),
    AllowedFast(u32),
    Port(u16),
    Extended {
        id: u8,
        payload: Vec<u8>,
    },
    Unknown {
        id: u8,
        payload: Vec<u8>,
    },
}

fn block_from_payload(payload: &[u8]) -> Result<BlockRequest, Error> {
    if payload.len() != 12 {
        return Err(Error::Peer);
    }
    Ok(BlockRequest {
        index: u32::from_be_bytes(payload[..4].try_into().expect("4")),
        begin: u32::from_be_bytes(payload[4..8].try_into().expect("4")),
        length: u32::from_be_bytes(payload[8..12].try_into().expect("4")),
    })
}
fn block_payload(block: &BlockRequest) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&block.index.to_be_bytes());
    out[4..8].copy_from_slice(&block.begin.to_be_bytes());
    out[8..12].copy_from_slice(&block.length.to_be_bytes());
    out
}

pub fn decode_peer_message(payload: &[u8], bitfield_len: usize) -> Result<PeerMessage, Error> {
    if payload.len() > MAX_PEER_PAYLOAD {
        return Err(Error::Limit);
    }
    let Some((&id, body)) = payload.split_first() else {
        return Ok(PeerMessage::KeepAlive);
    };
    match id {
        0 if body.is_empty() => Ok(PeerMessage::Choke),
        1 if body.is_empty() => Ok(PeerMessage::Unchoke),
        2 if body.is_empty() => Ok(PeerMessage::Interested),
        3 if body.is_empty() => Ok(PeerMessage::NotInterested),
        4 if body.len() == 4 => Ok(PeerMessage::Have(u32::from_be_bytes(
            body.try_into().expect("4"),
        ))),
        5 => {
            if body.len() != bitfield_len {
                return Err(Error::Peer);
            }
            Ok(PeerMessage::Bitfield(body.to_vec()))
        }
        6 => Ok(PeerMessage::Request(block_from_payload(body)?)),
        7 if body.len() >= 8 => {
            let index = u32::from_be_bytes(body[..4].try_into().expect("4"));
            let begin = u32::from_be_bytes(body[4..8].try_into().expect("4"));
            let block = &body[8..];
            if block.is_empty() || block.len() > REQUEST_BLOCK_SIZE {
                return Err(Error::Peer);
            }
            Ok(PeerMessage::Piece {
                index,
                begin,
                block: block.to_vec(),
            })
        }
        8 => Ok(PeerMessage::Cancel(block_from_payload(body)?)),
        13 if body.len() == 4 => Ok(PeerMessage::SuggestPiece(u32::from_be_bytes(
            body.try_into().expect("4"),
        ))),
        14 if body.is_empty() => Ok(PeerMessage::HaveAll),
        15 if body.is_empty() => Ok(PeerMessage::HaveNone),
        16 => Ok(PeerMessage::RejectRequest(block_from_payload(body)?)),
        17 if body.len() == 4 => Ok(PeerMessage::AllowedFast(u32::from_be_bytes(
            body.try_into().expect("4"),
        ))),
        20 if !body.is_empty() => Ok(PeerMessage::Extended {
            id: body[0],
            payload: body[1..].to_vec(),
        }),
        9 if body.len() == 2 => Ok(PeerMessage::Port(u16::from_be_bytes(
            body.try_into().expect("2"),
        ))),
        _ => Ok(PeerMessage::Unknown {
            id,
            payload: body.to_vec(),
        }),
    }
}

pub fn encode_peer_message(message: &PeerMessage) -> Result<Vec<u8>, Error> {
    let body = match message {
        PeerMessage::KeepAlive => Vec::new(),
        PeerMessage::Choke => vec![0],
        PeerMessage::Unchoke => vec![1],
        PeerMessage::Interested => vec![2],
        PeerMessage::NotInterested => vec![3],
        PeerMessage::Have(index) => {
            let mut b = vec![4];
            b.extend_from_slice(&index.to_be_bytes());
            b
        }
        PeerMessage::Bitfield(bitfield) => {
            if bitfield.is_empty() {
                return Err(Error::Peer);
            }
            let mut b = vec![5];
            b.extend_from_slice(bitfield);
            b
        }
        PeerMessage::Request(block) => {
            let mut b = vec![6];
            b.extend_from_slice(&block_payload(block));
            b
        }
        PeerMessage::Piece {
            index,
            begin,
            block,
        } => {
            if block.is_empty() || block.len() > REQUEST_BLOCK_SIZE {
                return Err(Error::Peer);
            }
            let mut b = vec![7];
            b.extend_from_slice(&index.to_be_bytes());
            b.extend_from_slice(&begin.to_be_bytes());
            b.extend_from_slice(block);
            b
        }
        PeerMessage::Cancel(block) => {
            let mut b = vec![8];
            b.extend_from_slice(&block_payload(block));
            b
        }
        PeerMessage::HaveAll => vec![14],
        PeerMessage::HaveNone => vec![15],
        PeerMessage::SuggestPiece(index) => {
            let mut b = vec![13];
            b.extend_from_slice(&index.to_be_bytes());
            b
        }
        PeerMessage::RejectRequest(block) => {
            let mut b = vec![16];
            b.extend_from_slice(&block_payload(block));
            b
        }
        PeerMessage::AllowedFast(index) => {
            let mut b = vec![17];
            b.extend_from_slice(&index.to_be_bytes());
            b
        }
        PeerMessage::Extended { id, payload } => {
            if payload.len() > MAX_PEER_PAYLOAD - 2 {
                return Err(Error::Limit);
            }
            let mut b = vec![20, *id];
            b.extend_from_slice(payload);
            b
        }
        PeerMessage::Port(port) => {
            let mut b = vec![9];
            b.extend_from_slice(&port.to_be_bytes());
            b
        }
        PeerMessage::Unknown { id, payload } => {
            if payload.len() > MAX_PEER_PAYLOAD - 1 {
                return Err(Error::Limit);
            }
            let mut b = vec![*id];
            b.extend_from_slice(payload);
            b
        }
    };
    if body.len() > MAX_PEER_PAYLOAD {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Incremental peer-wire frame reader with bounded payload length.
pub struct PeerFramer {
    buffer: Vec<u8>,
    bitfield_len: usize,
}
impl PeerFramer {
    pub fn new(bitfield_len: usize) -> Self {
        Self {
            buffer: Vec::new(),
            bitfield_len,
        }
    }
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<PeerMessage>, Error> {
        if input.len().saturating_add(self.buffer.len()) > MAX_PEER_PAYLOAD * 2 {
            return Err(Error::Limit);
        }
        self.buffer.extend_from_slice(input);
        let mut messages = Vec::new();
        loop {
            if self.buffer.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes(self.buffer[..4].try_into().expect("4")) as usize;
            if len > MAX_PEER_PAYLOAD {
                return Err(Error::Limit);
            }
            if self.buffer.len() < 4 + len {
                break;
            }
            let payload = self.buffer[4..4 + len].to_vec();
            self.buffer.drain(..4 + len);
            messages.push(decode_peer_message(&payload, self.bitfield_len)?);
        }
        Ok(messages)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentStatus {
    Stopped,
    Verifying,
    Downloading,
    Seeding,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentState {
    pub meta: TorrentMeta,
    pub status: TorrentStatus,
    pub bitfield: Vec<u8>,
    pub downloaded: u64,
    pub uploaded: u64,
    pub peers: Vec<[u8; 32]>,
    pub tracker_interval_ms: u64,
    pub tracker_error: Option<String>,
}
impl TorrentState {
    pub fn new(meta: TorrentMeta) -> Self {
        let len = meta.pieces.len().div_ceil(8);
        Self {
            meta,
            status: TorrentStatus::Downloading,
            bitfield: vec![0; len],
            downloaded: 0,
            uploaded: 0,
            peers: Vec::new(),
            tracker_interval_ms: MIN_TRACKER_INTERVAL_SECS * 1000,
            tracker_error: None,
        }
    }
    pub fn has_piece(&self, index: usize) -> bool {
        index < self.meta.pieces.len() && self.bitfield[index / 8] & (0x80 >> (index % 8)) != 0
    }
    pub fn is_complete(&self) -> bool {
        (0..self.meta.pieces.len()).all(|index| self.has_piece(index))
    }
    pub fn complete(&mut self) {
        self.bitfield.fill(0xff);
        let spare = self.meta.pieces.len() % 8;
        if spare != 0
            && let Some(last) = self.bitfield.last_mut()
        {
            *last &= 0xff << (8 - spare);
        }
        self.downloaded = self.meta.total_length;
        self.status = TorrentStatus::Seeding;
    }
    pub fn apply_bitfield(&mut self, encoded: &[u8]) -> Result<bool, Error> {
        if encoded.len() != self.bitfield.len() {
            return Err(Error::State);
        }
        let spare = self.meta.pieces.len() % 8;
        if spare != 0
            && encoded
                .last()
                .is_some_and(|b| b & ((1 << (8 - spare)) - 1) != 0)
        {
            return Err(Error::State);
        }
        self.bitfield = encoded.to_vec();
        let done: usize = (0..self.meta.pieces.len())
            .filter(|index| self.has_piece(*index))
            .map(|index| self.meta.piece_size(index).unwrap_or(0))
            .sum();
        self.downloaded = done as u64;
        Ok(self.is_complete())
    }
    /// Verify and record a received piece. Returns true if a new piece was
    /// added (and false for duplicates).
    pub fn apply_piece(&mut self, index: usize, data: &[u8]) -> Result<bool, Error> {
        let expected = self.meta.piece_size(index).ok_or(Error::State)?;
        if data.len() != expected {
            return Err(Error::Peer);
        }
        if self.has_piece(index) {
            return Ok(false);
        }
        if sha1(data)[..] != self.meta.pieces[index][..] {
            return Err(Error::Peer);
        }
        self.bitfield[index / 8] |= 0x80 >> (index % 8);
        self.downloaded = self.downloaded.saturating_add(expected as u64);
        if self.is_complete() {
            self.status = TorrentStatus::Seeding;
        }
        Ok(true)
    }
    pub fn next_piece(&self, peer_bitfield: &[u8]) -> Option<usize> {
        if peer_bitfield.len() != self.bitfield.len() {
            return None;
        }
        (0..self.meta.pieces.len()).find(|index| {
            !self.has_piece(*index) && peer_bitfield[index / 8] & (0x80 >> (index % 8)) != 0
        })
    }
}

pub fn validate_block_request(meta: &TorrentMeta, request: &BlockRequest) -> Result<usize, Error> {
    let piece_size = meta.piece_size(request.index as usize).ok_or(Error::Peer)?;
    let length = usize::try_from(request.length).map_err(|_| Error::Peer)?;
    let begin = usize::try_from(request.begin).map_err(|_| Error::Peer)?;
    if length == 0
        || length > REQUEST_BLOCK_SIZE
        || begin.checked_add(length).is_none_or(|end| end > piece_size)
    {
        return Err(Error::Peer);
    }
    Ok(length)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Magnet {
    pub info_hash: [u8; 20],
    pub name: Option<String>,
    pub trackers: Vec<String>,
}

fn percent_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

pub fn parse_magnet(uri: &str) -> Result<Magnet, Error> {
    if uri.len() > 4096 || !uri.starts_with("magnet:?") {
        return Err(Error::MalformedMetaInfo);
    }
    let mut info_hash = None;
    let mut name = None;
    let mut trackers = Vec::new();
    for field in uri[8..].split('&') {
        if field.is_empty() {
            continue;
        }
        let Some((key, value)) = field.split_once('=') else {
            return Err(Error::MalformedMetaInfo);
        };
        match key {
            "xt" => {
                if info_hash.is_some() {
                    return Err(Error::MalformedMetaInfo);
                }
                let Some(hash) = value.strip_prefix("urn:btih:") else {
                    return Err(Error::UnsupportedVersion);
                };
                if hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let mut out = [0u8; 20];
                    for (index, byte) in out.iter_mut().enumerate() {
                        *byte = u8::from_str_radix(&hash[index * 2..index * 2 + 2], 16)
                            .map_err(|_| Error::MalformedMetaInfo)?;
                    }
                    info_hash = Some(out);
                } else if hash.len() == 32 {
                    use ghosts_i2p_core::encoding::{Limits, base32_decode};
                    let mut out = [0u8; 20];
                    let n = base32_decode(
                        hash.to_ascii_lowercase().as_bytes(),
                        &mut out,
                        Limits {
                            input: 32,
                            output: 20,
                        },
                    )
                    .map_err(|_| Error::MalformedMetaInfo)?;
                    if n != 20 {
                        return Err(Error::MalformedMetaInfo);
                    }
                    info_hash = Some(out);
                } else {
                    return Err(Error::MalformedMetaInfo);
                }
            }
            "dn" if name.is_none() => {
                let decoded = percent_decode(value).ok_or(Error::MalformedMetaInfo)?;
                name = Some(valid_component(&decoded).ok_or(Error::MalformedMetaInfo)?);
            }
            "tr" if trackers.len() < MAX_TRACKERS => {
                let decoded = percent_decode(value).ok_or(Error::MalformedMetaInfo)?;
                let text = std::str::from_utf8(&decoded).map_err(|_| Error::MalformedMetaInfo)?;
                if !valid_tracker(text) {
                    return Err(Error::Tracker);
                }
                if !trackers.iter().any(|existing| existing == text) {
                    trackers.push(text.to_owned());
                }
            }
            _ => {}
        }
    }
    Ok(Magnet {
        info_hash: info_hash.ok_or(Error::MalformedMetaInfo)?,
        name,
        trackers,
    })
}

impl Magnet {
    pub fn to_uri(&self) -> String {
        let mut out = String::from("magnet:?xt=urn:btih:");
        for byte in self.info_hash {
            out.push_str(&format!("{byte:02x}"));
        }
        if let Some(name) = &self.name {
            out.push_str("&dn=");
            out.push_str(&percent_encode_bytes(name.as_bytes()));
        }
        for tracker in &self.trackers {
            out.push_str("&tr=");
            out.push_str(&percent_encode_bytes(tracker.as_bytes()));
        }
        out
    }
}

impl TorrentMeta {
    /// Rebuild a minimal single-file/multi-file `.torrent` document (`announce`
    /// plus the exact signed `info` bytes).
    pub fn torrent_file_content(&self) -> Result<Vec<u8>, Error> {
        if self.info_bytes.is_empty() {
            return Err(Error::MalformedMetaInfo);
        }
        let mut out = Vec::with_capacity(self.info_bytes.len() + 96);
        out.push(b'd');
        if let Some(announce) = &self.announce {
            out.extend_from_slice(&bencode_encode(&Bencode::Bytes(b"announce".to_vec()))?);
            out.extend_from_slice(&bencode_encode(&Bencode::Bytes(
                announce.as_bytes().to_vec(),
            ))?);
        }
        out.extend_from_slice(&bencode_encode(&Bencode::Bytes(b"info".to_vec()))?);
        out.extend_from_slice(&self.info_bytes);
        out.push(b'e');
        if out.len() > MAX_BENCODE_BYTES {
            return Err(Error::Limit);
        }
        Ok(out)
    }
}

/// BEP9 `ut_metadata` bounded block reassembly for magnet metadata exchange.
pub struct MetadataTransfer {
    info_hash: [u8; 20],
    total_size: usize,
    piece_length: usize,
    pieces: Vec<Vec<u8>>,
    received: Vec<bool>,
}
impl MetadataTransfer {
    pub fn new(info_hash: [u8; 20], total_size: usize) -> Result<Self, Error> {
        let piece_length = REQUEST_BLOCK_SIZE;
        if total_size == 0 || total_size > MAX_BENCODE_BYTES {
            return Err(Error::Limit);
        }
        let count = total_size.div_ceil(piece_length);
        Ok(Self {
            info_hash,
            total_size,
            piece_length,
            pieces: vec![Vec::new(); count],
            received: vec![false; count],
        })
    }
    pub fn info_hash(&self) -> [u8; 20] {
        self.info_hash
    }
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }
    pub fn total_size(&self) -> usize {
        self.total_size
    }
    pub fn expected_piece_len(&self, index: usize) -> Option<usize> {
        if index >= self.pieces.len() {
            return None;
        }
        let start = index * self.piece_length;
        Some((self.total_size - start).min(self.piece_length))
    }
    pub fn next_piece(&self) -> Option<usize> {
        (0..self.pieces.len()).find(|index| !self.received[*index])
    }
    pub fn piece_data(&self, index: usize) -> Option<&[u8]> {
        self.received
            .get(index)
            .copied()
            .unwrap_or(false)
            .then_some(self.pieces.get(index).map(Vec::as_slice))?
    }
    pub fn apply_piece(&mut self, index: usize, data: &[u8]) -> Result<bool, Error> {
        let expected = self.expected_piece_len(index).ok_or(Error::State)?;
        if data.len() != expected {
            return Err(Error::Peer);
        }
        if self.received[index] {
            return Ok(false);
        }
        self.pieces[index] = data.to_vec();
        self.received[index] = true;
        Ok(true)
    }
    pub fn complete(&self) -> bool {
        self.received.iter().all(|received| *received)
    }
    pub fn received_piece_count(&self) -> usize {
        self.received.iter().filter(|received| **received).count()
    }
    /// Assemble the complete metadata bytes, returning `None` while incomplete.
    pub fn assemble(&self) -> Option<Vec<u8>> {
        if !self.complete() {
            return None;
        }
        let mut out = Vec::with_capacity(self.total_size);
        for piece in &self.pieces {
            out.extend_from_slice(piece);
        }
        Some(out)
    }
    /// Parse completed BEP9 metadata (the raw `info` dictionary) by wrapping
    /// it in a minimal torrent document and checking the requested info hash.
    pub fn parse_metainfo(&self) -> Result<TorrentMeta, Error> {
        let bytes = self.assemble().ok_or(Error::State)?;
        let mut wrapper = Vec::with_capacity(bytes.len() + 8);
        wrapper.extend_from_slice(b"d4:info");
        wrapper.extend_from_slice(&bytes);
        wrapper.push(b'e');
        let meta = parse_metainfo(&wrapper)?;
        if meta.info_hash != self.info_hash {
            return Err(Error::State);
        }
        Ok(meta)
    }
}

impl TorrentState {
    pub fn resume_bytes(&self) -> &[u8] {
        &self.bitfield
    }
    pub fn apply_resume(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        let complete = self.apply_bitfield(bytes)?;
        if complete {
            self.status = TorrentStatus::Seeding;
        }
        Ok(complete)
    }
    pub fn stop(&mut self) {
        self.status = TorrentStatus::Stopped;
    }
    pub fn start(&mut self) {
        self.status = if self.is_complete() {
            TorrentStatus::Seeding
        } else {
            TorrentStatus::Downloading
        };
    }
    pub fn apply_tracker(&mut self, response: &TrackerResponse) {
        self.tracker_interval_ms = response.interval_ms;
        self.tracker_error = response.error.clone();
        if response.error.is_none() {
            let mut peers = response.peers.clone();
            for (ip, port) in &response.ipv4_peers {
                if let IpAddr::V4(v4) = ip {
                    let mut hash = [0u8; 32];
                    hash[..4].copy_from_slice(&v4.octets());
                    hash[4..6].copy_from_slice(&port.to_be_bytes());
                    if !peers.contains(&hash) && peers.len() < MAX_TRACKER_PEERS {
                        peers.push(hash);
                    }
                }
            }
            self.peers = peers;
        }
    }
}

/// Bounded offline torrent registry mirroring the i2pd torrent list lifecycle
/// (numeric IDs by insertion order, start/stop/remove and tracker stats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTorrent {
    pub info_hash: [u8; 20],
    pub name: Option<String>,
    pub trackers: Vec<String>,
    pub peers: Vec<[u8; 32]>,
}
impl PendingTorrent {
    pub fn apply_tracker(&mut self, response: &TrackerResponse) {
        if response.error.is_some() {
            return;
        }
        for peer in &response.peers {
            if !self.peers.contains(peer) && self.peers.len() < MAX_TRACKER_PEERS {
                self.peers.push(*peer);
            }
        }
    }
}

/// Bounded offline torrent registry mirroring the i2pd torrent list lifecycle
/// (numeric IDs by insertion order, start/stop/remove and tracker stats).
#[derive(Default)]
pub struct TorrentRegistry {
    torrents: BTreeMap<[u8; 20], (u32, TorrentState)>,
    pending: BTreeMap<[u8; 20], (u32, PendingTorrent)>,
    next_id: u32,
}
impl TorrentRegistry {
    pub fn new() -> Self {
        Self {
            torrents: BTreeMap::new(),
            pending: BTreeMap::new(),
            next_id: 1,
        }
    }
    fn allocate_id(&mut self) -> Result<u32, Error> {
        if self.torrents.len().saturating_add(self.pending.len()) >= 128 {
            return Err(Error::Limit);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Error::Limit)?;
        Ok(id)
    }
    pub fn add(&mut self, meta: TorrentMeta) -> Result<(u32, bool), Error> {
        if let Some((id, _)) = self.torrents.get(&meta.info_hash) {
            return Ok((*id, false));
        }
        let promoted = self.pending.remove(&meta.info_hash);
        let id = if let Some((id, _)) = promoted {
            id
        } else {
            self.allocate_id()?
        };
        self.torrents
            .insert(meta.info_hash, (id, TorrentState::new(meta)));
        Ok((id, true))
    }
    /// Add a magnet-only entry that waits for metadata before becoming a full
    /// `TorrentState`. Duplicate hashes return the existing ID.
    pub fn add_pending(
        &mut self,
        info_hash: [u8; 20],
        name: Option<String>,
        trackers: Vec<String>,
    ) -> Result<(u32, bool), Error> {
        if let Some((id, _)) = self.torrents.get(&info_hash) {
            return Ok((*id, false));
        }
        if let Some((id, _)) = self.pending.get(&info_hash) {
            return Ok((*id, false));
        }
        let id = self.allocate_id()?;
        self.pending.insert(
            info_hash,
            (
                id,
                PendingTorrent {
                    info_hash,
                    name,
                    trackers,
                    peers: Vec::new(),
                },
            ),
        );
        Ok((id, true))
    }
    pub fn count(&self) -> usize {
        self.torrents.len() + self.pending.len()
    }
    pub fn ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self
            .torrents
            .values()
            .map(|(id, _)| *id)
            .chain(self.pending.values().map(|(id, _)| *id))
            .collect();
        ids.sort_unstable();
        ids
    }
    pub fn find_id(&self, info_hash: &[u8; 20]) -> Option<u32> {
        self.torrents
            .get(info_hash)
            .map(|(id, _)| *id)
            .or_else(|| self.pending.get(info_hash).map(|(id, _)| *id))
    }
    pub fn get(&self, id: u32) -> Option<&TorrentState> {
        self.torrents
            .values()
            .find(|(current, _)| *current == id)
            .map(|(_, state)| state)
    }
    pub fn get_mut(&mut self, id: u32) -> Option<&mut TorrentState> {
        self.torrents
            .values_mut()
            .find(|(current, _)| *current == id)
            .map(|(_, state)| state)
    }
    pub fn get_pending(&self, id: u32) -> Option<&PendingTorrent> {
        self.pending
            .values()
            .find(|(current, _)| *current == id)
            .map(|(_, pending)| pending)
    }
    pub fn get_pending_mut(&mut self, id: u32) -> Option<&mut PendingTorrent> {
        self.pending
            .values_mut()
            .find(|(current, _)| *current == id)
            .map(|(_, pending)| pending)
    }
    pub fn entries(&self) -> Vec<(u32, &TorrentState)> {
        let mut entries: Vec<(u32, &TorrentState)> = self
            .torrents
            .values()
            .map(|(id, state)| (*id, state))
            .collect();
        entries.sort_by_key(|(id, _)| *id);
        entries
    }
    pub fn pending_entries(&self) -> Vec<(u32, &PendingTorrent)> {
        let mut entries: Vec<(u32, &PendingTorrent)> = self
            .pending
            .values()
            .map(|(id, pending)| (*id, pending))
            .collect();
        entries.sort_by_key(|(id, _)| *id);
        entries
    }
    pub fn remove(&mut self, id: u32) -> bool {
        if let Some(hash) = self
            .torrents
            .iter()
            .find_map(|(hash, (current, _))| (*current == id).then_some(*hash))
        {
            self.torrents.remove(&hash);
            return true;
        }
        if let Some(hash) = self
            .pending
            .iter()
            .find_map(|(hash, (current, _))| (*current == id).then_some(*hash))
        {
            self.pending.remove(&hash);
            return true;
        }
        false
    }
    pub fn remove_all(&mut self) -> usize {
        let removed = self.count();
        self.torrents.clear();
        self.pending.clear();
        removed
    }
    pub fn stop(&mut self, id: u32) -> bool {
        if let Some(state) = self.get_mut(id) {
            state.stop();
            true
        } else {
            self.pending.values().any(|(current, _)| *current == id)
        }
    }
    pub fn start(&mut self, id: u32) -> bool {
        if let Some(state) = self.get_mut(id) {
            state.start();
            true
        } else {
            self.pending.values().any(|(current, _)| *current == id)
        }
    }
    pub fn verify(&mut self, id: u32) -> bool {
        if let Some(state) = self.get_mut(id) {
            state.status = TorrentStatus::Verifying;
            true
        } else {
            self.pending.values().any(|(current, _)| *current == id)
        }
    }
    pub fn session_stats(&self) -> (usize, u64, u64, usize) {
        let active = self
            .torrents
            .values()
            .filter(|(_, state)| state.status != TorrentStatus::Stopped)
            .count()
            + self.pending.len();
        let downloaded: u64 = self
            .torrents
            .values()
            .map(|(_, state)| state.downloaded)
            .sum();
        let uploaded: u64 = self
            .torrents
            .values()
            .map(|(_, state)| state.uploaded)
            .sum();
        (active, downloaded, uploaded, self.count())
    }
}
