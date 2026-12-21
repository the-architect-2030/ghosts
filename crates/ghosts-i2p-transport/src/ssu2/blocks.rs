//! Typed SSU2 blocks. Bodies are meaningful only after packet authentication;
//! this layer enforces framing and the reference's fixed field sizes, but gives
//! no replay, identity or authorization guarantee.
use super::{
    packet::{Error, MAX_BODY},
    reliable::parse_ack,
};
use ghosts_i2p_core::compression::{CompressionLevel, gunzip, gzip_compress};
use ghosts_i2p_protocol::router_info::MAX_RECORD_LEN;
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub const DATETIME: u8 = 0;
pub const OPTIONS: u8 = 1;
pub const ROUTER_INFO: u8 = 2;
pub const I2NP: u8 = 3;
pub const FIRST_FRAGMENT: u8 = 4;
pub const FOLLOW_ON_FRAGMENT: u8 = 5;
pub const TERMINATION: u8 = 6;
pub const RELAY_REQUEST: u8 = 7;
pub const RELAY_RESPONSE: u8 = 8;
pub const RELAY_INTRO: u8 = 9;
pub const PEER_TEST: u8 = 10;
pub const NEXT_NONCE: u8 = 11;
pub const ACK: u8 = 12;
pub const ADDRESS: u8 = 13;
pub const INTRO_KEY: u8 = 14;
pub const RELAY_TAG_REQUEST: u8 = 15;
pub const RELAY_TAG: u8 = 16;
pub const NEW_TOKEN: u8 = 17;
pub const PATH_CHALLENGE: u8 = 18;
pub const PATH_RESPONSE: u8 = 19;
pub const FIRST_PACKET_NUMBER: u8 = 20;
pub const PADDING: u8 = 254;

/// RouterInfo flag bits from `SSU2Session.h`.
pub const ROUTER_INFO_FLOOD: u8 = 0x01;
pub const ROUTER_INFO_GZIP: u8 = 0x02;

/// i2pd's termination reason values. Unknown values are preserved so a peer
/// cannot be rejected solely for a newer reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationReason {
    NormalClose,
    TerminationReceived,
    IdleTimeout,
    RouterShutdown,
    DataPhaseAeadFailure,
    IncompatibleOptions,
    IncompatibleSignatureType,
    ClockSkew,
    PaddingViolation,
    AeadFramingError,
    PayloadFormatError,
    SessionRequestError,
    SessionCreatedError,
    SessionConfirmedError,
    Timeout,
    RouterInfoSignatureVerificationFail,
    InvalidS,
    Banned,
    BadToken,
    ConnectionLimits,
    IncompatibleVersion,
    WrongNetId,
    ReplacedByNewSession,
    Unknown(u8),
}
impl TerminationReason {
    pub fn from_byte(value: u8) -> Self {
        match value {
            0 => Self::NormalClose,
            1 => Self::TerminationReceived,
            2 => Self::IdleTimeout,
            3 => Self::RouterShutdown,
            4 => Self::DataPhaseAeadFailure,
            5 => Self::IncompatibleOptions,
            6 => Self::IncompatibleSignatureType,
            7 => Self::ClockSkew,
            8 => Self::PaddingViolation,
            9 => Self::AeadFramingError,
            10 => Self::PayloadFormatError,
            11 => Self::SessionRequestError,
            12 => Self::SessionCreatedError,
            13 => Self::SessionConfirmedError,
            14 => Self::Timeout,
            15 => Self::RouterInfoSignatureVerificationFail,
            16 => Self::InvalidS,
            17 => Self::Banned,
            18 => Self::BadToken,
            19 => Self::ConnectionLimits,
            20 => Self::IncompatibleVersion,
            21 => Self::WrongNetId,
            22 => Self::ReplacedByNewSession,
            other => Self::Unknown(other),
        }
    }
    pub fn as_byte(self) -> u8 {
        match self {
            Self::NormalClose => 0,
            Self::TerminationReceived => 1,
            Self::IdleTimeout => 2,
            Self::RouterShutdown => 3,
            Self::DataPhaseAeadFailure => 4,
            Self::IncompatibleOptions => 5,
            Self::IncompatibleSignatureType => 6,
            Self::ClockSkew => 7,
            Self::PaddingViolation => 8,
            Self::AeadFramingError => 9,
            Self::PayloadFormatError => 10,
            Self::SessionRequestError => 11,
            Self::SessionCreatedError => 12,
            Self::SessionConfirmedError => 13,
            Self::Timeout => 14,
            Self::RouterInfoSignatureVerificationFail => 15,
            Self::InvalidS => 16,
            Self::Banned => 17,
            Self::BadToken => 18,
            Self::ConnectionLimits => 19,
            Self::IncompatibleVersion => 20,
            Self::WrongNetId => 21,
            Self::ReplacedByNewSession => 22,
            Self::Unknown(value) => value,
        }
    }
}

/// A RouterInfo block body. `flood_requested` mirrors flag bit 0; it is a
/// request hint, not an instruction this layer follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterInfoBlock {
    pub flood_requested: bool,
    pub record: Vec<u8>,
}

fn frame(kind: u8, body: &[u8], capacity: usize) -> Result<Vec<u8>, Error> {
    let total = body.len().checked_add(3).ok_or(Error::Length)?;
    if total > capacity.min(MAX_BODY) {
        return Err(Error::Length);
    }
    let length = u16::try_from(body.len()).map_err(|_| Error::Length)?;
    let mut out = Vec::with_capacity(total);
    out.push(kind);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

fn small(kind: u8, body: &[u8]) -> Vec<u8> {
    debug_assert!(body.len() <= usize::from(u16::MAX));
    let mut out = Vec::with_capacity(body.len() + 3);
    out.push(kind);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Four-byte seconds since the Unix epoch.
pub fn datetime(seconds: u32) -> Vec<u8> {
    small(DATETIME, &seconds.to_be_bytes())
}
pub fn parse_datetime(body: &[u8]) -> Result<u32, Error> {
    let bytes = body.get(..4).ok_or(Error::Length)?;
    Ok(u32::from_be_bytes(bytes.try_into().expect("four bytes")))
}

/// Eight-byte receive packet number plus a reason byte.
pub fn termination(packet: u64, reason: TerminationReason) -> Vec<u8> {
    let mut body = packet.to_be_bytes().to_vec();
    body.push(reason.as_byte());
    small(TERMINATION, &body)
}
pub fn parse_termination(body: &[u8]) -> Result<(u64, TerminationReason), Error> {
    let bytes = body.get(..9).ok_or(Error::Length)?;
    let packet = u64::from_be_bytes(bytes[..8].try_into().expect("eight bytes"));
    Ok((packet, TerminationReason::from_byte(bytes[8])))
}

/// Port followed by four or sixteen address bytes; the length selects the
/// family, exactly as `ExtractEndpoint` does.
pub fn address(endpoint: SocketAddr) -> Vec<u8> {
    let mut body = endpoint.port().to_be_bytes().to_vec();
    match endpoint.ip() {
        std::net::IpAddr::V4(v4) => body.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => body.extend_from_slice(&v6.octets()),
    }
    small(ADDRESS, &body)
}
pub fn parse_address(body: &[u8]) -> Result<SocketAddr, Error> {
    let port = u16::from_be_bytes(
        body.get(..2)
            .ok_or(Error::Length)?
            .try_into()
            .expect("port"),
    );
    match body.len() {
        6 => {
            let octets: [u8; 4] = body[2..].try_into().expect("four bytes");
            Ok(SocketAddr::from((Ipv4Addr::from(octets), port)))
        }
        18 => {
            let octets: [u8; 16] = body[2..].try_into().expect("sixteen bytes");
            Ok(SocketAddr::from((Ipv6Addr::from(octets), port)))
        }
        _ => Err(Error::Length),
    }
}

fn endpoint_body(endpoint: SocketAddr) -> Vec<u8> {
    let mut body = endpoint.port().to_be_bytes().to_vec();
    match endpoint.ip() {
        std::net::IpAddr::V4(v4) => body.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => body.extend_from_slice(&v6.octets()),
    }
    body
}
fn parse_endpoint_body(body: &[u8]) -> Result<SocketAddr, Error> {
    if body.len() != 6 && body.len() != 18 {
        return Err(Error::Length);
    }
    let port = u16::from_be_bytes([body[0], body[1]]);
    match body.len() {
        6 => Ok(SocketAddr::from((
            Ipv4Addr::from(<[u8; 4]>::try_from(&body[2..]).expect("four bytes")),
            port,
        ))),
        18 => Ok(SocketAddr::from((
            Ipv6Addr::from(<[u8; 16]>::try_from(&body[2..]).expect("sixteen bytes")),
            port,
        ))),
        _ => Err(Error::Length),
    }
}

/// RelayRequest block body (after the 3-byte block header): flag, nonce,
/// relay tag, timestamp, version, address length, endpoint and signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRequestBlock<'a> {
    pub nonce: u32,
    pub relay_tag: u32,
    pub timestamp: u32,
    pub version: u8,
    pub endpoint: SocketAddr,
    pub signature: &'a [u8],
}
pub fn relay_request(
    nonce: u32,
    relay_tag: u32,
    timestamp: u32,
    version: u8,
    endpoint: SocketAddr,
    signature: &[u8],
) -> Result<Vec<u8>, Error> {
    let endpoint = endpoint_body(endpoint);
    let mut body = Vec::with_capacity(15 + endpoint.len() + signature.len());
    body.push(0);
    body.extend_from_slice(&nonce.to_be_bytes());
    body.extend_from_slice(&relay_tag.to_be_bytes());
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.push(version);
    body.push(endpoint.len() as u8);
    body.extend_from_slice(&endpoint);
    body.extend_from_slice(signature);
    frame(RELAY_REQUEST, &body, MAX_BODY)
}
pub fn parse_relay_request(body: &[u8]) -> Result<RelayRequestBlock<'_>, Error> {
    if body.len() < 15 || body[0] != 0 {
        return Err(Error::Length);
    }
    let nonce = u32::from_be_bytes(body[1..5].try_into().expect("nonce"));
    let relay_tag = u32::from_be_bytes(body[5..9].try_into().expect("tag"));
    let timestamp = u32::from_be_bytes(body[9..13].try_into().expect("timestamp"));
    let version = body[13];
    let address_len = usize::from(body[14]);
    let end = 15usize.checked_add(address_len).ok_or(Error::Length)?;
    if end > body.len() {
        return Err(Error::Length);
    }
    let endpoint = parse_endpoint_body(&body[15..end])?;
    let signature = &body[end..];
    if signature.is_empty() {
        return Err(Error::Length);
    }
    Ok(RelayRequestBlock {
        nonce,
        relay_tag,
        timestamp,
        version,
        endpoint,
        signature,
    })
}

/// RelayResponse block body: flag, code, nonce, timestamp, version, optional
/// accepted endpoint and signature, plus an 8-byte token for code 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayResponseBlock<'a> {
    pub code: u8,
    pub nonce: u32,
    pub timestamp: u32,
    pub version: u8,
    pub endpoint: Option<SocketAddr>,
    pub signature: &'a [u8],
    pub token: Option<[u8; 8]>,
}
pub fn relay_response(
    code: u8,
    nonce: u32,
    timestamp: u32,
    endpoint: Option<SocketAddr>,
    signature: &[u8],
    token: Option<[u8; 8]>,
) -> Result<Vec<u8>, Error> {
    let endpoint = endpoint.map(endpoint_body).unwrap_or_default();
    let mut body = Vec::with_capacity(12 + endpoint.len() + signature.len() + 8);
    body.push(0);
    body.push(code);
    body.extend_from_slice(&nonce.to_be_bytes());
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.push(2);
    body.push(endpoint.len() as u8);
    body.extend_from_slice(&endpoint);
    body.extend_from_slice(signature);
    if code == 0 {
        let token = token.ok_or(Error::Length)?;
        body.extend_from_slice(&token);
    } else if token.is_some() {
        return Err(Error::Length);
    }
    frame(RELAY_RESPONSE, &body, MAX_BODY)
}
pub fn parse_relay_response(body: &[u8]) -> Result<RelayResponseBlock<'_>, Error> {
    if body.len() < 12 || body[0] != 0 {
        return Err(Error::Length);
    }
    let code = body[1];
    let nonce = u32::from_be_bytes(body[2..6].try_into().expect("nonce"));
    let timestamp = u32::from_be_bytes(body[6..10].try_into().expect("timestamp"));
    let version = body[10];
    let address_len = usize::from(body[11]);
    let endpoint_start = 12usize;
    let endpoint_end = endpoint_start
        .checked_add(address_len)
        .ok_or(Error::Length)?;
    if endpoint_end > body.len() {
        return Err(Error::Length);
    }
    let endpoint = if address_len == 0 {
        None
    } else {
        Some(parse_endpoint_body(&body[endpoint_start..endpoint_end])?)
    };
    let remaining = &body[endpoint_end..];
    let (signature, token) = if code == 0 {
        if remaining.len() < 9 {
            return Err(Error::Length);
        }
        let split = remaining.len() - 8;
        (
            &remaining[..split],
            Some(<[u8; 8]>::try_from(&remaining[split..]).expect("token")),
        )
    } else {
        (remaining, None)
    };
    if signature.is_empty() {
        return Err(Error::Length);
    }
    Ok(RelayResponseBlock {
        code,
        nonce,
        timestamp,
        version,
        endpoint,
        signature,
        token,
    })
}

/// RelayIntro block body: flag, 32-byte Alice router hash and the signed
/// RelayRequest payload copied without its own block header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayIntroBlock<'a> {
    pub alice_hash: [u8; 32],
    pub intro: &'a [u8],
}
pub fn relay_intro(alice_hash: &[u8; 32], intro: &[u8]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::with_capacity(33 + intro.len());
    body.push(0);
    body.extend_from_slice(alice_hash);
    body.extend_from_slice(intro);
    frame(RELAY_INTRO, &body, MAX_BODY)
}
pub fn parse_relay_intro(body: &[u8]) -> Result<RelayIntroBlock<'_>, Error> {
    if body.len() < 34 || body[0] != 0 {
        return Err(Error::Length);
    }
    let alice_hash: [u8; 32] = body[1..33].try_into().expect("hash");
    Ok(RelayIntroBlock {
        alice_hash,
        intro: &body[33..],
    })
}

/// PeerTest block body: message number, code, flag, optional 32-byte router
/// hash and opaque signed data whose verification belongs to the identity layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTestBlock<'a> {
    pub message: u8,
    pub code: u8,
    pub router_hash: Option<[u8; 32]>,
    pub signed_data: &'a [u8],
}
pub fn peer_test(
    message: u8,
    code: u8,
    router_hash: Option<&[u8; 32]>,
    signed_data: &[u8],
) -> Result<Vec<u8>, Error> {
    if message == 0 || !(1..=7).contains(&message) || signed_data.is_empty() {
        return Err(Error::Length);
    }
    let carries_hash = message == 2 || message == 4;
    if carries_hash != router_hash.is_some() {
        return Err(Error::Length);
    }
    let mut body = Vec::with_capacity(3 + router_hash.map_or(0, |_| 32) + signed_data.len());
    body.push(message);
    body.push(code);
    body.push(0);
    if let Some(hash) = router_hash {
        body.extend_from_slice(hash);
    }
    body.extend_from_slice(signed_data);
    frame(PEER_TEST, &body, MAX_BODY)
}
pub fn parse_peer_test(body: &[u8]) -> Result<PeerTestBlock<'_>, Error> {
    if body.len() < 4 || body[2] != 0 || body[0] == 0 || body[0] > 7 {
        return Err(Error::Length);
    }
    // Only messages 2 and 4 carry the 32-byte router hash ahead of signed data.
    let carries_hash = body[0] == 2 || body[0] == 4;
    let offset = if carries_hash { 35 } else { 3 };
    if body.len() < offset + 1 {
        return Err(Error::Length);
    }
    let router_hash = carries_hash.then(|| body[3..35].try_into().expect("hash"));
    Ok(PeerTestBlock {
        message: body[0],
        code: body[1],
        router_hash,
        signed_data: &body[offset..],
    })
}

/// Opaque eight-byte challenge/response value.
pub fn path_challenge(value: [u8; 8]) -> Vec<u8> {
    small(PATH_CHALLENGE, &value)
}
pub fn path_response(value: [u8; 8]) -> Vec<u8> {
    small(PATH_RESPONSE, &value)
}
pub fn parse_path(body: &[u8]) -> Result<[u8; 8], Error> {
    body.try_into().map_err(|_| Error::Length)
}

/// Zero padding. The reference emits an unpredictable length; callers choose
/// the size so a packet still fits its budget.
pub fn padding(len: usize) -> Result<Vec<u8>, Error> {
    if len.checked_add(3).is_none_or(|total| total > MAX_BODY) {
        return Err(Error::Length);
    }
    frame(PADDING, &vec![0; len], MAX_BODY)
}

/// Build a RouterInfo block within `capacity` total bytes. The reference keeps
/// a record raw only while `len + 5 < capacity` (strict); otherwise it deflates
/// at level 9 and fails when the member cannot fit. The record itself is capped
/// at the database's `MAX_RI_BUFFER_SIZE`.
pub fn router_info(record: &[u8], capacity: usize) -> Result<Vec<u8>, Error> {
    if record.len() > MAX_RECORD_LEN {
        return Err(Error::Length);
    }
    let budget = capacity.min(MAX_BODY);
    let body = if record.len().checked_add(5).is_some_and(|n| n < budget) {
        let mut body = Vec::with_capacity(record.len() + 2);
        body.push(0);
        body.push(1);
        body.extend_from_slice(record);
        body
    } else {
        let gzip = gzip_compress(record, CompressionLevel::Best);
        if gzip.len().checked_add(5).is_none_or(|n| n > budget) {
            return Err(Error::Length);
        }
        let mut body = Vec::with_capacity(gzip.len() + 2);
        body.push(ROUTER_INFO_GZIP);
        body.push(1);
        body.extend_from_slice(&gzip);
        body
    };
    frame(ROUTER_INFO, &body, budget)
}

/// Decode a RouterInfo block body. Only a complete, single-fragment record is
/// accepted; `frag` must be one, as the reference always writes it. Gzip is
/// bounded to the same 3072-byte record limit as a raw block.
pub fn parse_router_info(body: &[u8]) -> Result<RouterInfoBlock, Error> {
    let [flags, frag, record @ ..] = body else {
        return Err(Error::Length);
    };
    if flags & !(ROUTER_INFO_FLOOD | ROUTER_INFO_GZIP) != 0 {
        return Err(Error::Unsupported);
    }
    if *frag != 1 {
        return Err(Error::Unsupported);
    }
    let record = if flags & ROUTER_INFO_GZIP != 0 {
        gunzip(record, MAX_RECORD_LEN).map_err(|_| Error::Block)?
    } else if record.len() <= MAX_RECORD_LEN {
        record.to_vec()
    } else {
        return Err(Error::Length);
    };
    Ok(RouterInfoBlock {
        flood_requested: flags & ROUTER_INFO_FLOOD != 0,
        record,
    })
}

/// Relay tag request: an empty body asking a peer to allocate a 4-byte tag.
pub fn relay_tag_request() -> Vec<u8> {
    small(RELAY_TAG_REQUEST, &[])
}
pub fn parse_relay_tag_request(body: &[u8]) -> Result<(), Error> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(Error::Length)
    }
}

/// Four-byte relay tag returned by an introducer.
pub fn relay_tag(tag: u32) -> Vec<u8> {
    small(RELAY_TAG, &tag.to_be_bytes())
}
pub fn parse_relay_tag(body: &[u8]) -> Result<u32, Error> {
    let bytes = body.try_into().map_err(|_| Error::Length)?;
    Ok(u32::from_be_bytes(bytes))
}

/// NewToken: 4-byte expiration seconds plus an opaque 8-byte token.
pub fn new_token(expires: u32, token: [u8; 8]) -> Vec<u8> {
    let mut body = expires.to_be_bytes().to_vec();
    body.extend_from_slice(&token);
    small(NEW_TOKEN, &body)
}
pub fn parse_new_token(body: &[u8]) -> Result<(u32, [u8; 8]), Error> {
    if body.len() != 12 {
        return Err(Error::Length);
    }
    let expires = u32::from_be_bytes(body[..4].try_into().expect("expiry"));
    let token = body[4..].try_into().expect("token");
    Ok((expires, token))
}

/// One framed block. Opaque variants are retained so an unknown extension is
/// visible rather than silently dropped; no handler is implied.
#[derive(Debug)]
pub enum Block<'a> {
    DateTime(u32),
    Options(&'a [u8]),
    RouterInfo(RouterInfoBlock),
    I2np(&'a [u8]),
    FirstFragment(&'a [u8]),
    FollowOnFragment(&'a [u8]),
    Termination {
        packet: u64,
        reason: TerminationReason,
    },
    Ack(BTreeSet<u32>),
    Address(SocketAddr),
    RelayRequest(RelayRequestBlock<'a>),
    RelayResponse(RelayResponseBlock<'a>),
    RelayIntro(RelayIntroBlock<'a>),
    PeerTest(PeerTestBlock<'a>),
    RelayTagRequest,
    RelayTag(u32),
    NewToken {
        expires: u32,
        token: [u8; 8],
    },
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    Padding(&'a [u8]),
    Other(u8, &'a [u8]),
}
impl Block<'_> {
    pub fn kind(&self) -> u8 {
        match self {
            Self::DateTime(_) => DATETIME,
            Self::Options(_) => OPTIONS,
            Self::RouterInfo(_) => ROUTER_INFO,
            Self::I2np(_) => I2NP,
            Self::FirstFragment(_) => FIRST_FRAGMENT,
            Self::FollowOnFragment(_) => FOLLOW_ON_FRAGMENT,
            Self::Termination { .. } => TERMINATION,
            Self::Ack(_) => ACK,
            Self::Address(_) => ADDRESS,
            Self::RelayRequest(_) => RELAY_REQUEST,
            Self::RelayResponse(_) => RELAY_RESPONSE,
            Self::RelayIntro(_) => RELAY_INTRO,
            Self::PeerTest(_) => PEER_TEST,
            Self::RelayTagRequest => RELAY_TAG_REQUEST,
            Self::RelayTag(_) => RELAY_TAG,
            Self::NewToken { .. } => NEW_TOKEN,
            Self::PathChallenge(_) => PATH_CHALLENGE,
            Self::PathResponse(_) => PATH_RESPONSE,
            Self::Padding(_) => PADDING,
            Self::Other(kind, _) => *kind,
        }
    }
}

/// Decode a whole authenticated body. Framing, ACK syntax, required padding
/// position and fixed sizes of date/time, termination, address, relay tag,
/// new-token and path blocks are checked before any value is returned. Unknown block types remain
/// opaque and do not abort the packet.
pub fn decode(bytes: &[u8]) -> Result<Vec<Block<'_>>, Error> {
    let mut out = Vec::new();
    for (kind, body) in super::reliable::blocks(bytes)? {
        out.push(match kind {
            DATETIME => Block::DateTime(parse_datetime(body)?),
            OPTIONS => Block::Options(body),
            ROUTER_INFO => Block::RouterInfo(parse_router_info(body)?),
            I2NP => Block::I2np(body),
            FIRST_FRAGMENT => Block::FirstFragment(body),
            FOLLOW_ON_FRAGMENT => Block::FollowOnFragment(body),
            TERMINATION => {
                let (packet, reason) = parse_termination(body)?;
                Block::Termination { packet, reason }
            }
            ACK => Block::Ack(parse_ack(body)?),
            ADDRESS => Block::Address(parse_address(body)?),
            RELAY_REQUEST => Block::RelayRequest(parse_relay_request(body)?),
            RELAY_RESPONSE => Block::RelayResponse(parse_relay_response(body)?),
            RELAY_INTRO => Block::RelayIntro(parse_relay_intro(body)?),
            PEER_TEST => Block::PeerTest(parse_peer_test(body)?),
            RELAY_TAG_REQUEST => {
                parse_relay_tag_request(body)?;
                Block::RelayTagRequest
            }
            RELAY_TAG => Block::RelayTag(parse_relay_tag(body)?),
            NEW_TOKEN => {
                let (expires, token) = parse_new_token(body)?;
                Block::NewToken { expires, token }
            }
            PATH_CHALLENGE => Block::PathChallenge(parse_path(body)?),
            PATH_RESPONSE => Block::PathResponse(parse_path(body)?),
            PADDING => Block::Padding(body),
            other => Block::Other(other, body),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[test]
    fn relay_and_peer_test_blocks_keep_reference_layout_and_bounds() {
        let endpoint: SocketAddr = "192.0.2.10:12345".parse().unwrap();
        let request = relay_request(7, 99, 1234, 2, endpoint, &[0xaa; 64]).unwrap();
        let decoded = decode(&request).unwrap();
        match &decoded[0] {
            Block::RelayRequest(block) => {
                assert_eq!(block.nonce, 7);
                assert_eq!(block.relay_tag, 99);
                assert_eq!(block.timestamp, 1234);
                assert_eq!(block.version, 2);
                assert_eq!(block.endpoint, endpoint);
                assert_eq!(block.signature, &[0xaa; 64]);
            }
            other => panic!("unexpected block {other:?}"),
        }
        assert!(parse_relay_request(&[0; 14]).is_err());
        let response =
            relay_response(0, 7, 1234, Some(endpoint), &[0xbb; 64], Some([3; 8])).unwrap();
        match &decode(&response).unwrap()[0] {
            Block::RelayResponse(block) => {
                assert_eq!(block.code, 0);
                assert_eq!(block.nonce, 7);
                assert_eq!(block.endpoint, Some(endpoint));
                assert_eq!(block.token, Some([3; 8]));
            }
            other => panic!("unexpected block {other:?}"),
        }
        assert!(relay_response(0, 7, 1234, None, &[1], None).is_err());
        assert!(relay_response(5, 7, 1234, None, &[1], Some([0; 8])).is_err());
        let intro = relay_intro(&[9; 32], &request[3..]).unwrap();
        match &decode(&intro).unwrap()[0] {
            Block::RelayIntro(block) => {
                assert_eq!(block.alice_hash, [9; 32]);
                assert_eq!(block.intro, &request[3..]);
            }
            other => panic!("unexpected block {other:?}"),
        }
        let peer2 = peer_test(2, 0, Some(&[4; 32]), &[5; 80]).unwrap();
        match &decode(&peer2).unwrap()[0] {
            Block::PeerTest(block) => {
                assert_eq!(block.message, 2);
                assert_eq!(block.router_hash, Some([4; 32]));
                assert_eq!(block.signed_data, &[5; 80]);
            }
            other => panic!("unexpected block {other:?}"),
        }
        let peer1 = peer_test(1, 0, None, &[5; 80]).unwrap();
        match &decode(&peer1).unwrap()[0] {
            Block::PeerTest(block) => {
                assert_eq!(block.message, 1);
                assert_eq!(block.router_hash, None);
            }
            other => panic!("unexpected block {other:?}"),
        }
        assert!(peer_test(1, 0, Some(&[0; 32]), &[1]).is_err());
        assert!(peer_test(2, 0, None, &[1]).is_err());
        assert!(peer_test(8, 0, None, &[1]).is_err());
    }
}
