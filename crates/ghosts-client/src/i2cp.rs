//! Bounded I2CP framing and session engine (offline; streaming/tunnel delivery
//! is an injected integration boundary). No sockets.
use ghosts_core::wire::DestinationHash;
use ghosts_crypto::modern::rng::random_array;
use ghosts_protocol::identity::IdentityEx;
use std::collections::BTreeMap;

pub const PROTOCOL_BYTE: u8 = 0x2A;
pub const MAX_MESSAGE: usize = 65535;
pub const MAX_SESSIONS: usize = 64;
pub const MAX_OUTGOING: usize = 256;

pub const GET_DATE: u8 = 32;
pub const SET_DATE: u8 = 33;
pub const CREATE_SESSION: u8 = 1;
pub const RECONFIGURE_SESSION: u8 = 2;
pub const SESSION_STATUS: u8 = 20;
pub const DESTROY_SESSION: u8 = 3;
pub const SEND_MESSAGE: u8 = 5;
pub const MESSAGE_PAYLOAD: u8 = 6;
pub const MESSAGE_STATUS: u8 = 22;
pub const HOST_LOOKUP: u8 = 38;
pub const HOST_REPLY: u8 = 39;
pub const GET_BANDWIDTH_LIMITS: u8 = 8;
pub const BANDWIDTH_LIMITS: u8 = 23;
pub const STATUS_DESTROYED: u8 = 0;
pub const STATUS_CREATED: u8 = 1;
pub const STATUS_UPDATED: u8 = 2;
pub const STATUS_INVALID: u8 = 3;
pub const STATUS_REFUSED: u8 = 4;
pub const MSG_ACCEPTED: u8 = 1;
pub const MSG_GUARANTEED_SUCCESS: u8 = 4;
pub const MSG_GUARANTEED_FAILURE: u8 = 5;
pub const MSG_NO_LOCAL_TUNNELS: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Protocol,
    Length,
    TooLarge,
    InvalidIdentity,
    Signature,
    Duplicate,
    Capacity,
    UnknownSession,
    Unsupported,
    Entropy,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "I2CP: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Encode one I2CP frame: 4-byte payload length (payload excludes type byte),
/// then type byte and payload.
pub fn encode_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental I2CP frame decoder. First byte is PROTOCOL_BYTE, then frames.
pub struct Framer {
    started: bool,
    buffer: Vec<u8>,
}
impl Framer {
    pub fn new() -> Self {
        Self {
            started: false,
            buffer: Vec::new(),
        }
    }
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, Error> {
        if input.len() + self.buffer.len() > 5 + MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        self.buffer.extend_from_slice(input);
        let mut offset = 0;
        if !self.started {
            let Some(first) = self.buffer.first() else {
                return Ok(Vec::new());
            };
            if *first != PROTOCOL_BYTE {
                self.buffer.clear();
                return Err(Error::Protocol);
            }
            self.started = true;
            offset = 1;
        }
        let mut out = Vec::new();
        while self.buffer.len() - offset >= 5 {
            let len =
                u32::from_be_bytes(self.buffer[offset..offset + 4].try_into().expect("4 bytes"))
                    as usize;
            if len > MAX_MESSAGE {
                self.buffer.clear();
                return Err(Error::TooLarge);
            }
            if self.buffer.len() - offset < 5 + len {
                break;
            }
            let kind = self.buffer[offset + 4];
            let payload = self.buffer[offset + 5..offset + 5 + len].to_vec();
            out.push((kind, payload));
            offset += 5 + len;
        }
        if offset > 0 {
            self.buffer.drain(..offset);
        }
        Ok(out)
    }
}
impl Default for Framer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    pub session: u16,
    pub destination: DestinationHash,
    pub payload: Vec<u8>,
    pub nonce: u32,
}
struct Session {
    destination: DestinationHash,
    options: Vec<u8>,
    message_id: u32,
    ready: bool,
}
pub struct I2cpServer {
    sessions: BTreeMap<u16, Session>,
    frame: Framer,
    outgoing: Vec<OutgoingMessage>,
    now_ms: u64,
    inbound_limit_kbps: u32,
    outbound_limit_kbps: u32,
}
impl I2cpServer {
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            frame: Framer::new(),
            outgoing: Vec::new(),
            now_ms: 0,
            inbound_limit_kbps: 0,
            outbound_limit_kbps: 0,
        }
    }
    pub fn with_bandwidth_limits(inbound_kbps: u32, outbound_kbps: u32) -> Self {
        Self {
            inbound_limit_kbps: inbound_kbps,
            outbound_limit_kbps: outbound_kbps,
            ..Self::new()
        }
    }
    pub fn set_bandwidth_limits(&mut self, inbound_kbps: u32, outbound_kbps: u32) {
        self.inbound_limit_kbps = inbound_kbps;
        self.outbound_limit_kbps = outbound_kbps;
    }
    /// Encode an inbound router-to-client MessagePayload frame for a live
    /// session. Format: session ID (2) + message ID (4) + payload length (4) +
    /// payload, wrapped in the standard I2CP frame.
    pub fn incoming(
        &self,
        session: u16,
        message_id: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if !self.sessions.contains_key(&session) {
            return Err(Error::UnknownSession);
        }
        if payload.len() + 10 > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        let mut body = Vec::with_capacity(10 + payload.len());
        body.extend_from_slice(&session.to_be_bytes());
        body.extend_from_slice(&message_id.to_be_bytes());
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        encode_frame(MESSAGE_PAYLOAD, &body)
    }

    pub fn framer_mut(&mut self) -> &mut Framer {
        &mut self.frame
    }
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
    pub fn outgoing(&self) -> &[OutgoingMessage] {
        &self.outgoing
    }
    pub fn take_outgoing(&mut self) -> Vec<OutgoingMessage> {
        std::mem::take(&mut self.outgoing)
    }
    pub fn set_ready(&mut self, session: u16, ready: bool) -> bool {
        if let Some(s) = self.sessions.get_mut(&session) {
            s.ready = ready;
            true
        } else {
            false
        }
    }
    /// Process one client frame and return encoded response frames.
    pub fn handle(&mut self, kind: u8, payload: &[u8], now_ms: u64) -> Result<Vec<Vec<u8>>, Error> {
        self.now_ms = now_ms;
        match kind {
            GET_DATE => {
                let mut out = Vec::with_capacity(8 + 1 + 7);
                out.extend_from_slice(&now_ms.to_be_bytes());
                let version = b"0.9.71";
                out.push(version.len() as u8);
                out.extend_from_slice(version);
                Ok(vec![encode_frame(SET_DATE, &out)?])
            }
            CREATE_SESSION => Ok(vec![self.create_session(payload)?]),
            RECONFIGURE_SESSION => Ok(vec![self.reconfigure(payload)?]),
            DESTROY_SESSION => {
                let id = payload
                    .get(..2)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]))
                    .unwrap_or(0);
                let status = if self.sessions.remove(&id).is_some() {
                    STATUS_DESTROYED
                } else {
                    STATUS_INVALID
                };
                let mut out = id.to_be_bytes().to_vec();
                out.push(status);
                Ok(vec![encode_frame(SESSION_STATUS, &out)?])
            }
            SEND_MESSAGE => Ok(self.send_message(payload)?),
            HOST_LOOKUP => {
                let name = std::str::from_utf8(payload).map_err(|_| Error::Length)?;
                let mut out = Vec::new();
                // Result code 1 = key not found (no address book wired here).
                let _ = name;
                out.push(0);
                Ok(vec![encode_frame(HOST_REPLY, &out)?])
            }
            GET_BANDWIDTH_LIMITS => {
                let mut limits = [0u8; 64];
                limits[..4].copy_from_slice(&self.inbound_limit_kbps.to_be_bytes());
                limits[4..8].copy_from_slice(&self.outbound_limit_kbps.to_be_bytes());
                Ok(vec![encode_frame(BANDWIDTH_LIMITS, &limits)?])
            }
            _ => Err(Error::Unsupported),
        }
    }
    fn parse_signed(payload: &[u8]) -> Result<(IdentityEx, DestinationHash, &[u8], u64), Error> {
        let (identity, used) =
            IdentityEx::from_bytes(payload).map_err(|_| Error::InvalidIdentity)?;
        if used + 2 > payload.len() {
            return Err(Error::Length);
        }
        let opt_len = u16::from_be_bytes([payload[used], payload[used + 1]]) as usize;
        let options_start = used + 2;
        let options_end = options_start.checked_add(opt_len).ok_or(Error::Length)?;
        let date_end = options_end.checked_add(8).ok_or(Error::Length)?;
        if date_end > payload.len() {
            return Err(Error::Length);
        }
        let sig_len = identity
            .signature_len()
            .map_err(|_| Error::InvalidIdentity)?;
        if date_end + sig_len != payload.len() {
            return Err(Error::Length);
        }
        if !identity
            .verify(&payload[..date_end], &payload[date_end..])
            .map_err(|_| Error::InvalidIdentity)?
        {
            return Err(Error::Signature);
        }
        let date = u64::from_be_bytes(payload[options_end..date_end].try_into().expect("8"));
        let hash = DestinationHash::from_bytes(*identity.ident_hash().as_bytes());
        Ok((identity, hash, &payload[options_start..options_end], date))
    }
    fn create_session(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let (_identity, hash, options, _date) = match Self::parse_signed(payload) {
            Ok(v) => v,
            Err(_) => {
                let mut out = 0u16.to_be_bytes().to_vec();
                out.push(STATUS_INVALID);
                return encode_frame(SESSION_STATUS, &out);
            }
        };
        if self.sessions.len() >= MAX_SESSIONS
            || self.sessions.values().any(|s| s.destination == hash)
        {
            let mut out = 0u16.to_be_bytes().to_vec();
            out.push(STATUS_REFUSED);
            return encode_frame(SESSION_STATUS, &out);
        }
        let mut id = 0u16;
        for _ in 0..16 {
            let bytes: [u8; 2] = random_array().map_err(|_| Error::Entropy)?;
            let candidate = u16::from_be_bytes(bytes);
            if candidate != 0 && !self.sessions.contains_key(&candidate) {
                id = candidate;
                break;
            }
        }
        if id == 0 {
            return Err(Error::Entropy);
        }
        self.sessions.insert(
            id,
            Session {
                destination: hash,
                options: options.to_vec(),
                message_id: 0,
                ready: true,
            },
        );
        let mut out = id.to_be_bytes().to_vec();
        out.push(STATUS_CREATED);
        encode_frame(SESSION_STATUS, &out)
    }
    fn reconfigure(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() < 2 {
            let mut out = 0u16.to_be_bytes().to_vec();
            out.push(STATUS_INVALID);
            return encode_frame(SESSION_STATUS, &out);
        }
        let id = u16::from_be_bytes([payload[0], payload[1]]);
        let body = &payload[2..];
        let parsed = Self::parse_signed(body);
        let status = match (parsed, self.sessions.get_mut(&id)) {
            (Ok((_identity, hash, options, _date)), Some(session))
                if session.destination == hash =>
            {
                session.options = options.to_vec();
                STATUS_UPDATED
            }
            _ => STATUS_INVALID,
        };
        let mut out = id.to_be_bytes().to_vec();
        out.push(status);
        encode_frame(SESSION_STATUS, &out)
    }
    fn send_message(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        if payload.len() < 2 {
            return Err(Error::Length);
        }
        let session_id = u16::from_be_bytes([payload[0], payload[1]]);
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return Err(Error::UnknownSession);
        };
        let (identity, used) =
            IdentityEx::from_bytes(&payload[2..]).map_err(|_| Error::InvalidIdentity)?;
        let mut offset = 2 + used;
        if offset + 4 > payload.len() {
            return Err(Error::Length);
        }
        let len = u32::from_be_bytes(payload[offset..offset + 4].try_into().expect("4")) as usize;
        offset += 4;
        if len > MAX_MESSAGE || offset + len + 4 != payload.len() {
            return Err(Error::Length);
        }
        let body = &payload[offset..offset + len];
        let nonce = u32::from_be_bytes(
            payload[offset + len..offset + len + 4]
                .try_into()
                .expect("4"),
        );
        let destination = DestinationHash::from_bytes(*identity.ident_hash().as_bytes());
        let status = if session.ready {
            if self.outgoing.len() >= MAX_OUTGOING {
                return Err(Error::Capacity);
            }
            if nonce != 0 {
                self.outgoing.push(OutgoingMessage {
                    session: session_id,
                    destination,
                    payload: body.to_vec(),
                    nonce,
                });
            }
            MSG_ACCEPTED
        } else {
            MSG_NO_LOCAL_TUNNELS
        };
        let message_id = session.message_id;
        session.message_id = session.message_id.wrapping_add(1);
        let mut out = Vec::with_capacity(15);
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&message_id.to_be_bytes());
        out.push(status);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&nonce.to_be_bytes());
        Ok(vec![encode_frame(MESSAGE_STATUS, &out)?])
    }
}
impl Default for I2cpServer {
    fn default() -> Self {
        Self::new()
    }
}
