//! Bounded I2CP framing and session engine (offline; streaming/tunnel delivery
//! is an injected integration boundary). No sockets.
use super::address_book::AddressBook;
use ghosts_i2p_core::{
    config::{DestinationOptions, destination_option_status},
    wire::DestinationHash,
};
use ghosts_i2p_crypto::modern::rng::random_array;
use ghosts_i2p_protocol::identity::IdentityEx;
use std::collections::BTreeMap;

pub const PROTOCOL_BYTE: u8 = 0x2A;
pub const MAX_MESSAGE: usize = 65535;
pub const MAX_SESSIONS: usize = 64;
pub const MAX_OUTGOING: usize = 256;
pub const MAX_OPTIONS: usize = 64;
pub const MAX_KNOWNS: usize = 1024;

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
pub const DEST_LOOKUP: u8 = 34;
pub const DEST_REPLY: u8 = 35;
pub const SEND_MESSAGE_EXPIRES: u8 = 36;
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
    Options,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageReliability {
    BestEffort,
    Guaranteed,
    None,
}
impl MessageReliability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BestEffort => "bestEffort",
            Self::Guaranteed => "guaranteed",
            Self::None => "none",
        }
    }
}

/// Validated session options from the I2CP Mapping and Destination.h inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I2cpSessionOptions {
    pub destination: DestinationOptions,
    pub destination_options_present: bool,
    pub message_reliability: MessageReliability,
    pub lease_set_enc_type: Option<String>,
    pub close_idle_ms: u64,
    pub close_idle_present: bool,
    pub new_dest_on_resume: bool,
    pub new_dest_present: bool,
}
impl Default for I2cpSessionOptions {
    fn default() -> Self {
        Self {
            destination: DestinationOptions::defaults(false),
            destination_options_present: false,
            message_reliability: MessageReliability::BestEffort,
            lease_set_enc_type: None,
            close_idle_ms: 0,
            close_idle_present: false,
            new_dest_on_resume: false,
            new_dest_present: false,
        }
    }
}

fn parse_bool(value: &str) -> Result<bool, Error> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::Options),
    }
}

fn valid_enc_type(value: &str) -> bool {
    let mut entries = Vec::new();
    for entry in value.split(',') {
        if entries.len() == 8 || !matches!(entry, "0" | "4") || entries.contains(&entry) {
            return false;
        }
        entries.push(entry);
    }
    entries.contains(&"4")
}

/// Decode an I2CP Mapping blob (`keylen key '=' vallen value ';'`).
pub fn parse_mapping(raw: &[u8]) -> Result<BTreeMap<String, String>, Error> {
    if raw.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let mut out = BTreeMap::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        let key_len = usize::from(raw[offset]);
        offset += 1;
        if key_len == 0 || offset + key_len + 2 > raw.len() {
            return Err(Error::Options);
        }
        let key = std::str::from_utf8(&raw[offset..offset + key_len])
            .map_err(|_| Error::Options)?
            .to_owned();
        offset += key_len;
        if raw[offset] != b'=' {
            return Err(Error::Options);
        }
        offset += 1;
        let value_len = usize::from(raw[offset]);
        offset += 1;
        if offset + value_len + 1 > raw.len() {
            return Err(Error::Options);
        }
        let value = std::str::from_utf8(&raw[offset..offset + value_len])
            .map_err(|_| Error::Options)?
            .to_owned();
        offset += value_len;
        if raw[offset] != b';' {
            return Err(Error::Options);
        }
        offset += 1;
        if key.is_empty()
            || key.len() > 128
            || value.len() > 4096
            || !key.is_ascii()
            || !value.is_ascii()
            || key.bytes().any(|b| b < 0x20 || b == 0x7f)
            || value.bytes().any(|b| b < 0x20 || b == 0x7f)
            || out.contains_key(&key)
            || out.len() >= MAX_OPTIONS
        {
            return Err(Error::Options);
        }
        out.insert(key, value);
    }
    Ok(out)
}

/// Validate a decoded I2CP option map against the pinned Destination.h matrix
/// plus client-level session options. Unknown keys are ignored (as upstream
/// i2pd ignores unrecognized options); malformed known values fail closed.
pub fn validate_session_options(
    map: &BTreeMap<String, String>,
) -> Result<I2cpSessionOptions, Error> {
    let mut result = I2cpSessionOptions::default();
    let mut destination_pairs = Vec::new();
    for (key, value) in map {
        match key.as_str() {
            "i2cp.messageReliability" => {
                result.message_reliability = match value.to_ascii_lowercase().as_str() {
                    "none" => MessageReliability::None,
                    "best_effort" | "besteffort" => MessageReliability::BestEffort,
                    "guaranteed" => MessageReliability::Guaranteed,
                    _ => return Err(Error::Options),
                };
            }
            "i2cp.closeIdleTime" => {
                let idle = value.parse::<u64>().map_err(|_| Error::Options)?;
                if idle > 86_400_000 {
                    return Err(Error::Options);
                }
                result.close_idle_ms = idle;
                result.close_idle_present = true;
            }
            "i2cp.newDestOnResume" => {
                result.new_dest_on_resume = parse_bool(value)?;
                result.new_dest_present = true;
            }
            "i2cp.leaseSetEncType" => {
                if !valid_enc_type(value) {
                    return Err(Error::Options);
                }
                result.lease_set_enc_type = Some(value.clone());
            }
            _ => {
                if destination_option_status(key)
                    == ghosts_i2p_core::config::OptionStatus::Supported
                {
                    destination_pairs.push((key.clone(), value.clone()));
                }
            }
        }
    }
    if result.close_idle_ms == 0 && result.new_dest_on_resume {
        return Err(Error::Options);
    }
    if result.destination_options_present || !destination_pairs.is_empty() {
        result.destination =
            DestinationOptions::from_pairs(destination_pairs, false).map_err(|_| Error::Options)?;
        result.destination_options_present = true;
    }
    Ok(result)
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
    options: I2cpSessionOptions,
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
    address_book: Option<AddressBook>,
    identities: BTreeMap<DestinationHash, Vec<u8>>,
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
            address_book: None,
            identities: BTreeMap::new(),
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
    /// Wire hostname resolution for `HOST_LOOKUP`/`DEST_LOOKUP`.
    pub fn set_address_book(&mut self, book: AddressBook) {
        self.address_book = Some(book);
    }
    /// Register a known destination identity for host/destination lookups.
    pub fn register_identity(&mut self, identity: &IdentityEx) {
        let hash = DestinationHash::from_bytes(*identity.ident_hash().as_bytes());
        self.register_identity_bytes(hash, identity.to_bytes());
    }
    pub fn register_identity_bytes(&mut self, hash: DestinationHash, bytes: Vec<u8>) {
        if bytes.len() <= 4096 && self.identities.len() < MAX_KNOWNS {
            self.identities.entry(hash).or_insert(bytes);
        }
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
    pub fn session_options(&self, session: u16) -> Option<&I2cpSessionOptions> {
        self.sessions.get(&session).map(|session| &session.options)
    }
    /// Parse and validate CreateSession/ReconfigureSession signed options
    /// without mutating server state (used by the live adapter before applying
    /// destination policy).
    pub fn parse_signed_options(payload: &[u8]) -> Result<I2cpSessionOptions, Error> {
        let (_identity, _hash, options, _date) = Self::parse_signed(payload)?;
        validate_session_options(&parse_mapping(options)?)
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
            SEND_MESSAGE => self.send_message(payload),
            SEND_MESSAGE_EXPIRES => {
                if payload.len() < 8 {
                    return Err(Error::Length);
                }
                self.send_message(&payload[..payload.len() - 8])
            }
            HOST_LOOKUP => Ok(vec![self.host_lookup(payload)?]),
            DEST_LOOKUP => Ok(vec![self.dest_lookup(payload)?]),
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
        let options = match parse_mapping(options).and_then(|map| validate_session_options(&map)) {
            Ok(options) => options,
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
                options,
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
        let parsed = Self::parse_signed(body).and_then(|(identity, hash, options, _date)| {
            let options = validate_session_options(&parse_mapping(options)?)?;
            Ok((identity, hash, options))
        });
        let status = match (parsed, self.sessions.get_mut(&id)) {
            (Ok((_identity, hash, options)), Some(session)) if session.destination == hash => {
                session.options = options;
                STATUS_UPDATED
            }
            _ => STATUS_INVALID,
        };
        let mut out = id.to_be_bytes().to_vec();
        out.push(status);
        encode_frame(SESSION_STATUS, &out)
    }
    fn host_lookup(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() < 11 {
            return Err(Error::Length);
        }
        let session_id = u16::from_be_bytes([payload[0], payload[1]]);
        if session_id != 0xffff && !self.sessions.contains_key(&session_id) {
            return Err(Error::UnknownSession);
        }
        let request_id = u32::from_be_bytes(payload[2..6].try_into().expect("4"));
        let kind = payload[10];
        let looked_up = match kind {
            0 => {
                if payload.len() < 11 + 32 {
                    return Err(Error::Length);
                }
                Some(DestinationHash::from_bytes(
                    payload[11..43].try_into().expect("32"),
                ))
            }
            1 => {
                let name_bytes = &payload[11..];
                if name_bytes.is_empty() {
                    return Err(Error::Length);
                }
                let len = usize::from(name_bytes[0]);
                if len == 0 || 1 + len > name_bytes.len() {
                    return Err(Error::Length);
                }
                let name =
                    std::str::from_utf8(&name_bytes[1..1 + len]).map_err(|_| Error::Options)?;
                self.address_book
                    .as_ref()
                    .and_then(|book| book.resolve(name).ok().flatten())
            }
            _ => None,
        };
        let mut out = Vec::with_capacity(7);
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&request_id.to_be_bytes());
        match looked_up.and_then(|hash| self.identities.get(&hash).cloned()) {
            Some(identity) => {
                out.push(0);
                out.extend_from_slice(&identity);
            }
            None => out.push(1),
        }
        encode_frame(HOST_REPLY, &out)
    }
    fn dest_lookup(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.len() < 32 {
            return Err(Error::Length);
        }
        let hash = DestinationHash::from_bytes(payload[..32].try_into().expect("32"));
        let body = self
            .identities
            .get(&hash)
            .cloned()
            .unwrap_or_else(|| hash.as_bytes().to_vec());
        encode_frame(DEST_REPLY, &body)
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
        let include_status = session.options.message_reliability != MessageReliability::None;
        let message_id = session.message_id;
        session.message_id = session.message_id.wrapping_add(1);
        if !include_status {
            return Ok(Vec::new());
        }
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
