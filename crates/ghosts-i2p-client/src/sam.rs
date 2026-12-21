//! Bounded SAM v3 line protocol and session registry (offline engine).
//! Stream/datagram forwarding is an injected integration boundary.
use super::address_book::{AddressBook, decode_destination};
use ghosts_i2p_core::encoding::{Limits, base64_encode};
use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const MAX_LINE: usize = 1024;
pub const MAX_SESSIONS: usize = 64;
pub const MAX_OPTIONS: usize = 64;
pub const MIN_VERSION: (u8, u8) = (3, 0);
pub const MAX_VERSION: (u8, u8) = (3, 3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    LineTooLong,
    Syntax,
    InvalidId,
    Duplicate,
    Capacity,
    UnknownSession,
    InvalidDestination,
    Entropy,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SAM: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Stream,
    Datagram(u8),
    Raw,
    Master,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub destination: String,
    pub style: Style,
    pub options: BTreeMap<String, String>,
    pub master: Option<String>,
}

struct Session {
    destination: String,
    style: Style,
    options: BTreeMap<String, String>,
    master: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendKind {
    Datagram,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendRequest {
    pub session: String,
    pub destination: String,
    pub size: usize,
}

/// Parse a `DATAGRAM SEND` or `RAW SEND` command line (payload follows the
/// newline and is not included here).
pub fn parse_send(line: &str) -> Option<(SendKind, SendRequest)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let kind = match (
        tokens[0].to_ascii_uppercase().as_str(),
        tokens[1].to_ascii_uppercase().as_str(),
    ) {
        ("DATAGRAM", "SEND") => SendKind::Datagram,
        ("RAW", "SEND") => SendKind::Raw,
        _ => return None,
    };
    let params = SamServer::pairs(&tokens[2..]);
    let session = params.get("ID")?.clone();
    let destination = params.get("DESTINATION")?.clone();
    if session.is_empty() || destination.is_empty() {
        return None;
    }
    let size = params.get("SIZE")?.parse::<usize>().ok()?;
    if size > 32768 {
        return None;
    }
    Some((
        kind,
        SendRequest {
            session,
            destination,
            size,
        },
    ))
}

fn base64_text(bytes: &[u8]) -> Option<String> {
    let capacity = bytes.len().checked_mul(2)?.checked_add(8)?;
    let mut out = vec![0u8; capacity];
    let n = base64_encode(
        bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: capacity,
        },
    )
    .ok()?;
    out.truncate(n);
    String::from_utf8(out).ok()
}

fn destination_base64(keys: &PrivateKeys) -> Option<String> {
    base64_text(&keys.identity().to_bytes())
}

fn new_transient_destination() -> Option<String> {
    let keys = PrivateKeys::generate(KeyRole::Destination).ok()?;
    destination_base64(&keys)
}

fn parse_style(name: &str) -> Option<Style> {
    match name.to_ascii_uppercase().as_str() {
        "STREAM" => Some(Style::Stream),
        "RAW" => Some(Style::Raw),
        "DATAGRAM" | "DATAGRAM1" => Some(Style::Datagram(1)),
        "DATAGRAM2" => Some(Style::Datagram(2)),
        "DATAGRAM3" => Some(Style::Datagram(3)),
        "MASTER" => Some(Style::Master),
        _ => None,
    }
}

fn valid_signature_type(value: &str) -> bool {
    matches!(
        value.to_ascii_uppercase().as_str(),
        "7" | "ED25519" | "EDDSA_SHA512_ED25519"
    )
}

fn valid_crypto_type(value: &str) -> bool {
    matches!(
        value.to_ascii_uppercase().as_str(),
        "4" | "ECIES_X25519" | "ECIES_X25519_AEAD" | "ECIES_X25519_AES"
    )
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

fn valid_bool(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false")
}

/// Validate the bounded SAM option matrix. Unknown options are retained as
/// bounded key/value strings so I2CP-prefixed options remain forward-compatible;
/// malformed keys/values and known out-of-range values fail explicitly.
pub fn validate_options(params: &BTreeMap<String, String>) -> Result<(), &'static str> {
    if params.len() > MAX_OPTIONS {
        return Err("Too many parameters");
    }
    for (key, value) in params {
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        {
            return Err("Invalid parameter name");
        }
        if value.len() > 1024 || !value.is_ascii() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("Invalid parameter value");
        }
        match key.as_str() {
            "SILENT" if !valid_bool(value) => return Err("Invalid SILENT"),
            "FROM_PORT" | "TO_PORT" | "PORT" | "LISTEN_PORT" => {
                value.parse::<u16>().map_err(|_| "Invalid port")?;
            }
            "HOST" => {
                value
                    .parse::<IpAddr>()
                    .map_err(|_| "Invalid IP Address in HOST")?;
            }
            "SIGNATURE_TYPE" if !valid_signature_type(value) => {
                return Err("Unsupported SIGNATURE_TYPE");
            }
            "CRYPTO_TYPE" if !valid_crypto_type(value) => {
                return Err("Unsupported CRYPTO_TYPE");
            }
            _ => {}
        }
        if key.starts_with("I2CP.") {
            let lower = key.to_ascii_lowercase();
            match lower.as_str() {
                "i2cp.leasesettype" => {
                    if !matches!(value.as_str(), "3" | "5") {
                        return Err("Unsupported i2cp.leaseSetType");
                    }
                }
                "i2cp.leasesetenctype"
                | "i2cp.leasesetencrypttype"
                | "i2cp.leasesetencryptiontype" => {
                    if !valid_enc_type(value) {
                        return Err("Unsupported i2cp.leaseSetEncType");
                    }
                }
                "i2cp.closeidletime" => {
                    let idle = value
                        .parse::<u64>()
                        .map_err(|_| "Invalid i2cp.closeIdleTime")?;
                    if idle > 86_400_000 {
                        return Err("Invalid i2cp.closeIdleTime");
                    }
                }
                "i2cp.newdestonresume" if !valid_bool(value) => {
                    return Err("Invalid i2cp.newDestOnResume");
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub struct SamServer {
    book: AddressBook,
    sessions: BTreeMap<String, Session>,
    buffer: Vec<u8>,
    version: (u8, u8),
}
impl SamServer {
    pub fn new(book: AddressBook) -> Self {
        Self {
            book,
            sessions: BTreeMap::new(),
            buffer: Vec::new(),
            version: MIN_VERSION,
        }
    }
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }
    pub fn version(&self) -> (u8, u8) {
        self.version
    }
    pub fn session_style(&self, id: &str) -> Option<Style> {
        self.sessions.get(id).map(|session| session.style)
    }
    pub fn session_destination(&self, id: &str) -> Option<&str> {
        self.sessions
            .get(id)
            .map(|session| session.destination.as_str())
    }
    pub fn session_options(&self, id: &str) -> Option<&BTreeMap<String, String>> {
        self.sessions.get(id).map(|session| &session.options)
    }
    pub fn session_info(&self, id: &str) -> Option<SessionInfo> {
        self.sessions.get(id).map(|session| SessionInfo {
            destination: session.destination.clone(),
            style: session.style,
            options: session.options.clone(),
            master: session.master.clone(),
        })
    }
    /// Feed arbitrary chunks; returns complete reply lines without framing
    /// ambiguity. Oversized unterminated lines are rejected and discarded.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<String>, Error> {
        if self.buffer.len() + bytes.len() > MAX_LINE * 2 {
            self.buffer.clear();
            return Err(Error::LineTooLong);
        }
        self.buffer.extend_from_slice(bytes);
        let mut replies = Vec::new();
        loop {
            let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') else {
                if self.buffer.len() > MAX_LINE {
                    self.buffer.clear();
                    return Err(Error::LineTooLong);
                }
                break;
            };
            let mut line = self.buffer.drain(..=pos).collect::<Vec<_>>();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.len() > MAX_LINE || !line.is_ascii() {
                return Err(if line.len() > MAX_LINE {
                    Error::LineTooLong
                } else {
                    Error::Syntax
                });
            }
            let text = String::from_utf8(line).map_err(|_| Error::Syntax)?;
            let reply = self.handle_line(&text);
            if !reply.is_empty() {
                replies.push(reply);
            }
        }
        Ok(replies)
    }

    pub fn handle_line(&mut self, line: &str) -> String {
        if line.len() > MAX_LINE || !line.is_ascii() {
            return "ERROR RESULT=INVALID".into();
        }
        if let Some(rest) = line.strip_prefix("PING ") {
            return format!("PONG {rest}");
        }
        if line == "PING" {
            return "PONG ".into();
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            return "ERROR RESULT=INVALID".into();
        }
        let cmd = tokens[0].to_ascii_uppercase();
        match cmd.as_str() {
            "HELLO" => self.hello(&tokens),
            "SESSION" => self.session(&tokens),
            "NAMING" => self.naming(&tokens),
            "DEST" => self.dest(&tokens),
            "STREAM" => self.stream(&tokens),
            "QUIT" => "QUIT REPLY RESULT=OK".into(),
            _ => format!("{cmd} REPLY RESULT=UNKNOWN"),
        }
    }
    fn hello(&mut self, tokens: &[&str]) -> String {
        if tokens.len() < 2 || !tokens[1].eq_ignore_ascii_case("VERSION") {
            return "HELLO REPLY RESULT=INVALID".into();
        }
        let mut min = MIN_VERSION;
        let mut max = MAX_VERSION;
        for token in &tokens[2..] {
            if let Some(v) = token.strip_prefix("MIN=") {
                if let Ok(parsed) = parse_version(v) {
                    min = parsed;
                } else {
                    return "HELLO REPLY RESULT=INVALID".into();
                }
            } else if let Some(v) = token.strip_prefix("MAX=") {
                if let Ok(parsed) = parse_version(v) {
                    max = parsed;
                } else {
                    return "HELLO REPLY RESULT=INVALID".into();
                }
            }
        }
        let low = min.max(MIN_VERSION);
        let high = max.min(MAX_VERSION);
        if low > high {
            return "HELLO REPLY RESULT=NOVERSION".into();
        }
        self.version = high;
        format!("HELLO REPLY RESULT=OK VERSION={}.{}", high.0, high.1)
    }
    pub(crate) fn pairs(tokens: &[&str]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for token in tokens {
            if let Some((k, v)) = token.split_once('=') {
                out.insert(k.to_ascii_uppercase(), v.to_owned());
            }
        }
        out
    }
    fn valid_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    }
    fn session(&mut self, tokens: &[&str]) -> String {
        let op = tokens.get(1).map(|s| s.to_ascii_uppercase());
        let params = Self::pairs(&tokens[2..]);
        let add = op.as_deref() == Some("ADD");
        if !matches!(op.as_deref(), Some("CREATE") | Some("ADD") | Some("REMOVE")) {
            return "SESSION STATUS RESULT=UNSUPPORTED".into();
        }
        if op.as_deref() == Some("REMOVE") {
            let id = params.get("ID").map(String::as_str).unwrap_or("");
            if !self.sessions.contains_key(id) {
                return "SESSION STATUS RESULT=INVALID_ID".into();
            }
            let subsessions: Vec<String> = self
                .sessions
                .iter()
                .filter(|(_, session)| session.master.as_deref() == Some(id))
                .map(|(id, _)| id.clone())
                .collect();
            for sub in subsessions {
                self.sessions.remove(&sub);
            }
            self.sessions.remove(id);
            return "SESSION STATUS RESULT=OK".into();
        }
        if let Err(message) = validate_options(&params) {
            return format!("SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"{message}\"");
        }
        let id = params.get("ID").map(String::as_str).unwrap_or("");
        if !Self::valid_id(id) {
            return "SESSION STATUS RESULT=INVALID_ID".into();
        }
        if self.sessions.contains_key(id) {
            return "SESSION STATUS RESULT=DUPLICATED_ID".into();
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return "SESSION STATUS RESULT=FULL".into();
        }
        let style_name = params.get("STYLE").map(String::as_str).unwrap_or("STREAM");
        let Some(style) = parse_style(style_name) else {
            return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Unknown STYLE\"".into();
        };
        if add {
            if self.version < MAX_VERSION {
                return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"SESSION ADD is not supported\""
                    .into();
            }
            if style == Style::Master {
                return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Unsupported STYLE\"".into();
            }
            let master = self
                .sessions
                .iter()
                .find(|(_, session)| session.style == Style::Master)
                .map(|(id, session)| (id.clone(), session.destination.clone()));
            let Some((master_id, master_destination)) = master else {
                return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Wrong session type\"".into();
            };
            if matches!(style, Style::Datagram(_) | Style::Raw)
                && (params.contains_key("HOST") != params.contains_key("PORT"))
            {
                return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Invalid forward\"".into();
            }
            if params.get("PORT").is_some_and(|port| port == "0") {
                return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Invalid port\"".into();
            }
            self.sessions.insert(
                id.to_owned(),
                Session {
                    destination: master_destination.clone(),
                    style,
                    options: params,
                    master: Some(master_id),
                },
            );
            return format!("SESSION STATUS RESULT=OK DESTINATION={master_destination}");
        }
        if style == Style::Master && self.version < MAX_VERSION {
            return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"MASTER session is not supported\""
                .into();
        }
        let requested = params.get("DESTINATION").map(String::as_str).unwrap_or("");
        let destination = if requested.is_empty() || requested.eq_ignore_ascii_case("TRANSIENT") {
            match new_transient_destination() {
                Some(destination) => destination,
                None => return "SESSION STATUS RESULT=I2P_ERROR".into(),
            }
        } else {
            requested.to_owned()
        };
        let Ok(destination_hash) = decode_destination(&destination) else {
            return "SESSION STATUS RESULT=INVALID_DESTINATION".into();
        };
        if self
            .sessions
            .values()
            .any(|session| decode_destination(&session.destination).ok() == Some(destination_hash))
        {
            return "SESSION STATUS RESULT=DUPLICATED_DEST".into();
        }
        if matches!(style, Style::Datagram(_) | Style::Raw)
            && (params.contains_key("HOST") != params.contains_key("PORT"))
        {
            return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Invalid forward\"".into();
        }
        if params.get("PORT").is_some_and(|port| port == "0") {
            return "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"Invalid port\"".into();
        }
        self.sessions.insert(
            id.to_owned(),
            Session {
                destination: destination.clone(),
                style,
                options: params,
                master: None,
            },
        );
        format!("SESSION STATUS RESULT=OK DESTINATION={destination}")
    }
    fn naming(&mut self, tokens: &[&str]) -> String {
        if !tokens
            .get(1)
            .is_some_and(|v| v.eq_ignore_ascii_case("LOOKUP"))
        {
            return "NAMING REPLY RESULT=UNSUPPORTED".into();
        }
        let params = Self::pairs(&tokens[2..]);
        let name = params.get("NAME").map(String::as_str).unwrap_or("");
        if name.is_empty() || name.len() > 255 {
            return "NAMING REPLY RESULT=INVALID_KEY".into();
        }
        if name.eq_ignore_ascii_case("ME") {
            let destination = self
                .sessions
                .values()
                .find(|session| session.style == Style::Master)
                .or_else(|| self.sessions.values().next())
                .map(|session| session.destination.clone());
            let Some(destination) = destination else {
                return format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}");
            };
            let Some(hash) = decode_destination(&destination).ok() else {
                return "NAMING REPLY RESULT=INVALID_KEY".into();
            };
            let encoded = base64_text(hash.as_bytes()).unwrap_or_default();
            return format!("NAMING REPLY RESULT=OK NAME=ME VALUE={encoded}");
        }
        match self.book.resolve(name) {
            Ok(Some(hash)) => {
                let encoded = base64_text(hash.as_bytes()).unwrap_or_default();
                format!("NAMING REPLY RESULT=OK NAME={name} VALUE={encoded}")
            }
            Ok(None) => format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}"),
            Err(_) => "NAMING REPLY RESULT=INVALID_KEY".into(),
        }
    }
    fn dest(&self, tokens: &[&str]) -> String {
        if !tokens
            .get(1)
            .is_some_and(|v| v.eq_ignore_ascii_case("GENERATE"))
        {
            return "DEST REPLY RESULT=UNSUPPORTED".into();
        }
        let params = Self::pairs(&tokens[2..]);
        if let Some(kind) = params.get("SIGNATURE_TYPE")
            && !valid_signature_type(kind)
        {
            return "DEST REPLY RESULT=UNSUPPORTED_SIGNATURE_TYPE".into();
        }
        if let Some(kind) = params.get("CRYPTO_TYPE")
            && !valid_crypto_type(kind)
        {
            return "DEST REPLY RESULT=UNSUPPORTED_CRYPTO_TYPE".into();
        }
        if let Err(message) = validate_options(&params) {
            return format!("DEST REPLY RESULT=I2P_ERROR MESSAGE=\"{message}\"");
        }
        let Ok(keys) = PrivateKeys::generate(KeyRole::Destination) else {
            return "DEST REPLY RESULT=I2P_ERROR".into();
        };
        let Some(public) = destination_base64(&keys) else {
            return "DEST REPLY RESULT=I2P_ERROR".into();
        };
        let mut secret = [0u8; PrivateKeys::SERIALIZED_LEN];
        keys.write_secret(&mut secret);
        let Some(private) = base64_text(&secret) else {
            return "DEST REPLY RESULT=I2P_ERROR".into();
        };
        format!("DEST REPLY RESULT=OK PUB={public} PRIV={private} DESTINATION={public}")
    }
    fn stream(&self, tokens: &[&str]) -> String {
        let op = tokens.get(1).map(|s| s.to_ascii_uppercase());
        let params = Self::pairs(&tokens[2..]);
        if let Err(message) = validate_options(&params) {
            return format!("STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"{message}\"");
        }
        let id = params.get("ID").map(String::as_str).unwrap_or("");
        let silent = params
            .get("SILENT")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        let Some(session) = self.sessions.get(id) else {
            return "STREAM STATUS RESULT=INVALID_ID".into();
        };
        if session.style != Style::Stream {
            return "STREAM STATUS RESULT=INVALID_ID".into();
        }
        match op.as_deref() {
            Some("CONNECT") => {
                let destination = params.get("DESTINATION").map(String::as_str).unwrap_or("");
                if destination.is_empty() {
                    return "STREAM STATUS RESULT=INVALID_KEY".into();
                }
                let valid = if decode_destination(destination).is_ok() {
                    true
                } else if destination.to_ascii_lowercase().ends_with(".i2p") {
                    matches!(self.book.resolve(destination), Ok(Some(_)))
                } else {
                    false
                };
                if !valid {
                    return "STREAM STATUS RESULT=INVALID_KEY".into();
                }
                if silent {
                    String::new()
                } else {
                    format!(
                        "STREAM STATUS RESULT=OK ID={} DESTINATION={}",
                        id, session.destination
                    )
                }
            }
            Some("ACCEPT") => {
                if silent {
                    String::new()
                } else {
                    format!("STREAM STATUS RESULT=OK ID={}", id)
                }
            }
            _ => "STREAM STATUS RESULT=UNSUPPORTED".into(),
        }
    }
}
fn parse_version(value: &str) -> Result<(u8, u8), ()> {
    let (major, minor) = value.split_once('.').ok_or(())?;
    Ok((
        major.parse().map_err(|_| ())?,
        minor.parse().map_err(|_| ())?,
    ))
}
