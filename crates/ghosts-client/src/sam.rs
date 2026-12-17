//! Bounded SAM v3 line protocol and session registry (offline engine).
//! Stream/datagram forwarding is an injected integration boundary.
use super::address_book::{AddressBook, decode_destination};
use ghosts_core::encoding::{Limits, base64_encode};
use ghosts_protocol::identity::{KeyRole, PrivateKeys};
use std::collections::BTreeMap;

pub const MAX_LINE: usize = 1024;
pub const MAX_SESSIONS: usize = 64;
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

struct Session {
    base64: String,
    style: Style,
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

pub struct SamServer {
    book: AddressBook,
    sessions: BTreeMap<String, Session>,
    buffer: Vec<u8>,
}
impl SamServer {
    pub fn new(book: AddressBook) -> Self {
        Self {
            book,
            sessions: BTreeMap::new(),
            buffer: Vec::new(),
        }
    }
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }
    pub fn session_style(&self, id: &str) -> Option<Style> {
        self.sessions.get(id).map(|session| session.style)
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
            replies.push(self.handle_line(&text));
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
    fn hello(&self, tokens: &[&str]) -> String {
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
        format!("HELLO REPLY RESULT=OK VERSION={}.{}", high.0, high.1)
    }
    fn pairs(tokens: &[&str]) -> BTreeMap<String, String> {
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
        match op.as_deref() {
            Some("CREATE") | Some("ADD") => {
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
                let style = match style_name.to_ascii_uppercase().as_str() {
                    "STREAM" => Style::Stream,
                    "RAW" => Style::Raw,
                    "DATAGRAM" | "DATAGRAM1" => Style::Datagram(1),
                    "DATAGRAM2" => Style::Datagram(2),
                    "DATAGRAM3" => Style::Datagram(3),
                    "MASTER" => Style::Master,
                    _ => return "SESSION STATUS RESULT=UNSUPPORTED".into(),
                };
                let mut destination = params
                    .get("DESTINATION")
                    .map(String::as_str)
                    .unwrap_or("")
                    .to_owned();
                if destination.is_empty() && op.as_deref() == Some("ADD") {
                    destination = self
                        .sessions
                        .values()
                        .find(|session| session.style == Style::Master)
                        .map(|session| session.base64.clone())
                        .unwrap_or_default();
                }
                if decode_destination(&destination).is_err() {
                    return "SESSION STATUS RESULT=INVALID_DESTINATION".into();
                }
                self.sessions.insert(
                    id.to_owned(),
                    Session {
                        base64: destination,
                        style,
                    },
                );
                format!(
                    "SESSION STATUS RESULT=OK DESTINATION={}",
                    self.sessions[id].base64
                )
            }
            Some("REMOVE") => {
                let id = params.get("ID").map(String::as_str).unwrap_or("");
                if self.sessions.remove(id).is_some() {
                    "SESSION STATUS RESULT=OK".into()
                } else {
                    "SESSION STATUS RESULT=INVALID_ID".into()
                }
            }
            _ => "SESSION STATUS RESULT=UNSUPPORTED".into(),
        }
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
        match self.book.resolve(name) {
            Ok(Some(hash)) => {
                let mut out = [0u8; 64];
                let len = base64_encode(
                    hash.as_bytes(),
                    &mut out,
                    Limits {
                        input: 32,
                        output: 64,
                    },
                )
                .unwrap_or(0);
                format!(
                    "NAMING REPLY RESULT=OK NAME={} VALUE={}",
                    name,
                    std::str::from_utf8(&out[..len]).unwrap_or("")
                )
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
        let Ok(keys) = PrivateKeys::generate(KeyRole::Destination) else {
            return "DEST REPLY RESULT=I2P_ERROR".into();
        };
        let bytes = keys.identity().to_bytes();
        let mut out = vec![0u8; 1024];
        let Ok(len) = base64_encode(
            &bytes,
            &mut out,
            Limits {
                input: bytes.len(),
                output: 1024,
            },
        ) else {
            return "DEST REPLY RESULT=I2P_ERROR".into();
        };
        out.truncate(len);
        format!(
            "DEST REPLY RESULT=OK PUB=64 PRIV=0 DESTINATION={}",
            String::from_utf8_lossy(&out)
        )
    }
    fn stream(&self, tokens: &[&str]) -> String {
        let op = tokens.get(1).map(|s| s.to_ascii_uppercase());
        let params = Self::pairs(&tokens[2..]);
        let id = params.get("ID").map(String::as_str).unwrap_or("");
        let Some(session) = self.sessions.get(id) else {
            return "STREAM STATUS RESULT=INVALID_ID".into();
        };
        if session.style != Style::Stream {
            return "STREAM STATUS RESULT=INVALID_ID".into();
        }
        match op.as_deref() {
            Some("CONNECT") => {
                let destination = params.get("DESTINATION").map(String::as_str).unwrap_or("");
                if decode_destination(destination).is_err() {
                    return "STREAM STATUS RESULT=INVALID_KEY".into();
                }
                format!(
                    "STREAM STATUS RESULT=OK ID={} DESTINATION={}",
                    id, session.base64
                )
            }
            Some("ACCEPT") => format!("STREAM STATUS RESULT=OK ID={}", id),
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
