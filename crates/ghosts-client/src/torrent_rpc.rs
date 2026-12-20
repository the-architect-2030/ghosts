//! Bounded Transmission-compatible JSON-RPC engine for the i2pd-compatible
//! torrent service. It operates on the offline `TorrentRegistry` and never
//! performs disk/network I/O; live stream/tunnel adapters supply transport.
use crate::torrent::{
    MAX_BENCODE_BYTES, MAX_TRACKERS, PendingTorrent, TorrentRegistry, TorrentState, TorrentStatus,
    percent_encode_bytes, valid_tracker,
};
use std::collections::BTreeMap;

pub const MAX_RPC_REQUEST: usize = 64 * 1024;
pub const MAX_RPC_RESPONSE: usize = 16 * 1024 * 1024;
pub const MAX_RPC_DEPTH: usize = 16;
pub const MAX_RPC_FIELDS: usize = 128;
pub const MAX_RPC_STRING: usize = 64 * 1024;
pub const MAX_RPC_ARRAY: usize = 1024;
pub const RPC_VERSION: i64 = 17;
pub const RPC_VERSION_MINIMUM: i64 = 14;
pub const RPC_VERSION_SEMVER: &str = "5.3.0";
pub const RPC_SERVER_VERSION: &str = "4.0.0 (280ace12f8)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    Malformed,
    Limit,
    InvalidBase64,
}
impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "torrent rpc: {self:?}")
    }
}
impl std::error::Error for RpcError {}

/// Standard RFC 4648 base64 (`+/`) used by Transmission JSON-RPC payloads
/// (distinct from I2P's `-~` base64 alphabet).
pub fn base64_standard_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rest) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(n & 63) as usize] as char);
    }
    match rest {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

pub fn base64_standard_decode(input: &str, max_output: usize) -> Result<Vec<u8>, RpcError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(RpcError::InvalidBase64);
    }
    let padding = match bytes {
        [] => 0,
        _ if bytes.ends_with(b"==") => 2,
        _ if bytes.ends_with(b"=") => 1,
        _ => 0,
    };
    let output_len = bytes
        .len()
        .checked_div(4)
        .and_then(|groups| groups.checked_mul(3))
        .and_then(|len| len.checked_sub(padding))
        .ok_or(RpcError::Limit)?;
    if output_len > max_output {
        return Err(RpcError::Limit);
    }
    let value = |byte: u8| -> Result<u8, RpcError> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(RpcError::InvalidBase64),
        }
    };
    let mut out = Vec::with_capacity(output_len);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        let last_chunk = chunk_index + 1 == chunks.len();
        let a = value(chunk[0])?;
        let b = value(chunk[1])?;
        if chunk[2] == b'=' {
            if !last_chunk || chunk[3] != b'=' || b & 0x0f != 0 {
                return Err(RpcError::InvalidBase64);
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = value(chunk[2])?;
            if chunk[3] == b'=' {
                if !last_chunk || c & 0x03 != 0 {
                    return Err(RpcError::InvalidBase64);
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d = value(chunk[3])?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}
impl Json {
    fn object() -> Self {
        Self::Object(BTreeMap::new())
    }
    fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }
    fn insert(&mut self, key: &str, value: Json) {
        if let Self::Object(map) = self {
            map.insert(key.to_owned(), value);
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> JsonParser<'a> {
    fn parse(input: &'a [u8]) -> Result<Json, RpcError> {
        if input.len() > MAX_RPC_REQUEST {
            return Err(RpcError::Limit);
        }
        std::str::from_utf8(input).map_err(|_| RpcError::Malformed)?;
        let mut parser = Self {
            bytes: input,
            pos: 0,
        };
        let value = parser.value(0)?;
        parser.ws();
        if parser.pos != input.len() {
            return Err(RpcError::Malformed);
        }
        Ok(value)
    }
    fn ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, RpcError> {
        if depth > MAX_RPC_DEPTH {
            return Err(RpcError::Limit);
        }
        self.ws();
        let byte = *self.bytes.get(self.pos).ok_or(RpcError::Malformed)?;
        match byte {
            b'"' => self.string().map(Json::String),
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Json::Object(map));
                }
                loop {
                    self.ws();
                    if self.bytes.get(self.pos) != Some(&b'"') {
                        return Err(RpcError::Malformed);
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return Err(RpcError::Malformed);
                    }
                    self.pos += 1;
                    let value = self.value(depth + 1)?;
                    if map.len() >= 256 || map.insert(key, value).is_some() {
                        return Err(if map.len() >= 256 {
                            RpcError::Limit
                        } else {
                            RpcError::Malformed
                        });
                    }
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Object(map));
                        }
                        _ => return Err(RpcError::Malformed),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    if items.len() >= MAX_RPC_ARRAY {
                        return Err(RpcError::Limit);
                    }
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(RpcError::Malformed),
                    }
                }
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Json::Bool(true))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Json::Bool(false))
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(RpcError::Malformed),
        }
    }
    fn number(&mut self) -> Result<Json, RpcError> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(RpcError::Malformed);
        }
        if self.pos - digits_start > 1 && self.bytes[digits_start] == b'0' {
            return Err(RpcError::Malformed);
        }
        let mut float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            float = true;
            self.pos += 1;
            let fraction_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == fraction_start {
                return Err(RpcError::Malformed);
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exponent_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exponent_start {
                return Err(RpcError::Malformed);
            }
        }
        let text =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| RpcError::Malformed)?;
        if float {
            let value = text.parse::<f64>().map_err(|_| RpcError::Malformed)?;
            if !value.is_finite() {
                return Err(RpcError::Malformed);
            }
            Ok(Json::Float(value))
        } else {
            text.parse::<i64>()
                .map(Json::Int)
                .map_err(|_| RpcError::Malformed)
        }
    }
    fn string(&mut self) -> Result<String, RpcError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(RpcError::Malformed);
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.pos).ok_or(RpcError::Malformed)?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = *self.bytes.get(self.pos).ok_or(RpcError::Malformed)?;
                    self.pos += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' => out.push(escaped as char),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(RpcError::Malformed);
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(RpcError::Malformed);
                                }
                                0x10000
                                    + ((u32::from(first) - 0xd800) << 10)
                                    + (u32::from(second) - 0xdc00)
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(RpcError::Malformed);
                            } else {
                                u32::from(first)
                            };
                            let ch = char::from_u32(code).ok_or(RpcError::Malformed)?;
                            out.push(ch);
                        }
                        _ => return Err(RpcError::Malformed),
                    }
                }
                0..=0x1f => return Err(RpcError::Malformed),
                byte if byte < 0x80 => out.push(byte as char),
                byte => {
                    let width = if byte >> 5 == 0b110 {
                        2
                    } else if byte >> 4 == 0b1110 {
                        3
                    } else if byte >> 3 == 0b11110 {
                        4
                    } else {
                        return Err(RpcError::Malformed);
                    };
                    let start = self.pos - 1;
                    let end = start.checked_add(width).ok_or(RpcError::Limit)?;
                    let text =
                        std::str::from_utf8(self.bytes.get(start..end).ok_or(RpcError::Malformed)?)
                            .map_err(|_| RpcError::Malformed)?;
                    let ch = text.chars().next().ok_or(RpcError::Malformed)?;
                    out.push(ch);
                    self.pos = end;
                }
            }
            if out.len() > MAX_RPC_STRING {
                return Err(RpcError::Limit);
            }
        }
    }
    fn hex4(&mut self) -> Result<u16, RpcError> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or(RpcError::Malformed)?;
        let text = std::str::from_utf8(digits).map_err(|_| RpcError::Malformed)?;
        let value = u16::from_str_radix(text, 16).map_err(|_| RpcError::Malformed)?;
        self.pos += 4;
        Ok(value)
    }
}

fn serialize_json(value: &Json, out: &mut String) -> Result<(), RpcError> {
    if out.len() > MAX_RPC_RESPONSE {
        return Err(RpcError::Limit);
    }
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Json::Int(value) => out.push_str(&value.to_string()),
        Json::Float(value) => {
            if !value.is_finite() {
                out.push_str("null");
            } else {
                out.push_str(&format!("{value}"));
            }
        }
        Json::String(value) => {
            out.push('"');
            for ch in value.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{0008}' => out.push_str("\\b"),
                    '\u{000c}' => out.push_str("\\f"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
                if out.len() > MAX_RPC_RESPONSE {
                    return Err(RpcError::Limit);
                }
            }
            out.push('"');
        }
        Json::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                serialize_json(item, out)?;
            }
            out.push(']');
        }
        Json::Object(map) => {
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                if index != 0 {
                    out.push(',');
                }
                serialize_json(&Json::String(key.clone()), out)?;
                out.push(':');
                serialize_json(item, out)?;
            }
            out.push('}');
        }
    }
    if out.len() > MAX_RPC_RESPONSE {
        return Err(RpcError::Limit);
    }
    Ok(())
}
fn serialize(value: &Json) -> Result<String, RpcError> {
    let mut out = String::new();
    serialize_json(value, &mut out)?;
    Ok(out)
}

fn int(value: u64) -> Json {
    Json::Int(i64::try_from(value).unwrap_or(i64::MAX))
}
fn hex_hash(hash: &[u8; 20]) -> String {
    let mut out = String::with_capacity(40);
    for byte in hash {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
fn decode_hex_hash(value: &str) -> Option<[u8; 20]> {
    if value.len() != 40 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}
fn status_code(status: TorrentStatus) -> i64 {
    match status {
        TorrentStatus::Stopped => 0,
        TorrentStatus::Verifying => 2,
        TorrentStatus::Downloading => 4,
        TorrentStatus::Seeding => 6,
    }
}
fn ratio(done: u64, left: u64) -> f64 {
    if done == 0 {
        0.0
    } else {
        (done - left.min(done)) as f64 / done as f64
    }
}
fn tracker_host(announce: &str) -> String {
    announce
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(announce)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_owned()
}
fn parse_ids(arguments: &BTreeMap<String, Json>) -> Result<Vec<i64>, RpcError> {
    let Some(ids) = arguments.get("ids") else {
        return Ok(Vec::new());
    };
    match ids {
        Json::Array(items) => {
            if items.len() > MAX_RPC_ARRAY {
                return Err(RpcError::Limit);
            }
            items
                .iter()
                .map(|item| item.as_i64().ok_or(RpcError::Malformed))
                .collect()
        }
        _ => Ok(vec![ids.as_i64().ok_or(RpcError::Malformed)?]),
    }
}
fn parse_fields(
    arguments: &BTreeMap<String, Json>,
    required: bool,
) -> Result<Vec<String>, RpcError> {
    let Some(fields) = arguments.get("fields") else {
        return if required {
            Err(RpcError::Malformed)
        } else {
            Ok(Vec::new())
        };
    };
    let items = fields.as_array().ok_or(RpcError::Malformed)?;
    if items.len() > MAX_RPC_FIELDS {
        return Err(RpcError::Limit);
    }
    items
        .iter()
        .map(|item| {
            let value = item.as_str().ok_or(RpcError::Malformed)?;
            if value.len() > 128 {
                return Err(RpcError::Limit);
            }
            Ok(value.to_owned())
        })
        .collect()
}
fn arguments_object(request: &BTreeMap<String, Json>) -> Result<&BTreeMap<String, Json>, RpcError> {
    match request.get("arguments") {
        Some(value) => value.as_object().ok_or(RpcError::Malformed),
        None => Ok(empty_map()),
    }
}
fn empty_map() -> &'static BTreeMap<String, Json> {
    static EMPTY: std::sync::OnceLock<BTreeMap<String, Json>> = std::sync::OnceLock::new();
    EMPTY.get_or_init(BTreeMap::new)
}
fn success_response(tag: i64, arguments: Json) -> Result<String, RpcError> {
    let mut response = Json::object();
    response.insert("result", Json::String("success".to_owned()));
    response.insert("arguments", arguments);
    if tag != 0 {
        response.insert("tag", Json::Int(tag));
    }
    serialize(&response)
}
fn error_response(tag: i64, message: &str) -> String {
    let mut response = Json::object();
    if tag != 0 {
        response.insert("tag", Json::Int(tag));
    }
    response.insert("arguments", Json::object());
    response.insert("result", Json::String(message.to_owned()));
    serialize(&response)
        .unwrap_or_else(|_| "{\"arguments\":{},\"result\":\"Response too large\"}".to_owned())
}

#[derive(Clone, Copy)]
enum EntryRef<'a> {
    State(&'a TorrentState),
    Pending(&'a PendingTorrent),
}

/// Offline Transmission-compatible RPC handler. `torrents_dir` is reported by
/// `session-get`; delete-local-data/file I/O are not performed by this engine.
pub struct TorrentRpcHandler {
    registry: TorrentRegistry,
    torrents_dir: String,
    dht_enabled: bool,
    trackers: Vec<String>,
}
impl TorrentRpcHandler {
    pub fn new(torrents_dir: impl Into<String>, dht_enabled: bool) -> Self {
        Self {
            registry: TorrentRegistry::new(),
            torrents_dir: torrents_dir.into(),
            dht_enabled,
            trackers: Vec::new(),
        }
    }
    pub fn registry(&self) -> &TorrentRegistry {
        &self.registry
    }
    pub fn registry_mut(&mut self) -> &mut TorrentRegistry {
        &mut self.registry
    }
    pub fn dht_enabled(&self) -> bool {
        self.dht_enabled
    }
    pub fn set_dht_enabled(&mut self, enabled: bool) {
        self.dht_enabled = enabled;
    }
    pub fn trackers(&self) -> &[String] {
        &self.trackers
    }
    pub fn add_tracker(&mut self, announce: &str) -> bool {
        if !valid_tracker(announce)
            || self.trackers.len() >= MAX_TRACKERS
            || self.trackers.iter().any(|existing| existing == announce)
        {
            return false;
        }
        self.trackers.push(announce.to_owned());
        true
    }
    /// Handle one JSON-RPC request body, returning a JSON response document.
    /// Parse/method/shape errors are reported as Transmission-style `result`
    /// strings rather than transport failures.
    pub fn handle_request(&mut self, request: &[u8]) -> String {
        let parsed = match JsonParser::parse(request) {
            Ok(value) => value,
            Err(_) => return error_response(0, "Parse error"),
        };
        let Some(object) = parsed.as_object() else {
            return error_response(0, "Parse error");
        };
        let tag = match object.get("tag") {
            Some(Json::Int(tag)) => *tag,
            Some(_) => return error_response(0, "Parse error"),
            None => 0,
        };
        let Some(method) = object.get("method").and_then(Json::as_str) else {
            return error_response(tag, "Parse error");
        };
        let result = match method {
            "torrent-add" => self.handle_torrent_add(object, tag),
            "torrent-remove" => self.handle_torrent_remove(object, tag),
            "torrent-get" => self.handle_torrent_get(object, tag),
            "torrent-stop" => self.handle_torrent_toggle(object, tag, false),
            "torrent-start" => self.handle_torrent_toggle(object, tag, true),
            "torrent-verify" => self.handle_torrent_verify(object, tag),
            "session-get" => self.handle_session_get(tag),
            "session-set" => self.handle_session_set(object, tag),
            "session-stats" => self.handle_session_stats(tag),
            "torrent-set" => self.handle_torrent_set(object, tag),
            "torrent-reannounce" => self.handle_reannounce(object, tag),
            "dht-stats" => self.handle_dht_stats(object, tag),
            _ => Err(("Method not found", false)),
        };
        match result {
            Ok(response) => response,
            Err((message, is_parse)) => error_response(if is_parse { 0 } else { tag }, message),
        }
    }
    fn handle_torrent_add(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        let invalid = || ("invalid or corrupt torrent file", false);
        let added = if let Some(metainfo) = arguments.get("metainfo") {
            let text = metainfo.as_str().ok_or(("Parse error", true))?;
            if text.len() % 4 != 0 {
                return Err(invalid());
            }
            let bytes = base64_standard_decode(text, MAX_BENCODE_BYTES).map_err(|_| invalid())?;
            let meta = crate::torrent::parse_metainfo(&bytes).map_err(|_| invalid())?;
            let name = meta.name.clone();
            let hash = meta.info_hash;
            let (id, created) = self.registry.add(meta).map_err(|_| invalid())?;
            (id, created, hash, name)
        } else if let Some(filename) = arguments.get("filename") {
            let text = filename.as_str().ok_or(("Parse error", true))?;
            if let Some(hash) = decode_hex_hash(text) {
                let (id, created) = self
                    .registry
                    .add_pending(hash, None, Vec::new())
                    .map_err(|_| invalid())?;
                (id, created, hash, String::new())
            } else {
                let magnet = crate::torrent::parse_magnet(text).map_err(|_| invalid())?;
                let name = magnet.name.clone().unwrap_or_default();
                let hash = magnet.info_hash;
                let (id, created) = self
                    .registry
                    .add_pending(hash, magnet.name, magnet.trackers)
                    .map_err(|_| invalid())?;
                (id, created, hash, name)
            }
        } else {
            return Err(invalid());
        };
        let (id, created, hash, name) = added;
        let mut info = Json::object();
        info.insert("id", Json::Int(i64::from(id)));
        info.insert("hashString", Json::String(hex_hash(&hash)));
        info.insert("name", Json::String(self.display_name(id, name)));
        let mut response = Json::object();
        response.insert(
            if created {
                "torrent-added"
            } else {
                "torrent-duplicate"
            },
            info,
        );
        success_response(tag, response).map_err(|_| ("Response too large", false))
    }
    fn display_name(&self, id: u32, fallback: String) -> String {
        if let Some(state) = self.registry.get(id) {
            return state.meta.name.clone();
        }
        if let Some(pending) = self.registry.get_pending(id)
            && let Some(name) = &pending.name
        {
            return name.clone();
        }
        fallback
    }
    fn handle_torrent_remove(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        if let Some(flag) = arguments.get("delete-local-data") {
            flag.as_bool().ok_or(("Parse error", true))?;
        }
        let ids = parse_ids(arguments).map_err(|_| ("Parse error", true))?;
        if ids.is_empty() {
            self.registry.remove_all();
        } else {
            for id in ids {
                if let Ok(id) = u32::try_from(id) {
                    self.registry.remove(id);
                }
            }
        }
        success_response(tag, Json::object()).map_err(|_| ("Response too large", false))
    }
    fn handle_torrent_toggle(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
        start: bool,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        let ids = parse_ids(arguments).map_err(|_| ("Parse error", true))?;
        if ids.is_empty() {
            for id in self.registry.ids() {
                if start {
                    self.registry.start(id);
                } else {
                    self.registry.stop(id);
                }
            }
        } else {
            for id in ids {
                if let Ok(id) = u32::try_from(id) {
                    if start {
                        self.registry.start(id);
                    } else {
                        self.registry.stop(id);
                    }
                }
            }
        }
        success_response(tag, Json::object()).map_err(|_| ("Response too large", false))
    }
    fn handle_torrent_verify(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        let ids = parse_ids(arguments).map_err(|_| ("Parse error", true))?;
        if let Some(id) = ids.first()
            && let Ok(id) = u32::try_from(*id)
        {
            self.registry.verify(id);
        }
        success_response(tag, Json::object()).map_err(|_| ("Response too large", false))
    }
    fn handle_reannounce(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        let _ids = parse_ids(arguments).map_err(|_| ("Parse error", true))?;
        success_response(tag, Json::object()).map_err(|_| ("Response too large", false))
    }
    fn handle_session_get(&self, tag: i64) -> Result<String, (&'static str, bool)> {
        let mut response = Json::object();
        let insert = |map: &mut Json, key: &str, value: Json| map.insert(key, value);
        insert(&mut response, "alt-speed-down", Json::Int(50));
        insert(&mut response, "alt-speed-enabled", Json::Bool(false));
        insert(&mut response, "alt-speed-time-begin", Json::Int(540));
        insert(&mut response, "alt-speed-time-day", Json::Int(127));
        insert(&mut response, "alt-speed-time-enabled", Json::Bool(false));
        insert(&mut response, "alt-speed-time-end", Json::Int(1020));
        insert(&mut response, "alt-speed-up", Json::Int(50));
        insert(&mut response, "anti-brute-force-enabled", Json::Bool(false));
        insert(&mut response, "anti-brute-force-threshold", Json::Int(100));
        insert(&mut response, "blocklist-enabled", Json::Bool(false));
        insert(&mut response, "blocklist-size", Json::Int(0));
        insert(&mut response, "blocklist-url", Json::String(String::new()));
        insert(&mut response, "cache-size-mb", Json::Int(4));
        insert(&mut response, "config-dir", Json::String(String::new()));
        insert(
            &mut response,
            "default-trackers",
            Json::String(String::new()),
        );
        insert(&mut response, "dht-enabled", Json::Bool(self.dht_enabled));
        insert(
            &mut response,
            "download-dir",
            Json::String(self.torrents_dir.clone()),
        );
        insert(
            &mut response,
            "download-dir-free-space",
            Json::Int(9_999_999_999),
        );
        insert(&mut response, "download-queue-enabled", Json::Bool(true));
        insert(&mut response, "download-queue-size", Json::Int(5));
        insert(
            &mut response,
            "encryption",
            Json::String("required".to_owned()),
        );
        insert(&mut response, "idle-seeding-limit", Json::Int(30));
        insert(
            &mut response,
            "idle-seeding-limit-enabled",
            Json::Bool(false),
        );
        insert(
            &mut response,
            "incomplete-dir",
            Json::String(self.torrents_dir.clone()),
        );
        insert(&mut response, "incomplete-dir-enabled", Json::Bool(false));
        insert(&mut response, "lpd-enabled", Json::Bool(false));
        insert(&mut response, "peer-limit-global", Json::Int(200));
        insert(&mut response, "peer-limit-per-torrent", Json::Int(50));
        insert(&mut response, "peer-port", Json::Int(6881));
        insert(
            &mut response,
            "peer-port-random-on-start",
            Json::Bool(false),
        );
        insert(&mut response, "pex-enabled", Json::Bool(true));
        insert(&mut response, "port-forwarding-enabled", Json::Bool(false));
        insert(&mut response, "queue-stalled-enabled", Json::Bool(false));
        insert(&mut response, "queue-stalled-minutes", Json::Int(30));
        insert(&mut response, "rename-partial-files", Json::Bool(true));
        insert(&mut response, "rpc-version", Json::Int(RPC_VERSION));
        insert(
            &mut response,
            "rpc-version-minimum",
            Json::Int(RPC_VERSION_MINIMUM),
        );
        insert(
            &mut response,
            "rpc-version-semver",
            Json::String(RPC_VERSION_SEMVER.to_owned()),
        );
        insert(
            &mut response,
            "script-torrent-added-enabled",
            Json::Bool(false),
        );
        insert(
            &mut response,
            "script-torrent-added-filename",
            Json::String(String::new()),
        );
        insert(
            &mut response,
            "script-torrent-done-enabled",
            Json::Bool(false),
        );
        insert(
            &mut response,
            "script-torrent-done-filename",
            Json::String(String::new()),
        );
        insert(
            &mut response,
            "script-torrent-done-seeding-enabled",
            Json::Bool(false),
        );
        insert(
            &mut response,
            "script-torrent-done-seeding-filename",
            Json::String(String::new()),
        );
        insert(&mut response, "seed-queue-enabled", Json::Bool(false));
        insert(&mut response, "seed-queue-size", Json::Int(10));
        insert(&mut response, "seedRatioLimit", Json::Float(2.0));
        insert(&mut response, "seedRatioLimited", Json::Bool(false));
        insert(&mut response, "speed-limit-down", Json::Int(100));
        insert(&mut response, "speed-limit-down-enabled", Json::Bool(false));
        insert(&mut response, "speed-limit-up", Json::Int(100));
        insert(&mut response, "speed-limit-up-enabled", Json::Bool(false));
        insert(&mut response, "start-added-torrents", Json::Bool(true));
        insert(&mut response, "tcp-enabled", Json::Bool(true));
        insert(
            &mut response,
            "trash-original-torrent-files",
            Json::Bool(false),
        );
        let mut units = Json::object();
        units.insert("memory-bytes", Json::Int(1024));
        units.insert(
            "memory-units",
            Json::Array(
                ["KiB", "MiB", "GiB", "TiB"]
                    .into_iter()
                    .map(|v| Json::String(v.to_owned()))
                    .collect(),
            ),
        );
        units.insert("size-bytes", Json::Int(1000));
        units.insert(
            "size-units",
            Json::Array(
                ["kB", "MB", "GB", "TB"]
                    .into_iter()
                    .map(|v| Json::String(v.to_owned()))
                    .collect(),
            ),
        );
        units.insert("speed-bytes", Json::Int(1000));
        units.insert(
            "speed-units",
            Json::Array(
                ["kB/s", "MB/s", "GB/s", "TB/s"]
                    .into_iter()
                    .map(|v| Json::String(v.to_owned()))
                    .collect(),
            ),
        );
        insert(&mut response, "units", units);
        insert(&mut response, "utp-enabled", Json::Bool(true));
        insert(
            &mut response,
            "version",
            Json::String(RPC_SERVER_VERSION.to_owned()),
        );
        success_response(tag, response).map_err(|_| ("Response too large", false))
    }
    fn handle_session_set(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        if let Some(enabled) = arguments.get("dht-enabled") {
            self.dht_enabled = enabled.as_bool().ok_or(("Parse error", true))?;
        }
        success_response(tag, Json::object()).map_err(|_| ("Response too large", false))
    }
    fn handle_torrent_set(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        if let Some(trackers) = arguments.get("trackerAdd") {
            let items = trackers.as_array().ok_or(("Parse error", true))?;
            if items.len() > MAX_RPC_ARRAY {
                return Err(("Parse error", true));
            }
            for item in items {
                let announce = item.as_str().ok_or(("Parse error", true))?;
                self.add_tracker(announce);
            }
        }
        success_response(tag, Json::object()).map_err(|_| ("Response too large", false))
    }
    fn handle_session_stats(&self, tag: i64) -> Result<String, (&'static str, bool)> {
        let mut downloaded = 0u64;
        let mut uploaded = 0u64;
        let mut paused = 0u64;
        let mut active = 0u64;
        for id in self.registry.ids() {
            if let Some(state) = self.registry.get(id) {
                downloaded = downloaded.saturating_add(state.downloaded);
                uploaded = uploaded.saturating_add(state.uploaded);
                if state.status == TorrentStatus::Stopped {
                    paused += 1;
                } else {
                    active += 1;
                }
            } else {
                active += 1;
            }
        }
        let mut stats = Json::object();
        stats.insert("downloadedBytes", int(downloaded));
        stats.insert("uploadedBytes", int(uploaded));
        stats.insert("downloadSpeed", Json::Int(0));
        stats.insert("uploadSpeed", Json::Int(0));
        stats.insert("sessionCount", Json::Int(1));
        stats.insert("filesAdded", Json::Int(0));
        stats.insert("secondsActive", Json::Int(0));
        let mut response = Json::object();
        response.insert("torrentCount", int(self.registry.count() as u64));
        response.insert("pausedTorrentCount", int(paused));
        response.insert("activeTorrentCount", int(active));
        response.insert("current-stats", stats.clone());
        response.insert("cumulative-stats", stats);
        success_response(tag, response).map_err(|_| ("Response too large", false))
    }
    fn handle_dht_stats(
        &self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let mut response = Json::object();
        response.insert("supported", Json::Bool(self.dht_enabled));
        if self.dht_enabled {
            let mut wants_hashes = false;
            if let Some(arguments) = request.get("arguments") {
                let arguments = arguments.as_object().ok_or(("Parse error", true))?;
                if arguments.contains_key("fields") {
                    let fields =
                        parse_fields(arguments, true).map_err(|_| ("Parse error", true))?;
                    wants_hashes = fields.iter().any(|field| field == "torrentHashes");
                }
            }
            response.insert("numNodes", Json::Int(0));
            response.insert("numBuckets", Json::Int(0));
            response.insert("numTorrents", int(self.registry.count() as u64));
            response.insert("numHeardFrom", Json::Int(0));
            response.insert("numFailedPeers", Json::Int(0));
            if wants_hashes {
                let mut hashes = Vec::new();
                for id in self.registry.ids() {
                    if let Some(state) = self.registry.get(id) {
                        hashes.push(Json::String(hex_hash(&state.meta.info_hash)));
                    } else if let Some(pending) = self.registry.get_pending(id) {
                        hashes.push(Json::String(hex_hash(&pending.info_hash)));
                    }
                }
                response.insert("torrentHashes", Json::Array(hashes));
            }
        }
        success_response(tag, response).map_err(|_| ("Response too large", false))
    }
    fn handle_torrent_get(
        &mut self,
        request: &BTreeMap<String, Json>,
        tag: i64,
    ) -> Result<String, (&'static str, bool)> {
        let arguments = arguments_object(request).map_err(|_| ("Parse error", true))?;
        let mut ids: Vec<u32> = Vec::new();
        let mut requested = false;
        if let Some(value) = arguments.get("ids") {
            requested = true;
            match value {
                Json::Array(items) => {
                    if items.len() > MAX_RPC_ARRAY {
                        return Err(("Parse error", true));
                    }
                    for item in items {
                        let id = item.as_i64().ok_or(("Parse error", true))?;
                        if let Ok(id) = u32::try_from(id) {
                            ids.push(id);
                        }
                    }
                }
                Json::Int(id) => {
                    if let Ok(id) = u32::try_from(*id) {
                        ids.push(id);
                    }
                }
                _ => {
                    requested = false;
                }
            }
        }
        if !requested {
            ids = self.registry.ids();
        }
        let fields = parse_fields(arguments, true).map_err(|_| ("Parse error", true))?;
        let is_table = match arguments.get("format") {
            Some(value) => value.as_str().ok_or(("Parse error", true))? == "table",
            None => false,
        };
        let mut torrents = Vec::new();
        let mut header: Option<Vec<Json>> = None;
        for id in ids {
            let entry = if let Some(state) = self.registry.get(id) {
                Some(EntryRef::State(state))
            } else {
                self.registry.get_pending(id).map(EntryRef::Pending)
            };
            let Some(entry) = entry else {
                continue;
            };
            if is_table {
                let mut row = vec![Json::Int(i64::from(id))];
                if header.is_none() {
                    let mut h = vec![Json::String("id".to_owned())];
                    for field in &fields {
                        if let Some(value) = self.field_value(entry, field) {
                            h.push(Json::String(field.clone()));
                            row.push(value);
                        }
                    }
                    torrents.push(Json::Array(h.clone()));
                    header = Some(h);
                } else {
                    for field in &fields {
                        if let Some(value) = self.field_value(entry, field) {
                            row.push(value);
                        }
                    }
                }
                torrents.push(Json::Array(row));
            } else {
                let mut object = Json::object();
                object.insert("id", Json::Int(i64::from(id)));
                for field in &fields {
                    if let Some(value) = self.field_value(entry, field) {
                        object.insert(field, value);
                    }
                }
                torrents.push(object);
            }
        }
        if is_table && header.is_none() {
            torrents.push(Json::Array(
                fields.iter().cloned().map(Json::String).collect(),
            ));
        }
        let mut response = Json::object();
        response.insert("torrents", Json::Array(torrents));
        success_response(tag, response).map_err(|_| ("Response too large", false))
    }
    fn field_value(&self, entry: EntryRef<'_>, field: &str) -> Option<Json> {
        match entry {
            EntryRef::State(state) => self.state_field(state, field),
            EntryRef::Pending(pending) => self.pending_field(pending, field),
        }
    }
    fn state_field(&self, state: &TorrentState, field: &str) -> Option<Json> {
        let meta = &state.meta;
        let left = meta.total_length.saturating_sub(state.downloaded);
        let value = match field {
            "name" => Json::String(meta.name.clone()),
            "status" => Json::Int(status_code(state.status)),
            "isFinished" => Json::Bool(state.is_complete()),
            "sizeWhenDone" => int(meta.total_length),
            "leftUntilDone" => int(left),
            "rateDownload" | "rateUpload" => Json::Int(0),
            "peersGettingFromUs" | "peersSendingToUs" => Json::Int(0),
            "pieceCount" => Json::Int(meta.pieces.len() as i64),
            "pieceSize" => Json::Int(i64::from(meta.piece_length)),
            "totalSize" => int(meta.total_length),
            "percentDone" => Json::Float(ratio(meta.total_length, left)),
            "hashString" => Json::String(hex_hash(&meta.info_hash)),
            "magnetLink" => {
                let mut magnet = format!("magnet:?xt=urn:btih:{}", hex_hash(&meta.info_hash));
                magnet.push_str("&dn=");
                magnet.push_str(&percent_encode_bytes(meta.name.as_bytes()));
                if let Some(announce) = meta.announce.as_ref().or_else(|| meta.trackers.first()) {
                    magnet.push_str("&tr=");
                    magnet.push_str(&percent_encode_bytes(announce.as_bytes()));
                }
                Json::String(magnet)
            }
            "pieces" => Json::String(base64_standard_encode(&state.bitfield)),
            "piecesAvailable" => {
                Json::String(base64_standard_encode(&vec![0u8; state.bitfield.len()]))
            }
            "wanted" => Json::Array(vec![Json::Int(1); meta.files.len().max(1)]),
            "priorities" => Json::Array(vec![Json::Int(0); meta.files.len().max(1)]),
            "error" => Json::Int(0),
            "errorString" | "comment" | "creator" | "downloadDir" => Json::String(String::new()),
            "eta" => Json::Int(-2),
            "uploadRatio" => Json::Float(if state.downloaded == 0 {
                1.0
            } else {
                state.uploaded as f64 / state.downloaded as f64
            }),
            "metadataPercentComplete" => Json::Float(1.0),
            "haveValid" => int(state.downloaded),
            "uploadedEver" => int(state.uploaded),
            "downloadedEver" => int(state.downloaded),
            "isStalled" => Json::Bool(false),
            "labels" => Json::Array(Vec::new()),
            "queuePosition" => Json::Int(1),
            "recheckProgress" => Json::Float(0.0),
            "seedRatioMode" | "seedRatioLimit" => Json::Int(0),
            "webseedsSendingToUs" => Json::Int(0),
            "peersConnected" => Json::Int(0),
            "peers" => Json::Array(Vec::new()),
            "files" => {
                let mut files = Vec::new();
                for (index, file) in meta.files.iter().enumerate() {
                    if file.padding {
                        continue;
                    }
                    let name = if meta.single_file {
                        file.path.join("/")
                    } else {
                        format!("{}/{}", meta.name, file.path.join("/"))
                    };
                    let mut object = Json::object();
                    object.insert("name", Json::String(name));
                    object.insert("length", int(file.length));
                    object.insert("bytesCompleted", int(file_completed_bytes(state, index)));
                    files.push(object);
                }
                Json::Array(files)
            }
            "fileStats" => {
                let stats = meta
                    .files
                    .iter()
                    .enumerate()
                    .map(|(index, _)| {
                        let mut object = Json::object();
                        object.insert("bytesCompleted", int(file_completed_bytes(state, index)));
                        object.insert("priority", Json::Int(0));
                        object.insert("wanted", Json::Bool(true));
                        object
                    })
                    .collect();
                Json::Array(stats)
            }
            "trackers" => Json::Array(
                self.trackers
                    .iter()
                    .enumerate()
                    .map(|(index, announce)| {
                        let mut object = Json::object();
                        object.insert("id", Json::Int(index as i64));
                        object.insert("announce", Json::String(announce.clone()));
                        object.insert("tier", Json::Int(0));
                        object
                    })
                    .collect(),
            ),
            "trackerStats" => Json::Array(
                self.trackers
                    .iter()
                    .enumerate()
                    .map(|(index, announce)| {
                        let mut object = Json::object();
                        object.insert("id", Json::Int(index as i64));
                        object.insert("announce", Json::String(announce.clone()));
                        object.insert("host", Json::String(tracker_host(announce)));
                        object.insert("announceState", Json::Int(1));
                        object.insert("scrapeState", Json::Int(0));
                        object.insert("hasAnnounced", Json::Bool(true));
                        object.insert("hasScraped", Json::Bool(false));
                        object.insert("isBackup", Json::Bool(false));
                        object.insert("downloadCount", Json::Int(-1));
                        object.insert("tier", Json::Int(0));
                        object.insert("seederCount", Json::Int(0));
                        object.insert("leecherCount", Json::Int(0));
                        object.insert("lastAnnouncePeerCount", int(state.peers.len() as u64));
                        object.insert(
                            "lastAnnounceResult",
                            Json::String(
                                state
                                    .tracker_error
                                    .clone()
                                    .unwrap_or_else(|| "Success".to_owned()),
                            ),
                        );
                        object.insert(
                            "lastAnnounceSucceeded",
                            Json::Bool(state.tracker_error.is_none()),
                        );
                        object.insert("lastAnnounceTimedOut", Json::Bool(false));
                        object.insert("nextAnnounceTime", Json::Int(0));
                        object.insert("lastAnnounceTime", Json::Int(0));
                        object.insert("lastAnnounceStartTime", Json::Int(0));
                        object.insert("lastScrapeTime", Json::Int(0));
                        object.insert("lastScrapeStartTime", Json::Int(0));
                        object.insert("nextScrapeTime", Json::Int(0));
                        object.insert("lastScrapeResult", Json::String(String::new()));
                        object.insert("lastScrapeTimedOut", Json::Bool(false));
                        object.insert("lastScrapeSucceeded", Json::Bool(true));
                        object
                    })
                    .collect(),
            ),
            _ => return None,
        };
        Some(value)
    }
    fn pending_field(&self, pending: &PendingTorrent, field: &str) -> Option<Json> {
        let name = pending.name.clone().unwrap_or_default();
        let value = match field {
            "name" => Json::String(name.clone()),
            "status" => Json::Int(4),
            "isFinished" => Json::Bool(false),
            "sizeWhenDone" | "leftUntilDone" | "totalSize" => Json::Int(0),
            "rateDownload" | "rateUpload" => Json::Int(0),
            "peersGettingFromUs" | "peersSendingToUs" => Json::Int(0),
            "pieceCount" | "pieceSize" => Json::Int(0),
            "percentDone" => Json::Float(0.0),
            "hashString" => Json::String(hex_hash(&pending.info_hash)),
            "magnetLink" => {
                let mut magnet = format!("magnet:?xt=urn:btih:{}", hex_hash(&pending.info_hash));
                if !name.is_empty() {
                    magnet.push_str("&dn=");
                    magnet.push_str(&percent_encode_bytes(name.as_bytes()));
                }
                if let Some(tracker) = pending.trackers.first() {
                    magnet.push_str("&tr=");
                    magnet.push_str(&percent_encode_bytes(tracker.as_bytes()));
                }
                Json::String(magnet)
            }
            "pieces" | "piecesAvailable" => Json::String(String::new()),
            "wanted" | "priorities" => Json::Array(vec![Json::Int(1)]),
            "error" => Json::Int(0),
            "errorString" | "comment" | "creator" | "downloadDir" => Json::String(String::new()),
            "eta" => Json::Int(-2),
            "uploadRatio" => Json::Float(1.0),
            "metadataPercentComplete" => Json::Float(0.0),
            "haveValid" | "uploadedEver" | "downloadedEver" => Json::Int(0),
            "isStalled" => Json::Bool(false),
            "labels" => Json::Array(Vec::new()),
            "queuePosition" => Json::Int(1),
            "recheckProgress" => Json::Float(0.0),
            "seedRatioMode" | "seedRatioLimit" => Json::Int(0),
            "webseedsSendingToUs" | "peersConnected" => Json::Int(0),
            "peers" => Json::Array(Vec::new()),
            "files" | "fileStats" => Json::Array(Vec::new()),
            "trackers" => Json::Array(
                self.trackers
                    .iter()
                    .enumerate()
                    .map(|(index, announce)| {
                        let mut object = Json::object();
                        object.insert("id", Json::Int(index as i64));
                        object.insert("announce", Json::String(announce.clone()));
                        object.insert("tier", Json::Int(0));
                        object
                    })
                    .collect(),
            ),
            "trackerStats" => Json::Array(Vec::new()),
            _ => return None,
        };
        Some(value)
    }
}
fn file_completed_bytes(state: &TorrentState, index: usize) -> u64 {
    let Some(file) = state.meta.files.get(index) else {
        return 0;
    };
    if file.length == 0 {
        return 0;
    }
    let piece_length = u64::from(state.meta.piece_length);
    let end = file.offset.saturating_add(file.length);
    let first_piece = file.offset / piece_length;
    let last_piece = (end - 1) / piece_length;
    let mut completed = 0u64;
    for piece in first_piece..=last_piece {
        let piece_start = piece.saturating_mul(piece_length);
        let piece_end = piece_start
            .saturating_add(piece_length)
            .min(state.meta.total_length);
        let overlap_start = piece_start.max(file.offset);
        let overlap_end = piece_end.min(end);
        if overlap_end > overlap_start && state.has_piece(piece as usize) {
            completed = completed.saturating_add(overlap_end - overlap_start);
        }
    }
    completed
}
