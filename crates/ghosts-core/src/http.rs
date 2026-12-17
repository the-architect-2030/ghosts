//! Bounded HTTP/1.x URL, request and response parsing, plus chunked-body
//! reassembly. Parsing only: no sockets, TLS, redirects, caching or execution.
//! Ambiguous/duplicate body lengths, oversized inputs and malformed chunks are
//! rejected. See `docs/M08.md`; HTTP parsing does not imply approved TLS.

use std::collections::BTreeMap;
use std::fmt;

const METHODS: [&str; 16] = [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "CONNECT",
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "UNLOCK",
    "SEARCH",
];
const VERSIONS: [&str; 2] = ["HTTP/1.0", "HTTP/1.1"];

/// Parsing limits. Defaults are generous for clearnet-style headers but bounded
/// so a peer cannot force unbounded memory or header-count growth.
#[derive(Debug, Clone, Copy)]
pub struct HttpLimits {
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_chunk: usize,
    pub max_body: usize,
}
impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_headers: 128,
            max_chunk: 10 * 1024 * 1024,
            max_body: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    Malformed,
    TooLarge,
    TooManyHeaders,
    InvalidUrl,
    /// A `Content-Length`/`Transfer-Encoding` combination whose body length is
    /// ambiguous or duplicated and therefore untrustworthy.
    AmbiguousLength,
    UnsupportedTransferEncoding,
    InvalidChunk,
    /// The input ended before a complete unit; retry after more bytes arrive.
    Incomplete,
}
impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "http error: {self:?}")
    }
}
impl std::error::Error for HttpError {}

/// A parsed absolute or origin-form URL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Url {
    pub schema: String,
    pub user: String,
    pub pass: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub has_query: bool,
    pub query: String,
    pub frag: String,
    pub ipv6: bool,
}

impl Url {
    /// Parses `url` in place, mirroring i2pd's permissive-but-failing behavior:
    /// a bad port fails while schema/host stay populated. Returns success.
    pub fn parse(&mut self, url: &str) -> bool {
        *self = Self::default();
        if url.is_empty() {
            return false;
        }
        // Origin-form targets (leading '/') have no schema or authority; the
        // whole string is path/query/fragment.
        if url.starts_with('/') {
            return self.parse_target(url);
        }
        let rest = match url.find("://") {
            Some(pos) => {
                self.schema = url.get(..pos).unwrap_or("").to_owned();
                url.get(pos + 3..).unwrap_or("")
            }
            None => url,
        };
        if rest.is_empty() {
            return false;
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest.get(..authority_end).unwrap_or("");
        let host_port = match authority.rfind('@') {
            Some(at) => {
                let userinfo = authority.get(..at).unwrap_or("");
                match userinfo.find(':') {
                    Some(colon) => {
                        self.user = userinfo.get(..colon).unwrap_or("").to_owned();
                        self.pass = userinfo.get(colon + 1..).unwrap_or("").to_owned();
                    }
                    None => self.user = userinfo.to_owned(),
                }
                authority.get(at + 1..).unwrap_or("")
            }
            None => authority,
        };
        if host_port.is_empty() {
            return false;
        }
        let port_text = if let Some(inner) = host_port.strip_prefix('[') {
            self.ipv6 = true;
            let Some(close) = inner.find(']') else {
                return false;
            };
            self.host = inner.get(..close).unwrap_or("").to_owned();
            match inner.get(close + 1..).unwrap_or("") {
                "" => None,
                remainder => match remainder.strip_prefix(':') {
                    Some(port) => Some(port),
                    None => return false,
                },
            }
        } else {
            match host_port.find(':') {
                Some(colon) => {
                    self.host = host_port.get(..colon).unwrap_or("").to_owned();
                    Some(host_port.get(colon + 1..).unwrap_or(""))
                }
                None => {
                    self.host = host_port.to_owned();
                    None
                }
            }
        };
        if let Some(port) = port_text {
            match parse_u16(port) {
                Some(value) => self.port = value,
                None => return false,
            }
        }
        if self.host.is_empty() {
            return false;
        }
        self.parse_target(rest.get(authority_end..).unwrap_or(""))
    }

    /// Parses the path/query/fragment tail shared by absolute and origin targets.
    fn parse_target(&mut self, target: &str) -> bool {
        let (before_frag, frag) = match target.find('#') {
            Some(pos) => (
                target.get(..pos).unwrap_or(""),
                Some(target.get(pos + 1..).unwrap_or("")),
            ),
            None => (target, None),
        };
        match before_frag.find('?') {
            Some(pos) => {
                self.path = before_frag.get(..pos).unwrap_or("").to_owned();
                self.has_query = true;
                self.query = before_frag.get(pos + 1..).unwrap_or("").to_owned();
            }
            None => self.path = before_frag.to_owned(),
        }
        if let Some(frag) = frag {
            self.frag = frag.to_owned();
        }
        true
    }

    /// Serializes back to a URL string; empty schema yields a relative target.
    pub fn to_request_target(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.path);
        if out.is_empty() {
            out.push('/');
        }
        if self.has_query {
            out.push('?');
        }
        if !self.query.is_empty() {
            out.push_str(&self.query);
        }
        if !self.frag.is_empty() {
            out.push('#');
            out.push_str(&self.frag);
        }
        out
    }

    /// Parses the query string into first-wins key/value pairs.
    pub fn parse_query(&self) -> BTreeMap<String, String> {
        let mut params = BTreeMap::new();
        for token in split_ascii(&self.query, '&') {
            if token.is_empty() {
                continue;
            }
            match token.find('=') {
                Some(pos) => {
                    params
                        .entry(token[..pos].to_owned())
                        .or_insert_with(|| token[pos + 1..].to_owned());
                }
                None => {
                    params.entry(token.to_owned()).or_insert_with(String::new);
                }
            }
        }
        params
    }

    pub fn is_i2p(&self) -> bool {
        self.host.ends_with(".i2p")
    }
}

impl fmt::Display for Url {
    /// Preserve an empty path after an absolute authority. Only an empty
    /// relative target needs the fallback slash (see also `to_request_target`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.schema.is_empty() {
            write!(f, "{}://", self.schema)?;
            if !self.user.is_empty() {
                f.write_str(&self.user)?;
                if !self.pass.is_empty() {
                    write!(f, ":{}", self.pass)?;
                }
                f.write_str("@")?;
            }
            if self.ipv6 {
                write!(f, "[{}]", self.host)?;
            } else {
                f.write_str(&self.host)?;
            }
            if self.port != 0 {
                write!(f, ":{}", self.port)?;
            }
        }
        if self.schema.is_empty() && self.path.is_empty() {
            f.write_str("/")?;
        } else {
            f.write_str(&self.path)?;
        }
        if self.has_query {
            f.write_str("?")?;
        }
        if !self.query.is_empty() {
            f.write_str(&self.query)?;
        }
        if !self.frag.is_empty() {
            write!(f, "#{}", self.frag)?;
        }
        Ok(())
    }
}

/// Case-insensitive, duplicate-preserving header list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    entries: Vec<(String, String)>,
}
impl Headers {
    fn push(&mut self, name: String, value: String) {
        self.entries.push((name, value));
    }
    /// First value for `name`, compared case-insensitively.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.entries
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
    pub fn count(&self, name: &str) -> usize {
        self.entries
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .count()
    }
    pub fn iter(&self) -> impl Iterator<Item = &(String, String)> {
        self.entries.iter()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Parsed request line + headers. The body is not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub uri: String,
    pub version: String,
    pub url: Url,
    pub headers: Headers,
}
impl Request {
    /// Returns `Ok(None)` while the header block is incomplete; on success the
    /// value is the header length, so the body begins at that offset.
    pub fn parse(input: &[u8], limits: &HttpLimits) -> Result<Option<(Self, usize)>, HttpError> {
        let Some(end) = find_header_end(input, limits.max_header_bytes)? else {
            return Ok(None);
        };
        let block = std::str::from_utf8(&input[..end - 4]).map_err(|_| HttpError::Malformed)?;
        let mut lines = split_crlf(block).into_iter();
        let Some(request_line) = lines.next() else {
            return Err(HttpError::Malformed);
        };
        let tokens = split_limited(request_line, ' ', 0);
        if tokens.len() != 3 {
            return Err(HttpError::Malformed);
        }
        let (method, uri, version) = (tokens[0], tokens[1], tokens[2]);
        if !METHODS.contains(&method) || !VERSIONS.contains(&version) {
            return Err(HttpError::Malformed);
        }
        let mut url = Url::default();
        if !url.parse(uri) {
            return Err(HttpError::InvalidUrl);
        }
        let headers = parse_headers(lines, limits)?;
        Ok(Some((
            Self {
                method: method.to_owned(),
                uri: uri.to_owned(),
                version: version.to_owned(),
                url,
                headers,
            },
            end,
        )))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }
}

/// Whether and how a response body is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    Length(u64),
    Chunked,
}

/// Parsed status line + headers. The body is not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub version: String,
    pub code: u16,
    pub status: String,
    pub headers: Headers,
}
impl Response {
    /// Returns `Ok(None)` while the header block is incomplete; on success the
    /// value is the header length, so the body begins at that offset.
    pub fn parse(input: &[u8], limits: &HttpLimits) -> Result<Option<(Self, usize)>, HttpError> {
        let Some(end) = find_header_end(input, limits.max_header_bytes)? else {
            return Ok(None);
        };
        let block = std::str::from_utf8(&input[..end - 4]).map_err(|_| HttpError::Malformed)?;
        let mut lines = split_crlf(block).into_iter();
        let Some(status_line) = lines.next() else {
            return Err(HttpError::Malformed);
        };
        let tokens = split_limited(status_line, ' ', 3);
        if tokens.len() != 3 {
            return Err(HttpError::Malformed);
        }
        if !VERSIONS.contains(&tokens[0]) {
            return Err(HttpError::Malformed);
        }
        let code = parse_u16(tokens[1]).ok_or(HttpError::Malformed)?;
        if !(100..600).contains(&code) {
            return Err(HttpError::Malformed);
        }
        let headers = parse_headers(lines, limits)?;
        Ok(Some((
            Self {
                version: tokens[0].to_owned(),
                code,
                status: tokens[2].to_owned(),
                headers,
            },
            end,
        )))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    /// Decides the body framing, rejecting duplicate or conflicting lengths.
    pub fn framing(&self) -> Result<BodyFraming, HttpError> {
        let length_count = self.headers.count("Content-Length");
        if let Some(encoding) = self.headers.get("Transfer-Encoding") {
            if length_count > 0 {
                return Err(HttpError::AmbiguousLength);
            }
            let last = encoding
                .split(',')
                .map(str::trim)
                .rfind(|token| !token.is_empty());
            return match last {
                Some(token) if token.eq_ignore_ascii_case("chunked") => Ok(BodyFraming::Chunked),
                _ => Err(HttpError::UnsupportedTransferEncoding),
            };
        }
        if length_count > 1 {
            return Err(HttpError::AmbiguousLength);
        }
        match self.headers.get("Content-Length") {
            Some(value) => Ok(BodyFraming::Length(
                parse_u64(value).ok_or(HttpError::Malformed)?,
            )),
            None => Ok(BodyFraming::None),
        }
    }

    /// Single valid `Content-Length`, or `None` if absent. Errs if duplicated.
    pub fn content_length(&self) -> Result<Option<u64>, HttpError> {
        if self.headers.count("Content-Length") > 1 {
            return Err(HttpError::AmbiguousLength);
        }
        match self.headers.get("Content-Length") {
            Some(value) => Ok(Some(parse_u64(value).ok_or(HttpError::Malformed)?)),
            None => Ok(None),
        }
    }

    pub fn is_chunked(&self) -> bool {
        self.headers
            .get("Transfer-Encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    }

    pub fn is_gzipped(&self, including_i2p_gzip: bool) -> bool {
        let Some(value) = self.headers.get("Content-Encoding") else {
            return false;
        };
        value.split(',').map(str::trim).any(|directive| {
            directive.eq_ignore_ascii_case("gzip")
                || (including_i2p_gzip && directive.eq_ignore_ascii_case("x-i2p-gzip"))
        })
    }
}

/// Decodes `%XX` escapes. NUL is only decoded when `allow_null` is set; otherwise
/// the escape is preserved verbatim.
pub fn url_decode(input: &str, allow_null: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 3 <= bytes.len() {
                match (hex_value(bytes[index + 1]), hex_value(bytes[index + 2])) {
                    (Some(high), Some(low)) => {
                        let decoded = high * 16 + low;
                        if decoded != 0 || allow_null {
                            out.push(decoded);
                        } else {
                            out.extend_from_slice(&bytes[index..index + 3]);
                        }
                    }
                    _ => out.extend_from_slice(&bytes[index..index + 3]),
                }
                index += 3;
            } else {
                out.extend_from_slice(&bytes[index..]);
                break;
            }
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Reassembles a chunked body, bounding chunk size and total output.
pub fn merge_chunked(input: &[u8], limits: &HttpLimits) -> Result<Vec<u8>, HttpError> {
    let mut position = 0;
    let mut output = Vec::new();
    loop {
        let line_end = find_crlf(input, position).ok_or(HttpError::Incomplete)?;
        let line = input.get(position..line_end).ok_or(HttpError::Incomplete)?;
        let size_text = line.split(|&byte| byte == b';').next().unwrap_or(&[]);
        let text =
            std::str::from_utf8(trim_ascii(size_text)).map_err(|_| HttpError::InvalidChunk)?;
        if text.is_empty() {
            return Err(HttpError::InvalidChunk);
        }
        let size = usize::from_str_radix(text, 16).map_err(|_| HttpError::InvalidChunk)?;
        position = line_end + 2;
        if size == 0 {
            return Ok(output);
        }
        if size > limits.max_chunk || size > limits.max_body.saturating_sub(output.len()) {
            return Err(HttpError::TooLarge);
        }
        let chunk_end = position.checked_add(size).ok_or(HttpError::TooLarge)?;
        let chunk = input
            .get(position..chunk_end)
            .ok_or(HttpError::Incomplete)?;
        output.extend_from_slice(chunk);
        if input.get(chunk_end..chunk_end + 2) != Some(b"\r\n") {
            return Err(HttpError::InvalidChunk);
        }
        position = chunk_end + 2;
    }
}

/// Canonical reason phrase for the status codes the reference recognizes.
pub fn status_text(code: u16) -> &'static str {
    match code {
        105 => "Name Not Resolved",
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Not Implemented",
        504 => "Gateway Timeout",
        _ => "Unknown Status",
    }
}

fn parse_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
    limits: &HttpLimits,
) -> Result<Headers, HttpError> {
    let mut headers = Headers::default();
    for line in lines {
        if headers.len() >= limits.max_headers {
            return Err(HttpError::TooManyHeaders);
        }
        let (name, value) = parse_header_line(line).ok_or(HttpError::Malformed)?;
        headers.push(name, value);
    }
    Ok(headers)
}

/// Parses one header line. Mirrors the reference: a colon is required, and any
/// content after the colon must be preceded by whitespace, so `Name:value` fails.
fn parse_header_line(line: &str) -> Option<(String, String)> {
    let pos = line.find(':')?;
    let bytes = line.as_bytes();
    let mut skip = 1;
    if pos + 1 < bytes.len() {
        while pos + skip < bytes.len() && bytes[pos + skip].is_ascii_whitespace() {
            skip += 1;
        }
        if skip == 1 {
            return None;
        }
    }
    Some((
        line[..pos].to_owned(),
        line.get(pos + skip..).unwrap_or("").to_owned(),
    ))
}

fn parse_u16(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_u64(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    trimmed.parse().ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = bytes {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn split_ascii(s: &str, delim: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(pos) = rest.find(delim) {
        out.push(&rest[..pos]);
        rest = &rest[pos + delim.len_utf8()..];
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// Splits with an optional token cap, so a capped field may contain the delimiter.
fn split_limited(s: &str, delim: char, limit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    let mut count = 1;
    let mut active = delim;
    while let Some(pos) = rest.find(active) {
        count += 1;
        out.push(&rest[..pos]);
        rest = &rest[pos + active.len_utf8()..];
        if limit > 0 && count >= limit {
            active = '\n';
        }
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

fn split_crlf(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find("\r\n") {
        out.push(&rest[..pos]);
        rest = &rest[pos + 2..];
    }
    out.push(rest);
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn find_crlf(input: &[u8], from: usize) -> Option<usize> {
    input
        .get(from..)
        .and_then(|tail| find_subslice(tail, b"\r\n"))
        .map(|pos| from + pos)
}

fn find_header_end(input: &[u8], max_header_bytes: usize) -> Result<Option<usize>, HttpError> {
    let window = &input[..input.len().min(max_header_bytes)];
    if let Some(pos) = find_subslice(window, b"\r\n\r\n") {
        return Ok(Some(pos + 4));
    }
    if input.len() >= max_header_bytes {
        return Err(HttpError::TooLarge);
    }
    Ok(None)
}

/// Escape HTML text and quoted attribute values within an output byte limit.
/// URLs still need separate scheme and destination validation.
pub fn html_escape(input: &str, limit: usize) -> Result<String, HttpError> {
    if input.len() > limit {
        return Err(HttpError::TooLarge);
    }
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        let mut buf = [0; 4];
        let text = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&#39;",
            _ => ch.encode_utf8(&mut buf),
        };
        if text.len() > limit - output.len() {
            return Err(HttpError::TooLarge);
        }
        output.push_str(text);
    }
    Ok(output)
}
