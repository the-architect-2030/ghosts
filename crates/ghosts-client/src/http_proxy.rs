//! Bounded HTTP proxy request policy: I2P-only targets, header sanitization,
//! ambiguity rejection and safe error pages. No sockets or outproxy.
use ghosts_core::http::{HttpError, HttpLimits, Request, html_escape, status_text};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Http(HttpError),
    Incomplete,
    MissingHost,
    DuplicateHost,
    NonI2pTarget,
    AmbiguousBody,
    UnsupportedMethod,
    CredentialInUrl,
    InvalidHost,
    TooLarge,
}
impl From<HttpError> for Error {
    fn from(e: HttpError) -> Self {
        Self::Http(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP proxy: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRequest {
    pub method: String,
    pub host: String,
    pub port: u16,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub connect: bool,
    pub i2p: bool,
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), Error> {
    if authority.is_empty() || authority.len() > 255 || authority.contains('@') {
        return Err(Error::InvalidHost);
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(Error::InvalidHost)?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| Error::InvalidHost)?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(Error::InvalidHost);
        };
        (host.to_owned(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') || port.is_empty() {
            return Err(Error::InvalidHost);
        }
        (
            host.to_owned(),
            port.parse::<u16>().map_err(|_| Error::InvalidHost)?,
        )
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(Error::InvalidHost);
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn is_i2p_host(host: &str) -> bool {
    host.ends_with(".i2p")
        && host.len() <= 255
        && !host.starts_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "proxy-authorization"
            | "proxy-connection"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

/// Parse one complete request header block. Incomplete input returns
/// `Ok(None)`; malformed/ambiguous/non-I2P requests return explicit errors.
pub fn parse_proxy_request(
    input: &[u8],
    limits: &HttpLimits,
) -> Result<Option<ProxyRequest>, Error> {
    parse_proxy_request_with_policy(input, limits, false)
}

/// Parse one request while optionally allowing non-I2P targets for a configured
/// upstream HTTP outproxy.
pub fn parse_proxy_request_with_policy(
    input: &[u8],
    limits: &HttpLimits,
    allow_clearnet: bool,
) -> Result<Option<ProxyRequest>, Error> {
    let Some((request, _)) = Request::parse(input, limits)? else {
        return Ok(None);
    };
    let connect = request.method == "CONNECT";
    if request.headers.count("host") > 1 {
        return Err(Error::DuplicateHost);
    }
    if request.headers.count("transfer-encoding") > 0 && request.headers.count("content-length") > 0
    {
        return Err(Error::AmbiguousBody);
    }
    if request.headers.count("transfer-encoding") > 0 {
        return Err(Error::Http(HttpError::UnsupportedTransferEncoding));
    }
    let (host, port, target) = if connect {
        let (host, port) = parse_authority(&request.uri, 443)?;
        (host, port, String::new())
    } else if !request.url.schema.is_empty() {
        if request.url.schema != "http" {
            return Err(Error::NonI2pTarget);
        }
        if !request.url.user.is_empty() || !request.url.pass.is_empty() {
            return Err(Error::CredentialInUrl);
        }
        let port = if request.url.port == 0 {
            80
        } else {
            request.url.port
        };
        (
            request.url.host.to_ascii_lowercase(),
            port,
            request.url.to_request_target(),
        )
    } else {
        let host_header = request.header("host").ok_or(Error::MissingHost)?;
        let (host, port) = parse_authority(host_header, 80)?;
        (host, port, request.uri.clone())
    };
    let i2p = is_i2p_host(&host);
    if !i2p && !allow_clearnet {
        return Err(Error::NonI2pTarget);
    }
    if !i2p
        && (host.is_empty()
            || host.len() > 253
            || host.bytes().any(|byte| {
                !(byte.is_ascii_alphanumeric()
                    || byte == b'.'
                    || byte == b'-'
                    || byte == b':'
                    || byte == b'['
                    || byte == b']')
            }))
    {
        return Err(Error::InvalidHost);
    }
    let mut headers = Vec::new();
    for (name, value) in request.headers.iter() {
        if hop_by_hop(name) || name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        if value.len() > limits.max_header_bytes || name.len() > 128 {
            return Err(Error::TooLarge);
        }
        headers.push((name.clone(), value.clone()));
    }
    Ok(Some(ProxyRequest {
        method: request.method,
        host,
        port,
        target,
        headers,
        connect,
        i2p,
    }))
}

/// Bounded HTML error response with escaped detail text.
pub fn error_response(code: u16, detail: &str) -> Vec<u8> {
    let status = status_text(code);
    let escaped = html_escape(detail, 1024).unwrap_or_default();
    let body = format!(
        "<!doctype html><html><head><title>{code} {status}</title></head><body><h1>{code} {status}</h1><p>{escaped}</p></body></html>"
    );
    let head = format!(
        "HTTP/1.1 {code} {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}
