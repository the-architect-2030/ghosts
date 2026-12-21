//! Bounded HTTP tracker announce transport helpers for I2P trackers: request
//! construction from i2pd-style announce URLs and incremental HTTP response
//! parsing (Content-Length, chunked, close-delimited) into `TrackerResponse`.
use crate::torrent::{
    Error, TrackerRequest, TrackerResponse, build_tracker_url, parse_tracker_response,
};
use ghosts_i2p_core::http::{BodyFraming, HttpError, HttpLimits, Response, merge_chunked};

pub const MAX_TRACKER_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_TRACKER_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_TRACKER_REQUEST_BYTES: usize = 8 * 1024;
pub const DEFAULT_TRACKER_HTTP_PORT: u16 = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerHttpRequest {
    pub host: String,
    pub host_header: String,
    pub port: u16,
    pub target: String,
    pub raw: Vec<u8>,
}

fn tracker_limits() -> HttpLimits {
    HttpLimits {
        max_header_bytes: MAX_TRACKER_HEADER_BYTES,
        max_headers: 64,
        max_chunk: MAX_TRACKER_RESPONSE_BYTES,
        max_body: MAX_TRACKER_RESPONSE_BYTES,
    }
}

fn parse_authority(authority: &str) -> Result<(String, String, u16), Error> {
    if authority.is_empty()
        || authority.len() > 512
        || !authority.is_ascii()
        || authority.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(Error::Tracker);
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return Err(Error::Tracker);
    }
    let (host, port) = if let Some(inner) = host_port.strip_prefix('[') {
        let Some((host, remainder)) = inner.split_once(']') else {
            return Err(Error::Tracker);
        };
        let port = if remainder.is_empty() {
            DEFAULT_TRACKER_HTTP_PORT
        } else if let Some(port) = remainder.strip_prefix(':') {
            port.parse::<u16>().map_err(|_| Error::Tracker)?
        } else {
            return Err(Error::Tracker);
        };
        (host, port)
    } else if let Some((host, port)) = host_port.split_once(':') {
        if host.contains(':') || port.contains(':') {
            return Err(Error::Tracker);
        }
        let port = port.parse::<u16>().map_err(|_| Error::Tracker)?;
        (host, port)
    } else {
        (host_port, DEFAULT_TRACKER_HTTP_PORT)
    };
    if host.is_empty()
        || host.len() > 255
        || port == 0
        || !host
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
    {
        return Err(Error::Tracker);
    }
    Ok((host.to_owned(), host_port.to_owned(), port))
}

/// Build a complete HTTP/1.1 tracker announce request for an `http://` I2P
/// tracker URL. UDP/HTTPS tracker protocols are rejected here (UDP trackers
/// use the separate datagram codec).
pub fn build_tracker_http_request(
    base: &str,
    request: &TrackerRequest<'_>,
) -> Result<TrackerHttpRequest, Error> {
    let announce_url = build_tracker_url(base, request)?;
    let rest = announce_url.strip_prefix("http://").ok_or(Error::Tracker)?;
    let without_fragment = rest.split('#').next().unwrap_or("");
    let authority_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = &without_fragment[..authority_end];
    let (host, host_header, port) = parse_authority(authority)?;
    let remainder = &without_fragment[authority_end..];
    let target = if remainder.is_empty() {
        "/".to_owned()
    } else if remainder.starts_with('?') {
        format!("/{remainder}")
    } else if remainder.starts_with('/') {
        remainder.to_owned()
    } else {
        return Err(Error::Tracker);
    };
    let text = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ghosts-i2p-torrents\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    if text.len() > MAX_TRACKER_REQUEST_BYTES {
        return Err(Error::Limit);
    }
    Ok(TrackerHttpRequest {
        host,
        host_header,
        port,
        target,
        raw: text.into_bytes(),
    })
}

/// Parse an incremental tracker HTTP response buffer. Returns `Ok(None)` when
/// headers or body are incomplete and `closed` is false; finalization on close
/// rejects truncated bodies. Supports Content-Length, chunked and
/// close-delimited bodies up to 1 MiB.
pub fn parse_tracker_http_response(
    input: &[u8],
    closed: bool,
) -> Result<Option<TrackerResponse>, Error> {
    if input.len() > MAX_TRACKER_RESPONSE_BYTES + MAX_TRACKER_HEADER_BYTES {
        return Err(Error::Limit);
    }
    let limits = tracker_limits();
    let parsed = Response::parse(input, &limits).map_err(|error| match error {
        HttpError::TooLarge => Error::Limit,
        _ => Error::Tracker,
    })?;
    let Some((response, header_len)) = parsed else {
        return Ok(None);
    };
    if !(200..=299).contains(&response.code) {
        return Err(Error::Tracker);
    }
    let body = &input[header_len..];
    let payload = match response.framing().map_err(|_| Error::Tracker)? {
        BodyFraming::Length(length) => {
            let length = usize::try_from(length).map_err(|_| Error::Limit)?;
            if length > MAX_TRACKER_RESPONSE_BYTES {
                return Err(Error::Limit);
            }
            if body.len() < length {
                return if closed {
                    Err(Error::Tracker)
                } else {
                    Ok(None)
                };
            }
            &body[..length]
        }
        BodyFraming::Chunked => match merge_chunked(body, &limits) {
            Ok(merged) => {
                if merged.len() > MAX_TRACKER_RESPONSE_BYTES {
                    return Err(Error::Limit);
                }
                // owned path below
                return parse_tracker_response(&merged).map(Some);
            }
            Err(HttpError::Incomplete) => {
                return if closed {
                    Err(Error::Tracker)
                } else {
                    Ok(None)
                };
            }
            Err(HttpError::TooLarge) => return Err(Error::Limit),
            Err(_) => return Err(Error::Tracker),
        },
        BodyFraming::None => {
            if !closed {
                return Ok(None);
            }
            if body.len() > MAX_TRACKER_RESPONSE_BYTES {
                return Err(Error::Limit);
            }
            body
        }
    };
    if payload.len() > MAX_TRACKER_RESPONSE_BYTES {
        return Err(Error::Limit);
    }
    parse_tracker_response(payload).map(Some)
}
