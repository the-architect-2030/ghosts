//! Bounded SOCKS4a/SOCKS5 request codecs and I2P-only destination policy.
//! No sockets, DNS or clearnet fallback.
pub const MAX_MESSAGE: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    Version,
    Auth,
    Command,
    Address,
    Policy,
    Malformed,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SOCKS: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    pub port: u16,
    pub socks4: bool,
}

/// Parse a SOCKS5 method greeting and return the 2-byte method selection.
pub fn greeting(input: &[u8]) -> Result<Option<[u8; 2]>, Error> {
    if input.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    if input.is_empty() {
        return Ok(None);
    }
    if input[0] != 5 {
        return Err(Error::Version);
    }
    if input.len() < 2 {
        return Ok(None);
    }
    let n = usize::from(input[1]);
    if n == 0 {
        return Err(Error::Auth);
    }
    if input.len() < 2 + n {
        return Ok(None);
    }
    if input[2..2 + n].contains(&0) {
        Ok(Some([5, 0]))
    } else {
        Ok(Some([5, 0xff]))
    }
}

fn socks5_address(input: &[u8]) -> Result<(String, usize), Error> {
    let (kind, left) = input.split_first().ok_or(Error::Malformed)?;
    match *kind {
        1 => {
            let bytes = left.get(..4).ok_or(Error::Malformed)?;
            Ok((
                format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
                5,
            ))
        }
        3 => {
            let len = usize::from(*left.first().ok_or(Error::Malformed)?);
            if len == 0 || len > 255 {
                return Err(Error::Address);
            }
            let name = left.get(1..1 + len).ok_or(Error::Malformed)?;
            let name = std::str::from_utf8(name).map_err(|_| Error::Address)?;
            Ok((name.to_owned(), 2 + len))
        }
        4 => {
            let bytes = left.get(..16).ok_or(Error::Malformed)?;
            let mut parts = Vec::new();
            for chunk in bytes.chunks(2) {
                parts.push(format!("{:x}", u16::from_be_bytes([chunk[0], chunk[1]])));
            }
            Ok((parts.join(":"), 17))
        }
        _ => Err(Error::Address),
    }
}

/// Parse one SOCKS5 CONNECT request. BIND/UDP ASSOCIATE are explicit errors.
pub fn parse_v5_request(input: &[u8]) -> Result<Option<Request>, Error> {
    if input.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    if input.len() < 4 {
        return Ok(None);
    }
    if input[0] != 5 {
        return Err(Error::Version);
    }
    if input[1] != 1 {
        return Err(Error::Command);
    }
    if input[2] != 0 {
        return Err(Error::Malformed);
    }
    if input.len() < 7 {
        return Ok(None);
    }
    let (host, used) = socks5_address(&input[3..])?;
    if input.len() < 3 + used + 2 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([input[3 + used], input[4 + used]]);
    if port == 0 {
        return Err(Error::Address);
    }
    Ok(Some(Request {
        host,
        port,
        socks4: false,
    }))
}

/// Parse one SOCKS4/4a CONNECT request (4a introduced when IP is 0.0.0.x).
pub fn parse_v4_request(input: &[u8]) -> Result<Option<Request>, Error> {
    if input.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    if input.len() < 8 {
        return Ok(None);
    }
    if input[0] != 4 {
        return Err(Error::Version);
    }
    if input[1] != 1 {
        return Err(Error::Command);
    }
    let port = u16::from_be_bytes([input[2], input[3]]);
    if port == 0 {
        return Err(Error::Address);
    }
    let Some(user_end) = input[8..].iter().position(|b| *b == 0) else {
        return Ok(None);
    };
    let after_user = 8 + user_end + 1;
    let ip = &input[4..8];
    let host = if ip[..3] == [0, 0, 0] && ip[3] != 0 {
        let Some(host_end) = input[after_user..].iter().position(|b| *b == 0) else {
            return Ok(None);
        };
        let bytes = &input[after_user..after_user + host_end];
        if bytes.is_empty() {
            return Err(Error::Address);
        }
        std::str::from_utf8(bytes)
            .map_err(|_| Error::Address)?
            .to_owned()
    } else {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    };
    Ok(Some(Request {
        host,
        port,
        socks4: true,
    }))
}

/// I2P-only default: allow `.i2p` hosts and reject raw clearnet IPs/domains.
/// No DNS resolution is ever attempted for rejected targets.
pub fn require_i2p_host(request: &Request) -> Result<String, Error> {
    let host = request.host.to_ascii_lowercase();
    if host.len() > 255
        || host.is_empty()
        || !host.ends_with(".i2p")
        || host
            .bytes()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'))
    {
        return Err(Error::Policy);
    }
    Ok(host)
}

pub fn socks5_reply(code: u8) -> Vec<u8> {
    vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Map a bounded request parse/policy error to a SOCKS5 REP status.
pub fn socks5_error_code(error: Error) -> u8 {
    match error {
        Error::Policy => 0x02,
        Error::Command => 0x07,
        Error::Address => 0x08,
        Error::Auth | Error::TooLarge | Error::Version | Error::Malformed => 0x01,
    }
}

pub fn socks5_error_reply(error: Error) -> Vec<u8> {
    socks5_reply(socks5_error_code(error))
}

pub fn socks4_reply(granted: bool) -> Vec<u8> {
    vec![0, if granted { 90 } else { 91 }, 0, 0, 0, 0, 0, 0]
}
