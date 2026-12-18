//! Bounded SOCKS5 UDP ASSOCIATE wire helpers for SSU2 outbound proxy mode.
//! No sockets or asynchronous state; callers drive the greeting/associate
//! handshake and transport UDP datagrams over an explicit proxy association.
use std::{fmt, net::SocketAddr};

pub const VERSION: u8 = 5;
pub const COMMAND_UDP_ASSOCIATE: u8 = 3;
pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 3;
pub const ATYP_IPV6: u8 = 4;
pub const MAX_CONTROL_REPLY: usize = 262;
pub const MAX_UDP_OVERHEAD: usize = 22;

pub const GREETING: [u8; 3] = [VERSION, 1, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Version,
    Method,
    Reply,
    Reserved,
    Fragmented,
    Address,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "proxy message is too short",
            Self::Version => "unsupported SOCKS version",
            Self::Method => "no acceptable SOCKS authentication method",
            Self::Reply => "SOCKS reply did not succeed",
            Self::Reserved => "invalid SOCKS reserved field",
            Self::Fragmented => "fragmented SOCKS UDP datagrams are unsupported",
            Self::Address => "invalid SOCKS address",
        })
    }
}

impl std::error::Error for Error {}

/// Parse a no-authentication SOCKS5 greeting reply. Returns the consumed byte
/// count once complete.
pub fn parse_greeting_reply(input: &[u8]) -> Result<Option<usize>, Error> {
    if input.len() < 2 {
        return Ok(None);
    }
    if input[0] != VERSION {
        return Err(Error::Version);
    }
    if input[1] != 0 {
        return Err(Error::Method);
    }
    Ok(Some(2))
}

/// Build a UDP ASSOCIATE request with an unspecified client endpoint so the
/// proxy learns the client UDP source from its first relayed datagram.
pub fn associate_request() -> [u8; 10] {
    [
        VERSION,
        COMMAND_UDP_ASSOCIATE,
        0,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssociateAddress {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// Parse a SOCKS5 UDP ASSOCIATE reply incrementally. Returns the consumed byte
/// count and bound relay address/domain once complete.
pub fn parse_associate_reply(input: &[u8]) -> Result<Option<(usize, AssociateAddress)>, Error> {
    if input.len() < 4 {
        return Ok(None);
    }
    if input[0] != VERSION {
        return Err(Error::Version);
    }
    if input[1] != 0 {
        return Err(Error::Reply);
    }
    if input[2] != 0 {
        return Err(Error::Reserved);
    }
    match input[3] {
        ATYP_IPV4 => {
            if input.len() < 10 {
                return Ok(None);
            }
            let ip = [input[4], input[5], input[6], input[7]];
            let port = u16::from_be_bytes([input[8], input[9]]);
            Ok(Some((
                10,
                AssociateAddress::Ip(SocketAddr::from((ip, port))),
            )))
        }
        ATYP_IPV6 => {
            if input.len() < 22 {
                return Ok(None);
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&input[4..20]);
            let port = u16::from_be_bytes([input[20], input[21]]);
            Ok(Some((
                22,
                AssociateAddress::Ip(SocketAddr::from((ip, port))),
            )))
        }
        ATYP_DOMAIN => {
            if input.len() < 5 {
                return Ok(None);
            }
            let len = usize::from(input[4]);
            if len == 0 {
                return Err(Error::Address);
            }
            let end = 5usize.checked_add(len).ok_or(Error::Length)?;
            if input.len() < end + 2 {
                return Ok(None);
            }
            if input[5..end]
                .iter()
                .any(|byte| byte.is_ascii_control() || *byte == b' ' || !byte.is_ascii())
            {
                return Err(Error::Address);
            }
            let host = String::from_utf8(input[5..end].to_vec()).map_err(|_| Error::Address)?;
            let port = u16::from_be_bytes([input[end], input[end + 1]]);
            if port == 0 {
                return Err(Error::Address);
            }
            Ok(Some((end + 2, AssociateAddress::Domain(host, port))))
        }
        _ => Err(Error::Address),
    }
}

/// Wrap an SSU2 datagram in a SOCKS5 UDP request header addressed to `target`.
pub fn encapsulate(packet: &[u8], target: SocketAddr) -> Result<Vec<u8>, Error> {
    if packet.is_empty() {
        return Err(Error::Length);
    }
    let port = target.port().to_be_bytes();
    let header_len: usize = match target.ip() {
        std::net::IpAddr::V4(_) => 10,
        std::net::IpAddr::V6(_) => 22,
    };
    let capacity = header_len.checked_add(packet.len()).ok_or(Error::Length)?;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&[0, 0, 0]);
    match target.ip() {
        std::net::IpAddr::V4(ip) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&port);
    out.extend_from_slice(packet);
    Ok(out)
}

/// Strip and validate a SOCKS5 UDP reply header, returning the originating
/// peer endpoint and the inner SSU2 datagram. Fragmented or malformed packets
/// are rejected.
pub fn decapsulate(packet: &[u8]) -> Result<(SocketAddr, &[u8]), Error> {
    if packet.len() < 4 {
        return Err(Error::Length);
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(Error::Reserved);
    }
    if packet[2] != 0 {
        return Err(Error::Fragmented);
    }
    let (address_len, port_offset) = match packet[3] {
        ATYP_IPV4 => (10, 8),
        ATYP_IPV6 => (22, 20),
        _ => return Err(Error::Address),
    };
    if packet.len() <= address_len {
        return Err(Error::Length);
    }
    let port = u16::from_be_bytes([packet[port_offset], packet[port_offset + 1]]);
    if port == 0 {
        return Err(Error::Address);
    }
    let source = match packet[3] {
        ATYP_IPV4 => SocketAddr::from(([packet[4], packet[5], packet[6], packet[7]], port)),
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&packet[4..20]);
            SocketAddr::from((ip, port))
        }
        _ => unreachable!(),
    };
    Ok((source, &packet[address_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn greeting_and_associate_replies_parse_incrementally() {
        assert_eq!(parse_greeting_reply(&[]).unwrap(), None);
        assert_eq!(parse_greeting_reply(&[5]).unwrap(), None);
        assert_eq!(parse_greeting_reply(&[5, 0]).unwrap(), Some(2));
        assert_eq!(parse_greeting_reply(&[4, 0]), Err(Error::Version));
        assert_eq!(parse_greeting_reply(&[5, 2]), Err(Error::Method));
        assert_eq!(associate_request(), [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);

        let v4 = [5, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34];
        assert_eq!(parse_associate_reply(&v4[..3]).unwrap(), None);
        assert_eq!(
            parse_associate_reply(&v4).unwrap().unwrap().1,
            AssociateAddress::Ip("127.0.0.1:4660".parse().unwrap())
        );
        let mut v6 = vec![5, 0, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&[0, 80]);
        assert_eq!(
            parse_associate_reply(&v6).unwrap().unwrap().1,
            AssociateAddress::Ip("[::1]:80".parse().unwrap())
        );
        let domain = [
            5, 0, 0, 3, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0, 80,
        ];
        assert_eq!(
            parse_associate_reply(&domain).unwrap().unwrap().1,
            AssociateAddress::Domain("localhost".to_owned(), 80)
        );
        assert_eq!(parse_associate_reply(&domain[..12]).unwrap(), None);
        assert_eq!(
            parse_associate_reply(&[4, 0, 0, 1, 1, 2, 3, 4, 0, 80]),
            Err(Error::Version)
        );
        assert_eq!(
            parse_associate_reply(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80]),
            Err(Error::Reply)
        );
        assert_eq!(
            parse_associate_reply(&[5, 0, 1, 1, 1, 2, 3, 4, 0, 80]),
            Err(Error::Reserved)
        );
        assert_eq!(parse_associate_reply(&[5, 0, 0, 9]), Err(Error::Address));
        assert_eq!(
            parse_associate_reply(&[5, 0, 0, 3, 0, 0, 80]),
            Err(Error::Address)
        );
        assert_eq!(
            parse_associate_reply(&[5, 0, 0, 3, 1, b'\n', 0, 80]),
            Err(Error::Address)
        );
    }

    #[test]
    fn udp_encapsulation_and_decapsulation_boundaries() {
        let target4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 8), 1468));
        let wrapped = encapsulate(b"payload", target4).unwrap();
        assert_eq!(&wrapped[..10], &[0, 0, 0, 1, 192, 0, 2, 8, 0x05, 0xbc]);
        assert_eq!(&wrapped[10..], b"payload");
        assert_eq!(
            decapsulate(&wrapped).unwrap(),
            (target4, b"payload".as_slice())
        );

        let target6: SocketAddr = "[2001:db8::8]:1468".parse().unwrap();
        let wrapped = encapsulate(b"v6", target6).unwrap();
        assert_eq!(wrapped[3], ATYP_IPV6);
        assert_eq!(wrapped.len(), 22 + 2);
        assert_eq!(decapsulate(&wrapped).unwrap(), (target6, b"v6".as_slice()));

        assert_eq!(encapsulate(&[], target4), Err(Error::Length));
        assert_eq!(decapsulate(&[]), Err(Error::Length));
        assert_eq!(decapsulate(&[0, 0, 0]), Err(Error::Length));
        assert_eq!(
            decapsulate(&[1, 0, 0, 1, 1, 2, 3, 4, 0, 80, 1]),
            Err(Error::Reserved)
        );
        assert_eq!(
            decapsulate(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80, 1]),
            Err(Error::Fragmented)
        );
        assert_eq!(
            decapsulate(&[0, 0, 0, 3, 1, b'a', 0, 80, 1]),
            Err(Error::Address)
        );
        assert_eq!(
            decapsulate(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 80]),
            Err(Error::Length)
        );
        assert_eq!(
            decapsulate(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 0, 1]),
            Err(Error::Address)
        );
        let mut truncated_v6 = [0u8; 21];
        truncated_v6[3] = ATYP_IPV6;
        assert_eq!(decapsulate(&truncated_v6), Err(Error::Length));
    }
}
