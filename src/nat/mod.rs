//! Linux network-environment helpers: Rust-only UPnP/NAT-PMP mapping lifecycle.
//! No miniupnpc/native dependency; all gateway data is bounded and untrusted.
pub mod natpmp;
pub mod upnp;

use std::fmt;

/// Transport protocol for a port mapping (shared by UPnP and NAT-PMP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortProtocol {
    Tcp,
    Udp,
}
impl PortProtocol {
    pub fn upnp_name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
    pub fn natpmp_opcode(self) -> u8 {
        match self {
            Self::Tcp => 2,
            Self::Udp => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatError {
    Bounded,
    Malformed,
    Unsupported,
    NotPrivateGateway,
    HostMismatch,
    Http(crate::nat::upnp::HttpStatus),
    Soap(u16),
    GatewayUnavailable,
    MappingNotFound,
    UnsupportedGatewayOp,
    Transport,
    NotConfigured,
    InvalidPort,
    InvalidAddress,
    UnsupportedVersion,
    Refused,
    NetworkFailure,
    OutOfResources,
    UnsupportedOpcode,
}
impl fmt::Display for NatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NAT: {self:?}")
    }
}
impl std::error::Error for NatError {}

/// True for RFC1918/ULA/link-local/CGNAT addresses suitable for a local gateway.
/// Loopback, unspecified, multicast, public and IPv4 broadcast are rejected.
pub fn is_private_gateway_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn validate_port(port: u16) -> Result<u16, NatError> {
    if port == 0 {
        Err(NatError::InvalidPort)
    } else {
        Ok(port)
    }
}
