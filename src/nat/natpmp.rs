//! NAT-PMP (RFC 6886) request/response codecs and bounded mapping lifecycle.
//! UDP I/O is injected via [`NatPmpTransport`]; gateway packets are untrusted
//! and bounded. Pure Rust, no native library.
use super::{NatError, PortProtocol, is_private_gateway_ip, validate_port};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const NAT_PMP_PORT: u16 = 5351;
pub const NAT_PMP_VERSION: u8 = 0;
pub const OPCODE_EXTERNAL_ADDRESS: u8 = 0;
pub const OPCODE_MAP_UDP: u8 = 1;
pub const OPCODE_MAP_TCP: u8 = 2;
pub const MAX_LIFETIME_SECS: u32 = 7 * 24 * 3600;
const MAX_PACKET: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAddress {
    pub epoch: u32,
    pub address: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingResponse {
    pub epoch: u32,
    pub internal_port: u16,
    pub external_port: u16,
    pub lifetime_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatPmpResponse {
    External(ExternalAddress),
    Mapping(MappingResponse),
}

fn result_code(code: u16) -> Result<(), NatError> {
    match code {
        0 => Ok(()),
        1 => Err(NatError::UnsupportedVersion),
        2 => Err(NatError::Refused),
        3 => Err(NatError::NetworkFailure),
        4 => Err(NatError::OutOfResources),
        5 => Err(NatError::UnsupportedOpcode),
        _ => Err(NatError::Malformed),
    }
}

/// Encodes an external-address request (2 bytes).
pub fn encode_external_request() -> [u8; 2] {
    [NAT_PMP_VERSION, OPCODE_EXTERNAL_ADDRESS]
}

/// Encodes a mapping request (12 bytes). `external_port == 0` asks the gateway
/// to choose a port; `lifetime_secs == 0` deletes the mapping.
pub fn encode_map_request(
    protocol: PortProtocol,
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
) -> Result<[u8; 12], NatError> {
    validate_port(internal_port)?;
    if lifetime_secs > MAX_LIFETIME_SECS {
        return Err(NatError::Bounded);
    }
    let mut out = [0u8; 12];
    out[0] = NAT_PMP_VERSION;
    out[1] = protocol.natpmp_opcode();
    out[4..6].copy_from_slice(&internal_port.to_be_bytes());
    out[6..8].copy_from_slice(&external_port.to_be_bytes());
    out[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    Ok(out)
}

/// Parses a bounded NAT-PMP response for the given request opcode.
pub fn parse_response(request_opcode: u8, packet: &[u8]) -> Result<NatPmpResponse, NatError> {
    if packet.len() > MAX_PACKET || packet.len() < 8 {
        return Err(NatError::Bounded);
    }
    if packet[0] != NAT_PMP_VERSION {
        return Err(NatError::UnsupportedVersion);
    }
    let expected = request_opcode.checked_add(128).ok_or(NatError::Malformed)?;
    if packet[1] != expected {
        return Err(NatError::Malformed);
    }
    let code = u16::from_be_bytes([packet[2], packet[3]]);
    result_code(code)?;
    let epoch = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    match request_opcode {
        OPCODE_EXTERNAL_ADDRESS => {
            if packet.len() != 12 {
                return Err(NatError::Malformed);
            }
            let address = Ipv4Addr::new(packet[8], packet[9], packet[10], packet[11]);
            if address.is_unspecified() || address.is_broadcast() || address.is_multicast() {
                return Err(NatError::InvalidAddress);
            }
            Ok(NatPmpResponse::External(ExternalAddress { epoch, address }))
        }
        OPCODE_MAP_UDP | OPCODE_MAP_TCP => {
            if packet.len() != 16 {
                return Err(NatError::Malformed);
            }
            let internal_port = u16::from_be_bytes([packet[8], packet[9]]);
            let external_port = u16::from_be_bytes([packet[10], packet[11]]);
            let lifetime_secs =
                u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
            if internal_port == 0 || lifetime_secs > MAX_LIFETIME_SECS {
                return Err(NatError::Malformed);
            }
            Ok(NatPmpResponse::Mapping(MappingResponse {
                epoch,
                internal_port,
                external_port,
                lifetime_secs,
            }))
        }
        _ => Err(NatError::UnsupportedOpcode),
    }
}

/// Pure-Rust UDP transport to the private gateway NAT-PMP port 5351.
pub struct UdpNatPmpTransport {
    timeout: Duration,
}
impl UdpNatPmpTransport {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}
impl NatPmpTransport for UdpNatPmpTransport {
    fn exchange(&mut self, gateway: Ipv4Addr, request: &[u8]) -> Result<Vec<u8>, NatError> {
        if request.is_empty() || request.len() > MAX_PACKET {
            return Err(NatError::Bounded);
        }
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|_| NatError::Transport)?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|_| NatError::Transport)?;
        socket
            .set_write_timeout(Some(self.timeout))
            .map_err(|_| NatError::Transport)?;
        socket
            .connect(SocketAddr::new(IpAddr::V4(gateway), NAT_PMP_PORT))
            .map_err(|_| NatError::Transport)?;
        socket.send(request).map_err(|_| NatError::Transport)?;
        let mut buffer = [0u8; MAX_PACKET + 1];
        let read = socket.recv(&mut buffer).map_err(|_| NatError::Transport)?;
        if read > MAX_PACKET {
            return Err(NatError::Bounded);
        }
        Ok(buffer[..read].to_vec())
    }
}

pub trait NatPmpTransport {
    /// Sends one request to `gateway:5351` and returns one bounded datagram.
    fn exchange(&mut self, gateway: Ipv4Addr, request: &[u8]) -> Result<Vec<u8>, NatError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatPmpMapping {
    pub protocol: PortProtocol,
    pub internal_port: u16,
    pub external_port: u16,
    pub lifetime_secs: u32,
    pub expires_at_ms: u64,
}

/// NAT-PMP client state with epoch-reset handling and lease renewal.
pub struct NatPmpClient {
    gateway: Option<Ipv4Addr>,
    epoch: Option<u32>,
    external_ip: Option<Ipv4Addr>,
    external_changed: bool,
    mappings: BTreeMap<(PortProtocol, u16), NatPmpMapping>,
    max_lifetime_secs: u32,
    last_error: Option<NatError>,
}
impl NatPmpClient {
    pub fn new() -> Self {
        Self {
            gateway: None,
            epoch: None,
            external_ip: None,
            external_changed: false,
            mappings: BTreeMap::new(),
            max_lifetime_secs: 3600,
            last_error: None,
        }
    }
    pub fn with_max_lifetime(max_lifetime_secs: u32) -> Result<Self, NatError> {
        if max_lifetime_secs == 0 || max_lifetime_secs > MAX_LIFETIME_SECS {
            return Err(NatError::Bounded);
        }
        let mut client = Self::new();
        client.max_lifetime_secs = max_lifetime_secs;
        Ok(client)
    }
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }
    pub fn epoch(&self) -> Option<u32> {
        self.epoch
    }
    pub fn external_ip(&self) -> Option<Ipv4Addr> {
        self.external_ip
    }
    pub fn mappings(&self) -> impl Iterator<Item = &NatPmpMapping> {
        self.mappings.values()
    }
    pub fn take_external_changed(&mut self) -> bool {
        std::mem::take(&mut self.external_changed)
    }
    pub fn last_error(&self) -> Option<NatError> {
        self.last_error
    }

    fn apply_epoch(&mut self, epoch: u32) {
        if let Some(previous) = self.epoch
            && previous != epoch
        {
            // Gateway restarted or flushed its mapping table.
            self.mappings.clear();
        }
        self.epoch = Some(epoch);
    }

    fn exchange_once(
        &mut self,
        transport: &mut dyn NatPmpTransport,
        gateway: Ipv4Addr,
        request: &[u8],
    ) -> Result<Vec<u8>, NatError> {
        let response = transport.exchange(gateway, request)?;
        if response.len() > MAX_PACKET {
            return Err(NatError::Bounded);
        }
        Ok(response)
    }

    /// Queries the gateway external IPv4 address and epoch. A changed external
    /// address sets [`Self::take_external_changed`]; an epoch change drops stale
    /// local mappings.
    pub fn discover(
        &mut self,
        transport: &mut dyn NatPmpTransport,
        gateway: Ipv4Addr,
        now_ms: u64,
    ) -> Result<ExternalAddress, NatError> {
        let _ = now_ms;
        if !is_private_gateway_ip(IpAddr::V4(gateway)) {
            return Err(NatError::NotPrivateGateway);
        }
        let request = encode_external_request();
        let response = match self.exchange_once(transport, gateway, &request) {
            Ok(response) => response,
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        };
        let parsed = match parse_response(OPCODE_EXTERNAL_ADDRESS, &response) {
            Ok(NatPmpResponse::External(address)) => address,
            Ok(_) => return Err(NatError::Malformed),
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        };
        if self.external_ip.is_some_and(|old| old != parsed.address) {
            self.external_changed = true;
        }
        self.apply_epoch(parsed.epoch);
        self.external_ip = Some(parsed.address);
        self.gateway = Some(gateway);
        Ok(parsed)
    }

    /// Creates or refreshes a mapping; returns the gateway-assigned external
    /// port (which may differ when `external_port` is zero).
    pub fn add_mapping(
        &mut self,
        transport: &mut dyn NatPmpTransport,
        protocol: PortProtocol,
        internal_port: u16,
        external_port: u16,
        lifetime_secs: u32,
        now_ms: u64,
    ) -> Result<u16, NatError> {
        validate_port(internal_port)?;
        let lifetime_secs = lifetime_secs.clamp(1, self.max_lifetime_secs);
        let gateway = self.gateway.ok_or(NatError::NotConfigured)?;
        if !is_private_gateway_ip(IpAddr::V4(gateway)) {
            return Err(NatError::NotPrivateGateway);
        }
        let request = encode_map_request(protocol, internal_port, external_port, lifetime_secs)?;
        let response = match self.exchange_once(transport, gateway, &request) {
            Ok(response) => response,
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        };
        let parsed = match parse_response(protocol.natpmp_opcode(), &response) {
            Ok(NatPmpResponse::Mapping(mapping)) => mapping,
            Ok(_) => return Err(NatError::Malformed),
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        };
        if parsed.internal_port != internal_port {
            return Err(NatError::Malformed);
        }
        if parsed.lifetime_secs == 0 || parsed.external_port == 0 {
            return Err(NatError::Refused);
        }
        self.apply_epoch(parsed.epoch);
        let key = (protocol, parsed.external_port);
        self.mappings.insert(
            key,
            NatPmpMapping {
                protocol,
                internal_port,
                external_port: parsed.external_port,
                lifetime_secs: parsed.lifetime_secs,
                expires_at_ms: now_ms.saturating_add(u64::from(parsed.lifetime_secs) * 1000),
            },
        );
        Ok(parsed.external_port)
    }

    /// Renews mappings at or past half their lease. Returns renewed count.
    pub fn renew_due(
        &mut self,
        transport: &mut dyn NatPmpTransport,
        now_ms: u64,
    ) -> Result<usize, NatError> {
        let due: Vec<NatPmpMapping> = self
            .mappings
            .values()
            .filter(|mapping| {
                let half = u64::from(mapping.lifetime_secs) * 500;
                now_ms.saturating_add(half) >= mapping.expires_at_ms
            })
            .cloned()
            .collect();
        let mut renewed = 0usize;
        for mapping in due {
            let key = (mapping.protocol, mapping.external_port);
            let previous = self.mappings.remove(&key);
            let result = self.add_mapping(
                transport,
                mapping.protocol,
                mapping.internal_port,
                mapping.external_port,
                mapping.lifetime_secs,
                now_ms,
            );
            match result {
                Ok(_) => renewed += 1,
                Err(error) => {
                    if let Some(previous) = previous {
                        self.mappings.insert(key, previous);
                    }
                    return Err(error);
                }
            }
        }
        Ok(renewed)
    }

    /// Deletes one mapping (lifetime 0).
    pub fn delete_mapping(
        &mut self,
        transport: &mut dyn NatPmpTransport,
        protocol: PortProtocol,
        external_port: u16,
    ) -> Result<(), NatError> {
        validate_port(external_port)?;
        let key = (protocol, external_port);
        let Some(mapping) = self.mappings.get(&key).cloned() else {
            return Ok(());
        };
        let gateway = self.gateway.ok_or(NatError::NotConfigured)?;
        let request = encode_map_request(protocol, mapping.internal_port, external_port, 0)?;
        let response = match self.exchange_once(transport, gateway, &request) {
            Ok(response) => response,
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        };
        let parsed = match parse_response(protocol.natpmp_opcode(), &response) {
            Ok(NatPmpResponse::Mapping(mapping)) => mapping,
            Ok(_) => return Err(NatError::Malformed),
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        };
        if parsed.internal_port != mapping.internal_port {
            return Err(NatError::Malformed);
        }
        self.apply_epoch(parsed.epoch);
        self.mappings.remove(&key);
        Ok(())
    }

    /// Best-effort shutdown cleanup: delete every mapping and clear local state.
    pub fn shutdown(&mut self, transport: &mut dyn NatPmpTransport) -> Result<usize, NatError> {
        let keys: Vec<(PortProtocol, u16)> = self.mappings.keys().copied().collect();
        let mut failures = 0usize;
        let mut first_error = None;
        for (protocol, port) in keys {
            if let Err(error) = self.delete_mapping(transport, protocol, port) {
                failures += 1;
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        self.mappings.clear();
        self.external_ip = None;
        if let Some(error) = first_error {
            self.last_error = Some(error);
            Err(error)
        } else {
            Ok(failures)
        }
    }
}
impl Default for NatPmpClient {
    fn default() -> Self {
        Self::new()
    }
}
