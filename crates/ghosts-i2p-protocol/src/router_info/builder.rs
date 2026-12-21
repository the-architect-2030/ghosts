//! Deterministic offline RouterInfo construction. No transport is live, so
//! the production-facing builder cannot claim reachability or publish endpoints.
use super::{MAX_RECORD_LEN, Options};
use crate::identity::{KeyRole, PrivateKeys};
use ghosts_i2p_core::time::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    WrongRole,
    ReservedProperty,
    InvalidString,
    InvalidAddress,
    Oversized,
}
impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RouterInfo builder: {self:?}")
    }
}
impl std::error::Error for BuildError {}

/// One address entry supplied to [`build_router_info`]. The caller supplies
/// only options for transports implemented and validated by this codebase.
pub struct BuildAddress<'a> {
    pub cost: u8,
    pub expires: Timestamp,
    pub transport: &'a str,
    pub options: Options<'a>,
}
impl BuildAddress<'_> {
    /// True for a direct address carrying both `host` and `port`. Unpublished
    /// transport stubs carry only caps/static key (and SSU2 intro key), so they
    /// advertise transport support without claiming reachability.
    pub fn has_published_endpoint(&self) -> bool {
        self.options.contains_key("host") && self.options.contains_key("port")
    }
}

/// Sign an unreachable, zero-address record. Options are sorted by key and
/// length-prefixed by byte count. There is deliberately no publish operation.
pub fn build_unpublished(
    keys: &PrivateKeys,
    published: Timestamp,
    network: u8,
    properties: &Options<'_>,
) -> Result<Vec<u8>, BuildError> {
    build_router_info(keys, published, network, properties, &[])
}

fn extend_mapping(
    out: &mut Vec<u8>,
    properties: &Options<'_>,
    reserved: &[(&str, &str)],
) -> Result<(), BuildError> {
    if properties.len() + reserved.len() > MAX_RECORD_LEN / 5 {
        return Err(BuildError::Oversized);
    }
    let offset = out.len();
    out.extend_from_slice(&[0, 0]);
    let start = out.len();
    let mut write = |key: &str, value: &str| -> Result<(), BuildError> {
        if key.is_empty() || key.len() > 255 || value.len() > 255 {
            return Err(BuildError::InvalidString);
        }
        if out.len() + 4 + key.len() + value.len() > MAX_RECORD_LEN {
            return Err(BuildError::Oversized);
        }
        out.push(key.len() as u8);
        out.extend_from_slice(key.as_bytes());
        out.push(b'=');
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
        out.push(b';');
        Ok(())
    };
    let mut entries: Vec<(&str, &str)> = properties
        .iter()
        .map(|(k, v)| (*k, *v))
        .chain(reserved.iter().copied())
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(b.1)));
    let mut last = None;
    for (key, value) in entries {
        if last == Some(key) {
            return Err(BuildError::ReservedProperty);
        }
        last = Some(key);
        write(key, value)?;
    }
    let len = out.len() - start;
    let len = u16::try_from(len).map_err(|_| BuildError::Oversized)?;
    out[offset..offset + 2].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// Sign a record with explicit address entries. Address options are sorted,
/// length-prefixed and validated by parsing the result and checking every
/// address at the publication time. There is deliberately no network publish.
pub fn build_router_info(
    keys: &PrivateKeys,
    published: Timestamp,
    network: u8,
    properties: &Options<'_>,
    addresses: &[BuildAddress<'_>],
) -> Result<Vec<u8>, BuildError> {
    build_router_info_with_reserved_policy(keys, published, network, properties, addresses, true)
}

/// Sign a record while applying the configured reserved-address policy during
/// validation. `check_reserved=false` permits private/loopback endpoints for
/// controlled local networks while still rejecting unspecified/broadcast/
/// multicast addresses.
pub fn build_router_info_with_reserved_policy(
    keys: &PrivateKeys,
    published: Timestamp,
    network: u8,
    properties: &Options<'_>,
    addresses: &[BuildAddress<'_>],
    check_reserved: bool,
) -> Result<Vec<u8>, BuildError> {
    // Match i2pd LocalRouterInfo: an addressless or unpublished-only record is
    // unreachable (`U`), while a record with a direct host/port address
    // advertises reachability (`R`) instead of marking every address ignored.
    let caps = if addresses.iter().any(BuildAddress::has_published_endpoint) {
        "R"
    } else {
        "U"
    };
    build_router_info_with_caps(
        keys,
        published,
        network,
        properties,
        addresses,
        check_reserved,
        caps,
    )
}

/// Sign a record with explicit router capabilities (for example `Rf` for a
/// reachable floodfill). `caps` stays a reserved property and is validated as
/// a short ASCII alphanumeric string.
pub fn build_router_info_with_caps(
    keys: &PrivateKeys,
    published: Timestamp,
    network: u8,
    properties: &Options<'_>,
    addresses: &[BuildAddress<'_>],
    check_reserved: bool,
    caps: &str,
) -> Result<Vec<u8>, BuildError> {
    if keys.role() != KeyRole::Router {
        return Err(BuildError::WrongRole);
    }
    if properties.contains_key("caps") || properties.contains_key("netId") {
        return Err(BuildError::ReservedProperty);
    }
    if caps.is_empty() || caps.len() > 16 || caps.bytes().any(|byte| !byte.is_ascii_alphanumeric())
    {
        return Err(BuildError::InvalidString);
    }
    if addresses.len() > 255 {
        return Err(BuildError::Oversized);
    }
    let mut out = keys.identity().to_bytes();
    out.extend_from_slice(&published.millis().to_be_bytes());
    out.push(addresses.len() as u8);
    for address in addresses {
        if address.transport.is_empty() || address.transport.len() > 255 {
            return Err(BuildError::InvalidString);
        }
        out.push(address.cost);
        out.extend_from_slice(&address.expires.millis().to_be_bytes());
        out.push(address.transport.len() as u8);
        out.extend_from_slice(address.transport.as_bytes());
        extend_mapping(&mut out, &address.options, &[])?;
    }
    out.push(0); // peers
    let network = network.to_string();
    extend_mapping(&mut out, properties, &[("caps", caps), ("netId", &network)])?;
    out.extend_from_slice(&keys.sign(&out));
    let parsed = super::RouterInfo::parse(&out).map_err(|_| BuildError::InvalidString)?;
    for address in parsed.addresses() {
        address
            .check_with_reserved_policy(published, check_reserved)
            .map_err(|_| BuildError::InvalidAddress)?;
    }
    Ok(out)
}
