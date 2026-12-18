use super::{
    ConfigError, DestinationOptions, Document, OptionStatus, ParseLimits, boolean, number,
};
use crate::encoding::{Limits, base64_decode};
use crate::wire::DestinationHash;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// A supported alias produces a visible warning rather than a silent rename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigWarning {
    DeprecatedWhitelist,
}

/// Empty ACLs are explicitly unrestricted, not an ambiguous empty deny-list.
#[derive(Clone, PartialEq, Eq)]
pub enum AccessPolicy {
    Unrestricted,
    AllowList(Vec<DestinationHash>),
}
impl fmt::Debug for AccessPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrestricted => f.write_str("Unrestricted"),
            Self::AllowList(entries) => f
                .debug_struct("AllowList")
                .field("entries", &entries.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Offline TCP forwarding schema. No field causes key loading or networking.
/// Debug omits names, paths, destinations, hosts and ACL identities.
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    pub name: String,
    pub server: bool,
    pub endpoint: String,
    pub port: u16,
    pub keys: String,
    pub address: IpAddr,
    pub destination_port: u16,
    pub inbound_port: u16,
    pub connect_timeout_seconds: u32,
    pub keepalive_seconds: u32,
    pub close_idle_ms: u64,
    pub new_destination_on_resume: bool,
    pub destination_options: DestinationOptions,
    pub access: AccessPolicy,
    pub warnings: Vec<ConfigWarning>,
}
impl fmt::Debug for TunnelSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TunnelSpec { values: <redacted> }")
    }
}
impl TunnelSpec {
    /// Fail closed when parsed destination policy is not active in live pools.
    pub fn require_runtime_support(&self) -> Result<(), ConfigError> {
        self.destination_options.require_runtime_support()
    }
}

pub(super) fn conflicts(left: &TunnelSpec, right: &TunnelSpec) -> bool {
    if left.server && right.server {
        left.keys == right.keys && left.inbound_port == right.inbound_port
    } else {
        !left.server
            && !right.server
            && left.port == right.port
            && (left.address == right.address
                || left.address.is_unspecified()
                || right.address.is_unspecified())
    }
}

fn access_policy(value: &str) -> Result<AccessPolicy, ConfigError> {
    if value.is_empty() {
        return Ok(AccessPolicy::Unrestricted);
    }
    let mut entries = Vec::new();
    for item in value.split(',') {
        if entries.len() == 64 {
            return Err(ConfigError::Limit);
        }
        let mut bytes = [0; 32];
        let size = base64_decode(
            item.trim().as_bytes(),
            &mut bytes,
            Limits {
                input: 44,
                output: 32,
            },
        )
        .map_err(|_| ConfigError::InvalidValue)?;
        if size != 32 {
            return Err(ConfigError::InvalidValue);
        }
        let hash = DestinationHash::from_bytes(bytes);
        if entries.contains(&hash) {
            return Err(ConfigError::InvalidValue);
        }
        entries.push(hash);
    }
    Ok(AccessPolicy::AllowList(entries))
}

/// Strict client/server schema with typed destination options. Unsupported
/// protocols/crypto/security knobs fail closed; no prefix wildcard acceptance.
pub fn parse_tunnels(text: &str, limits: ParseLimits) -> Result<Vec<TunnelSpec>, ConfigError> {
    let document = Document::parse(text, limits)?;
    if document
        .sections
        .get("")
        .is_some_and(|entries| !entries.is_empty())
    {
        return Err(ConfigError::InvalidValue);
    }
    let mut result: Vec<TunnelSpec> = Vec::new();
    for (name, entries) in document
        .sections
        .into_iter()
        .filter(|(name, _)| !name.is_empty())
    {
        let get = |key| {
            entries
                .get(key)
                .filter(|value| !value.is_empty())
                .ok_or(ConfigError::InvalidValue)
        };
        let server = match get("type")?.as_str() {
            "client" => false,
            "server" => true,
            _ => return Err(ConfigError::UnsupportedOption),
        };
        if entries.contains_key(if server { "destination" } else { "host" }) {
            return Err(ConfigError::InvalidValue);
        }
        let endpoint = get(if server { "host" } else { "destination" })?.clone();
        if endpoint.chars().any(char::is_whitespace) {
            return Err(ConfigError::InvalidValue);
        }
        let port: u16 = number(get("port")?)?;
        if port == 0 {
            return Err(ConfigError::InvalidValue);
        }
        let keys = if server {
            get("keys")?.clone()
        } else {
            entries
                .get("keys")
                .cloned()
                .unwrap_or_else(|| "transient".to_owned())
        };
        if keys.is_empty() {
            return Err(ConfigError::InvalidValue);
        }
        let mut spec = TunnelSpec {
            name,
            server,
            endpoint,
            port,
            keys,
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            destination_port: 0,
            inbound_port: port,
            connect_timeout_seconds: 0,
            keepalive_seconds: 0,
            close_idle_ms: 0,
            new_destination_on_resume: false,
            destination_options: DestinationOptions::defaults(server),
            access: AccessPolicy::Unrestricted,
            warnings: Vec::new(),
        };
        if entries.contains_key("accesslist") && entries.contains_key("whitelist") {
            return Err(ConfigError::Duplicate { location: 0 });
        }
        for (key, value) in &entries {
            match key.as_str() {
                "type" | "host" | "destination" | "port" | "keys" => {}
                "address" => spec.address = value.parse().map_err(|_| ConfigError::InvalidValue)?,
                "destinationport" if !server => spec.destination_port = number(value)?,
                "inport" if server => spec.inbound_port = number(value)?,
                "connecttimeout" if !server => spec.connect_timeout_seconds = number(value)?,
                "keepaliveinterval" if !server => spec.keepalive_seconds = number(value)?,
                "i2cp.closeIdleTime" if !server => spec.close_idle_ms = number(value)?,
                "i2cp.newDestOnResume" if !server => {
                    spec.new_destination_on_resume = boolean(value)?
                }
                "accesslist" | "whitelist" if server => {
                    spec.access = access_policy(value)?;
                    if key == "whitelist" {
                        spec.warnings.push(ConfigWarning::DeprecatedWhitelist);
                    }
                }
                _ => match super::destination_option_status(key) {
                    OptionStatus::Unknown => return Err(ConfigError::UnsupportedOption),
                    _ => spec.destination_options.apply(key, value)?,
                },
            }
        }
        spec.destination_options.validate()?;
        if spec.inbound_port == 0
            || spec.connect_timeout_seconds > 600
            || spec.keepalive_seconds > 86_400
            || spec.close_idle_ms > 86_400_000
            || (spec.new_destination_on_resume && spec.close_idle_ms == 0)
        {
            return Err(ConfigError::InvalidValue);
        }
        if result.iter().any(|other| conflicts(other, &spec)) {
            return Err(ConfigError::InvalidValue);
        }
        result.push(spec);
    }
    Ok(result)
}
