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

/// Offline `type=torrents` service schema. No field loads keys, touches disk or
/// starts networking. Debug intentionally redacts paths, identities and secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct TorrentTunnelSpec {
    pub name: String,
    pub torrents_dir: String,
    pub keys: String,
    pub signature_type: u16,
    pub trackers: Vec<String>,
    pub dht: bool,
    pub dht_file: String,
    pub web: bool,
    pub rpc_port: u16,
    pub rpc_path: String,
    pub rpc_address: IpAddr,
    pub rpc_auth: bool,
    pub rpc_user: String,
    pub rpc_pass: String,
    pub destination_options: DestinationOptions,
}
impl fmt::Debug for TorrentTunnelSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TorrentTunnelSpec")
            .field("name", &self.name)
            .field("rpc_port", &self.rpc_port)
            .field("destination_options", &self.destination_options)
            .finish_non_exhaustive()
    }
}
impl TorrentTunnelSpec {
    /// Fail closed when destination policy cannot be activated in live pools.
    pub fn require_runtime_support(&self) -> Result<(), ConfigError> {
        if self.signature_type != 7 {
            return Err(ConfigError::UnsupportedOption);
        }
        self.destination_options.require_runtime_support()
    }
}

/// Parsed tunnel configuration split by service kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedTunnels {
    pub tcp: Vec<TunnelSpec>,
    pub torrents: Vec<TorrentTunnelSpec>,
}

fn valid_tracker_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || !value.is_ascii()
        || value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return false;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https" | "udp") || rest.is_empty() {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((host, remainder)) = bracketed.split_once(']') else {
            return false;
        };
        let port = if remainder.is_empty() {
            None
        } else if let Some(port) = remainder.strip_prefix(':') {
            Some(port)
        } else {
            return false;
        };
        (host, port)
    } else if host_port.matches(':').count() > 1 {
        return false;
    } else if let Some((host, port)) = host_port.split_once(':') {
        (host, Some(port))
    } else {
        (host_port, None)
    };
    if host.is_empty()
        || host.len() > 255
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
    {
        return false;
    }
    match port {
        Some(port) => {
            !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && matches!(port.parse::<u16>(), Ok(value) if value != 0)
        }
        None => true,
    }
}

fn parse_tracker_list(value: &str) -> Result<Vec<String>, ConfigError> {
    let mut trackers: Vec<String> = Vec::new();
    for item in value.split(',') {
        if item.is_empty() {
            continue;
        }
        if trackers.len() >= 64 {
            return Err(ConfigError::Limit);
        }
        if !valid_tracker_url(item) {
            return Err(ConfigError::InvalidValue);
        }
        if !trackers.iter().any(|existing| existing == item) {
            trackers.push(item.to_owned());
        }
    }
    Ok(trackers)
}

fn valid_rpc_path(value: &str) -> bool {
    value.len() <= 256
        && (value.is_empty()
            || (!value.starts_with('/')
                && !value.ends_with('/')
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#' | b'\\'))
                && value
                    .split('/')
                    .all(|segment| !segment.is_empty() && segment != "." && segment != "..")))
}

fn parse_tcp_spec(
    name: String,
    entries: &std::collections::BTreeMap<String, String>,
    server: bool,
) -> Result<TunnelSpec, ConfigError> {
    let get = |key| {
        entries
            .get(key)
            .filter(|value| !value.is_empty())
            .ok_or(ConfigError::InvalidValue)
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
    for (key, value) in entries {
        match key.as_str() {
            "type" | "host" | "destination" | "port" | "keys" => {}
            "address" => spec.address = value.parse().map_err(|_| ConfigError::InvalidValue)?,
            "destinationport" if !server => spec.destination_port = number(value)?,
            "inport" if server => spec.inbound_port = number(value)?,
            "connecttimeout" if !server => spec.connect_timeout_seconds = number(value)?,
            "keepaliveinterval" if !server => spec.keepalive_seconds = number(value)?,
            "i2cp.closeIdleTime" if !server => spec.close_idle_ms = number(value)?,
            "i2cp.newDestOnResume" if !server => spec.new_destination_on_resume = boolean(value)?,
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
    Ok(spec)
}

fn parse_torrent_spec(
    name: String,
    entries: &std::collections::BTreeMap<String, String>,
) -> Result<TorrentTunnelSpec, ConfigError> {
    let torrents_dir = entries
        .get("torrentsdir")
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or(ConfigError::InvalidValue)?;
    let keys = match entries.get("keys") {
        Some(value) if !value.is_empty() => value.clone(),
        Some(_) => return Err(ConfigError::InvalidValue),
        None => "transient".to_owned(),
    };
    if keys.len() > 4096 || keys.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(ConfigError::InvalidValue);
    }
    let signature_type = match entries.get("signaturetype") {
        Some(value) => {
            let value = number::<u16>(value)?;
            if value != 7 {
                return Err(ConfigError::UnsupportedOption);
            }
            value
        }
        None => 7,
    };
    let trackers = parse_tracker_list(entries.get("trackers").map(String::as_str).unwrap_or(""))?;
    let dht = match entries.get("dht") {
        Some(value) => boolean(value)?,
        None => true,
    };
    let dht_file = entries.get("dhtfile").cloned().unwrap_or_default();
    if dht_file.len() > 4096 {
        return Err(ConfigError::Limit);
    }
    let web = match entries.get("web") {
        Some(value) => boolean(value)?,
        None => true,
    };
    let rpc_port = match entries.get("rpcport") {
        Some(value) => number::<u16>(value)?,
        None => 0,
    };
    let rpc_path = entries.get("rpcpath").cloned().unwrap_or_default();
    if !valid_rpc_path(&rpc_path) {
        return Err(ConfigError::InvalidValue);
    }
    let rpc_address = match entries.get("rpcaddress") {
        Some(value) => value.parse().map_err(|_| ConfigError::InvalidValue)?,
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let rpc_auth = match entries.get("rpcauth") {
        Some(value) => boolean(value)?,
        None => false,
    };
    let rpc_user = entries.get("rpcuser").cloned().unwrap_or_default();
    let rpc_pass = entries.get("rpcpass").cloned().unwrap_or_default();
    if rpc_user.len() > 256
        || rpc_pass.len() > 256
        || (rpc_auth && (rpc_user.is_empty() || rpc_pass.is_empty() || rpc_user.contains(':')))
    {
        return Err(ConfigError::InvalidValue);
    }
    let mut destination_options = DestinationOptions::defaults(true);
    for (key, value) in entries {
        match key.as_str() {
            "type" | "torrentsdir" | "keys" | "signaturetype" | "trackers" | "dht" | "dhtfile"
            | "web" | "rpcport" | "rpcpath" | "rpcaddress" | "rpcauth" | "rpcuser" | "rpcpass" => {}
            _ => match super::destination_option_status(key) {
                OptionStatus::Unknown => return Err(ConfigError::UnsupportedOption),
                _ => destination_options.apply(key, value)?,
            },
        }
    }
    destination_options.validate()?;
    Ok(TorrentTunnelSpec {
        name,
        torrents_dir,
        keys,
        signature_type,
        trackers,
        dht,
        dht_file,
        web,
        rpc_port,
        rpc_path,
        rpc_address,
        rpc_auth,
        rpc_user,
        rpc_pass,
        destination_options,
    })
}

/// Parse a tunnels document containing client/server forwarding sections and
/// `type=torrents` sections. Unsupported service types fail closed.
pub fn parse_tunnels_config(text: &str, limits: ParseLimits) -> Result<ParsedTunnels, ConfigError> {
    let document = Document::parse(text, limits)?;
    if document
        .sections
        .get("")
        .is_some_and(|entries| !entries.is_empty())
    {
        return Err(ConfigError::InvalidValue);
    }
    let mut parsed = ParsedTunnels::default();
    for (name, entries) in document
        .sections
        .into_iter()
        .filter(|(name, _)| !name.is_empty())
    {
        let kind = entries
            .get("type")
            .filter(|value| !value.is_empty())
            .ok_or(ConfigError::InvalidValue)?
            .as_str();
        match kind {
            "client" | "server" => {
                let spec = parse_tcp_spec(name, &entries, kind == "server")?;
                if parsed.tcp.iter().any(|other| conflicts(other, &spec))
                    || parsed.torrents.iter().any(|other| other.name == spec.name)
                {
                    return Err(ConfigError::InvalidValue);
                }
                parsed.tcp.push(spec);
            }
            "torrents" => {
                let spec = parse_torrent_spec(name, &entries)?;
                if parsed.tcp.iter().any(|other| other.name == spec.name)
                    || parsed.torrents.iter().any(|other| other.name == spec.name)
                {
                    return Err(ConfigError::InvalidValue);
                }
                if spec.keys != "transient"
                    && parsed.torrents.iter().any(|other| other.keys == spec.keys)
                {
                    return Err(ConfigError::InvalidValue);
                }
                parsed.torrents.push(spec);
            }
            _ => return Err(ConfigError::UnsupportedOption),
        }
    }
    Ok(parsed)
}

/// Strict client/server schema with typed destination options. Unsupported
/// protocols/crypto/security knobs fail closed; no prefix wildcard acceptance.
/// `type=torrents` sections are rejected here; use [`parse_tunnels_config`] to
/// parse them alongside TCP forwarding tunnels.
pub fn parse_tunnels(text: &str, limits: ParseLimits) -> Result<Vec<TunnelSpec>, ConfigError> {
    let parsed = parse_tunnels_config(text, limits)?;
    if !parsed.torrents.is_empty() {
        return Err(ConfigError::UnsupportedOption);
    }
    Ok(parsed.tcp)
}

/// Parse only `type=torrents` sections from a tunnels document. Any client or
/// server section fails closed so callers cannot accidentally discard them.
pub fn parse_torrent_tunnels(
    text: &str,
    limits: ParseLimits,
) -> Result<Vec<TorrentTunnelSpec>, ConfigError> {
    let parsed = parse_tunnels_config(text, limits)?;
    if !parsed.tcp.is_empty() {
        return Err(ConfigError::UnsupportedOption);
    }
    Ok(parsed.torrents)
}
