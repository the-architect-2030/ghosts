use super::{ConfigError, OptionStatus, Section, boolean, number};
use crate::{
    encoding::{Limits, base64_decode},
    wire::RouterHash,
};
use std::fmt;

/// Exact pinned Destination.h I2CP parameter inventory, not a wildcard allowlist.
pub const DESTINATION_OPTIONS: &str = include_str!("destination-options.txt");

fn auth_key_group_member(key: &str, group: &str) -> bool {
    key == group
        || key
            .strip_prefix(group)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.len() <= 8
                    && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
}

/// Supported scalar schema versus unknown spelling. All Destination.h names
/// are classified; runtime-only policy gates live on `require_runtime_support`.
pub fn destination_option_status(key: &str) -> OptionStatus {
    if DESTINATION_OPTIONS.lines().any(|entry| entry == key)
        || auth_key_group_member(key, "i2cp.leaseSetClient.dh")
        || auth_key_group_member(key, "i2cp.leaseSetClient.psk")
    {
        OptionStatus::Supported
    } else {
        OptionStatus::Unknown
    }
}

/// Bounded tunnel demand. Zero-hop routing is deliberately not enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelDemand {
    pub length: u8,
    pub quantity: u8,
    pub variance: i8,
}
impl Default for TunnelDemand {
    fn default() -> Self {
        Self {
            length: 3,
            quantity: 5,
            variance: 0,
        }
    }
}
impl TunnelDemand {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.length == 0 {
            return Err(ConfigError::UnsafeSetting);
        }
        let variance = i16::from(self.variance).abs();
        if self.quantity == 0
            || self.quantity > 16
            || i16::from(self.length) - variance < 1
            || i16::from(self.length) + variance > 7
        {
            return Err(ConfigError::InvalidValue);
        }
        Ok(())
    }
}

/// Authorized client entry for encrypted LeaseSet authentication. Key material
/// and names are redacted from Debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct LeaseSetAuthKey {
    pub name: String,
    pub key: [u8; 32],
}
impl fmt::Debug for LeaseSetAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LeaseSetAuthKey { values: <redacted> }")
    }
}

/// Typed offline destination policy, not a running destination or crypto provider.
/// All 34 Destination.h names parse and validate; unsupported runtime policy is
/// rejected by `require_runtime_support` rather than silently ignored.
#[derive(Clone, PartialEq, Eq)]
pub struct DestinationOptions {
    pub inbound: TunnelDemand,
    pub outbound: TunnelDemand,
    pub explicit_peers: Vec<RouterHash>,
    pub trusted_routers: Vec<RouterHash>,
    pub inbound_random_key: Option<[u8; 16]>,
    pub outbound_random_key: Option<[u8; 16]>,
    pub tags_to_send: u16,
    pub ratchet_inbound_tags: u16,
    pub ratchet_outbound_tags: u16,
    pub inbound_nickname: Option<String>,
    pub outbound_nickname: Option<String>,
    pub dont_publish_lease_set: Option<bool>,
    pub lease_set_type: u8,
    pub lease_set_priv_key: Option<[u8; 32]>,
    pub lease_set_auth_type: u8,
    pub lease_set_client_dh: Vec<LeaseSetAuthKey>,
    pub lease_set_client_psk: Vec<LeaseSetAuthKey>,
    pub min_latency_ms: u32,
    pub max_latency_ms: u32,
    pub initial_ack_delay_ms: u16,
    pub max_outbound_speed: u32,
    pub max_inbound_speed: u32,
    pub answer_pings: bool,
    pub profile: u8,
    pub max_concurrent_streams: u16,
    pub max_connections_per_minute: u32,
    pub max_window: u16,
    pub max_resends: u8,
}
impl fmt::Debug for DestinationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DestinationOptions { values: <redacted> }")
    }
}

pub(super) fn decode_fixed32(value: &str) -> Result<[u8; 32], ConfigError> {
    if value.is_empty() || value.len() > 44 {
        return Err(ConfigError::InvalidValue);
    }
    let mut out = [0u8; 32];
    let size = base64_decode(
        value.as_bytes(),
        &mut out,
        Limits {
            input: value.len(),
            output: 32,
        },
    )
    .map_err(|_| ConfigError::InvalidValue)?;
    if size != 32 {
        return Err(ConfigError::InvalidValue);
    }
    Ok(out)
}

fn decode_router_hashes(value: &str) -> Result<Vec<RouterHash>, ConfigError> {
    let mut entries = Vec::new();
    if value.is_empty() {
        return Ok(entries);
    }
    for item in value.split(',') {
        if entries.len() == 64 {
            return Err(ConfigError::Limit);
        }
        let hash = RouterHash::from_bytes(decode_fixed32(item.trim())?);
        if entries.contains(&hash) {
            return Err(ConfigError::InvalidValue);
        }
        entries.push(hash);
    }
    Ok(entries)
}

fn decode_ordering_key(value: &str) -> Result<Option<[u8; 16]>, ConfigError> {
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > 44 {
        return Err(ConfigError::InvalidValue);
    }
    let mut out = [0u8; 32];
    let size = base64_decode(
        value.as_bytes(),
        &mut out,
        Limits {
            input: value.len(),
            output: 32,
        },
    )
    .map_err(|_| ConfigError::InvalidValue)?;
    if !(16..=32).contains(&size) {
        return Err(ConfigError::InvalidValue);
    }
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&out[..16]);
    Ok(Some(prefix))
}

fn decode_auth_key(value: &str) -> Result<LeaseSetAuthKey, ConfigError> {
    let (name, key) = value.split_once(':').ok_or(ConfigError::InvalidValue)?;
    if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) || key.is_empty() {
        return Err(ConfigError::InvalidValue);
    }
    Ok(LeaseSetAuthKey {
        name: name.to_owned(),
        key: decode_fixed32(key)?,
    })
}

fn valid_nickname(value: &str) -> bool {
    value.len() <= 64 && !value.chars().any(char::is_control)
}

fn valid_auth_keys(keys: &[LeaseSetAuthKey]) -> bool {
    keys.len() <= 64
        && keys.iter().all(|entry| {
            !entry.name.is_empty()
                && entry.name.len() <= 64
                && !entry.name.chars().any(char::is_control)
        })
        && !keys
            .iter()
            .enumerate()
            .any(|(index, entry)| keys[..index].iter().any(|other| other.name == entry.name))
}

impl DestinationOptions {
    /// Baseline common defaults; server answers pings, client does not.
    pub fn defaults(server: bool) -> Self {
        Self {
            inbound: TunnelDemand::default(),
            outbound: TunnelDemand::default(),
            explicit_peers: Vec::new(),
            trusted_routers: Vec::new(),
            inbound_random_key: None,
            outbound_random_key: None,
            tags_to_send: 40,
            ratchet_inbound_tags: 0,
            ratchet_outbound_tags: 0,
            inbound_nickname: None,
            outbound_nickname: None,
            dont_publish_lease_set: None,
            lease_set_type: 3,
            lease_set_priv_key: None,
            lease_set_auth_type: 0,
            lease_set_client_dh: Vec::new(),
            lease_set_client_psk: Vec::new(),
            min_latency_ms: 0,
            max_latency_ms: 0,
            initial_ack_delay_ms: 200,
            max_outbound_speed: 1_730_000_000,
            max_inbound_speed: 1_730_000_000,
            answer_pings: server,
            profile: 1,
            max_concurrent_streams: 2048,
            max_connections_per_minute: 0,
            max_window: 512,
            max_resends: 10,
        }
    }
    pub(super) fn apply(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        match destination_option_status(key) {
            OptionStatus::Unknown => return Err(ConfigError::UnknownOption),
            OptionStatus::Deferred | OptionStatus::DeprecatedRejected => {
                return Err(ConfigError::UnsupportedOption);
            }
            OptionStatus::Supported => {}
        }
        match key {
            "inbound.length" => self.inbound.length = number(value)?,
            "outbound.length" => self.outbound.length = number(value)?,
            "inbound.quantity" => self.inbound.quantity = number(value)?,
            "outbound.quantity" => self.outbound.quantity = number(value)?,
            "inbound.lengthVariance" | "outbound.lengthVariance" => {
                let digits = value.strip_prefix('-').unwrap_or(value);
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ConfigError::InvalidValue);
                }
                let variance: i8 = value.parse().map_err(|_| ConfigError::InvalidValue)?;
                if key.starts_with("inbound") {
                    self.inbound.variance = variance;
                } else {
                    self.outbound.variance = variance;
                }
            }
            "explicitPeers" => self.explicit_peers = decode_router_hashes(value)?,
            "trustedRouters" => self.trusted_routers = decode_router_hashes(value)?,
            "inbound.randomKey" => self.inbound_random_key = decode_ordering_key(value)?,
            "outbound.randomKey" => self.outbound_random_key = decode_ordering_key(value)?,
            "crypto.tagsToSend" => self.tags_to_send = number(value)?,
            "crypto.ratchet.inboundTags" => self.ratchet_inbound_tags = number(value)?,
            "crypto.ratchet.outboundTags" => self.ratchet_outbound_tags = number(value)?,
            "inbound.nickname" => {
                if !valid_nickname(value) {
                    return Err(ConfigError::InvalidValue);
                }
                self.inbound_nickname = (!value.is_empty()).then(|| value.to_owned());
            }
            "outbound.nickname" => {
                if !valid_nickname(value) {
                    return Err(ConfigError::InvalidValue);
                }
                self.outbound_nickname = (!value.is_empty()).then(|| value.to_owned());
            }
            "i2cp.dontPublishLeaseSet" => {
                self.dont_publish_lease_set = Some(boolean(value)?);
            }
            "latency.min" => self.min_latency_ms = number(value)?,
            "latency.max" => self.max_latency_ms = number(value)?,
            "i2p.streaming.initialAckDelay" => self.initial_ack_delay_ms = number(value)?,
            "i2p.streaming.maxOutboundSpeed" => self.max_outbound_speed = number(value)?,
            "i2p.streaming.maxInboundSpeed" => self.max_inbound_speed = number(value)?,
            "i2p.streaming.answerPings" => self.answer_pings = boolean(value)?,
            "i2p.streaming.profile" => self.profile = number(value)?,
            "i2p.streaming.maxConcurrentStreams" => self.max_concurrent_streams = number(value)?,
            "i2p.streaming.maxConnsPerMinute" => self.max_connections_per_minute = number(value)?,
            "i2p.streaming.maxWindowSize" => self.max_window = number(value)?,
            "i2p.streaming.maxResends" => self.max_resends = number(value)?,
            "i2p.streaming.dontSign" => {
                if boolean(value)? {
                    return Err(ConfigError::UnsafeSetting);
                }
            }
            "i2cp.leaseSetType" => {
                let lease_set_type = number::<u16>(value)?;
                if !matches!(lease_set_type, 3 | 5) {
                    return Err(ConfigError::UnsupportedOption);
                }
                self.lease_set_type = lease_set_type as u8;
            }
            "i2cp.leaseSetEncType" => {
                if value != "4" {
                    return Err(ConfigError::UnsupportedOption);
                }
            }
            "i2cp.leaseSetAuthType" => {
                let auth_type = number::<u16>(value)?;
                if auth_type > 2 {
                    return Err(ConfigError::InvalidValue);
                }
                self.lease_set_auth_type = auth_type as u8;
            }
            "i2cp.leaseSetPrivKey" => {
                self.lease_set_priv_key = if value.is_empty() {
                    None
                } else {
                    Some(decode_fixed32(value)?)
                };
            }
            _ if key == "i2cp.leaseSetClient.dh" || key.starts_with("i2cp.leaseSetClient.dh.") => {
                if self.lease_set_client_dh.len() >= 64 {
                    return Err(ConfigError::Limit);
                }
                let entry = decode_auth_key(value)?;
                if self
                    .lease_set_client_dh
                    .iter()
                    .any(|existing| existing.name == entry.name)
                {
                    return Err(ConfigError::InvalidValue);
                }
                self.lease_set_client_dh.push(entry);
            }
            _ if key == "i2cp.leaseSetClient.psk"
                || key.starts_with("i2cp.leaseSetClient.psk.") =>
            {
                if self.lease_set_client_psk.len() >= 64 {
                    return Err(ConfigError::Limit);
                }
                let entry = decode_auth_key(value)?;
                if self
                    .lease_set_client_psk
                    .iter()
                    .any(|existing| existing.name == entry.name)
                {
                    return Err(ConfigError::InvalidValue);
                }
                self.lease_set_client_psk.push(entry);
            }
            _ => return Err(ConfigError::UnsupportedOption),
        }
        Ok(())
    }
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        self.inbound.validate()?;
        self.outbound.validate()?;
        if self.min_latency_ms > 600_000
            || self.max_latency_ms > 600_000
            || (self.max_latency_ms != 0 && self.min_latency_ms > self.max_latency_ms)
            || self.initial_ack_delay_ms > 10_000
            || !matches!(self.profile, 1 | 2)
            || self.max_concurrent_streams == 0
            || self.max_concurrent_streams > 2048
            || self.max_connections_per_minute > 100_000
            || self.max_window == 0
            || self.max_window > 512
            || self.max_resends == 0
            || self.max_resends > 10
            || self.max_outbound_speed == 0
            || self.max_inbound_speed == 0
            || self.max_outbound_speed > 1_730_000_000
            || self.max_inbound_speed > 1_730_000_000
            || self.tags_to_send > 1024
            || !(self.ratchet_inbound_tags == 0 || (24..=800).contains(&self.ratchet_inbound_tags))
            || self.ratchet_outbound_tags > 800
            || self.explicit_peers.len() > 64
            || self.trusted_routers.len() > 64
            || self
                .explicit_peers
                .iter()
                .enumerate()
                .any(|(index, hash)| self.explicit_peers[..index].contains(hash))
            || self
                .trusted_routers
                .iter()
                .enumerate()
                .any(|(index, hash)| self.trusted_routers[..index].contains(hash))
            || self
                .inbound_nickname
                .as_deref()
                .is_some_and(|name| !valid_nickname(name) || name.is_empty())
            || self
                .outbound_nickname
                .as_deref()
                .is_some_and(|name| !valid_nickname(name) || name.is_empty())
            || !valid_auth_keys(&self.lease_set_client_dh)
            || !valid_auth_keys(&self.lease_set_client_psk)
        {
            return Err(ConfigError::InvalidValue);
        }
        match self.lease_set_auth_type {
            0 if !self.lease_set_client_dh.is_empty() || !self.lease_set_client_psk.is_empty() => {
                return Err(ConfigError::InvalidValue);
            }
            1 if self.lease_set_client_dh.is_empty() || !self.lease_set_client_psk.is_empty() => {
                return Err(ConfigError::InvalidValue);
            }
            2 if self.lease_set_client_psk.is_empty() || !self.lease_set_client_dh.is_empty() => {
                return Err(ConfigError::InvalidValue);
            }
            0..=2 => {}
            _ => return Err(ConfigError::InvalidValue),
        }
        Ok(())
    }

    /// All validated Destination.h policy fields are now active in the live
    /// runtime: nicknames configure destination display aliases, LeaseSet type
    /// 5 builds/decrypts encrypted LeaseSet2 with optional DH/PSK client
    /// authorization, and `leaseSetPrivKey` supplies the PSK decryption secret
    /// for encrypted remote LeaseSet lookups. Unknown/unsupported values still
    /// fail during parsing/validation; this method remains the activation gate
    /// for future schema-only fields.
    pub fn require_runtime_support(&self) -> Result<(), ConfigError> {
        if !matches!(self.lease_set_type, 3 | 5) {
            return Err(ConfigError::UnsupportedOption);
        }
        Ok(())
    }

    /// Validates a destination-only INI document without opening files/services.
    pub fn parse(
        text: &str,
        limits: super::ParseLimits,
        server: bool,
    ) -> Result<Self, ConfigError> {
        let entries: Section = super::Document::parse(text, limits)?.main_values()?;
        Self::from_pairs(entries, server)
    }

    /// Validate and apply an already-decoded key/value mapping (for example an
    /// I2CP CreateSession/ReconfigureSession option map) using the same pinned
    /// `Destination.h` inventory as configuration files.
    pub fn from_pairs<I>(pairs: I, server: bool) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut options = Self::defaults(server);
        for (key, value) in pairs {
            options.apply(&key, &value)?;
        }
        options.validate()?;
        Ok(options)
    }
}
