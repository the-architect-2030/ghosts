use super::{ConfigError, OptionStatus, Section, boolean, number};

/// Exact pinned Destination.h I2CP parameter inventory, not a wildcard allowlist.
pub const DESTINATION_OPTIONS: &str = include_str!("destination-options.txt");

/// Supported scalar schema versus known unimplemented security/crypto controls.
pub fn destination_option_status(key: &str) -> OptionStatus {
    if matches!(
        key,
        "inbound.length"
            | "outbound.length"
            | "inbound.quantity"
            | "outbound.quantity"
            | "inbound.lengthVariance"
            | "outbound.lengthVariance"
            | "latency.min"
            | "latency.max"
            | "i2p.streaming.initialAckDelay"
            | "i2p.streaming.maxOutboundSpeed"
            | "i2p.streaming.maxInboundSpeed"
            | "i2p.streaming.answerPings"
            | "i2p.streaming.profile"
            | "i2p.streaming.maxConcurrentStreams"
            | "i2p.streaming.maxConnsPerMinute"
            | "i2p.streaming.maxWindowSize"
            | "i2p.streaming.maxResends"
            | "i2p.streaming.dontSign"
            | "i2cp.leaseSetType"
            | "i2cp.leaseSetEncType"
            | "i2cp.leaseSetAuthType"
    ) {
        OptionStatus::Supported
    } else if DESTINATION_OPTIONS.lines().any(|entry| entry == key)
        || ["i2cp.leaseSetClient.dh.", "i2cp.leaseSetClient.psk."]
            .iter()
            .any(|prefix| {
                key.strip_prefix(prefix).is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
                })
            })
    {
        OptionStatus::Deferred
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

/// Typed offline destination policy, not a running destination or crypto provider.
/// Constants/ranges are documented in M04.md; unsupported crypto is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationOptions {
    pub inbound: TunnelDemand,
    pub outbound: TunnelDemand,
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
impl DestinationOptions {
    /// Baseline common defaults; server answers pings, client does not.
    pub fn defaults(server: bool) -> Self {
        Self {
            inbound: TunnelDemand::default(),
            outbound: TunnelDemand::default(),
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
                if number::<u16>(value)? != 3 {
                    return Err(ConfigError::UnsupportedOption);
                }
            }
            "i2cp.leaseSetEncType" => {
                if value != "4" {
                    return Err(ConfigError::UnsupportedOption);
                }
            }
            "i2cp.leaseSetAuthType" => {
                if number::<u16>(value)? != 0 {
                    return Err(ConfigError::UnsupportedOption);
                }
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
        {
            return Err(ConfigError::InvalidValue);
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
        let mut options = Self::defaults(server);
        for (key, value) in entries {
            options.apply(&key, &value)?;
        }
        options.validate()?;
        Ok(options)
    }
}
