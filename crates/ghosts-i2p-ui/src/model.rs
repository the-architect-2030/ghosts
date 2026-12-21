//! Pure UI state/formatting model for the Slint client. Kept independent from
//! the Slint event loop so formatting and preference handling are unit-testable.
use ghosts_i2p_client::daemon_client::{
    ConfigSnapshot, LogEntry, NetDbRouterPage, PeerSnapshot, RouterInfo, RuntimeStatus,
    ServiceSnapshot, StateSnapshot, TunnelConfigSectionSnapshot,
};

pub fn next_reconnect_backoff(current_ms: u64, max_ms: u64) -> u64 {
    current_ms.saturating_mul(2).clamp(200, max_ms.max(200))
}

/// Worker poll cadence: hidden windows back off to a slow health check, offline
/// visible windows use the bounded reconnect backoff, and healthy visible views
/// poll at the configured UI refresh interval.
pub fn worker_poll_interval_ms(
    visible: bool,
    was_live: Option<bool>,
    offline_backoff_ms: u64,
    refresh_ms: u64,
) -> u64 {
    if !visible {
        5_000
    } else if was_live == Some(false) {
        offline_backoff_ms
    } else {
        refresh_ms.clamp(250, 60_000)
    }
}

/// Tray page indices are bounded to the eight implemented operational pages.
pub fn clamp_dashboard_page(page: i32) -> i32 {
    page.clamp(0, 7)
}

/// Offline Unicode regional-indicator flag for an ISO 3166-1 alpha-2 country
/// code. Unknown/private/reserved labels use a neutral white flag.
pub fn country_flag(code: &str) -> String {
    let bytes = code.as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return "🏳".to_owned();
    }
    let mut out = String::with_capacity(8);
    for byte in bytes {
        let upper = byte.to_ascii_uppercase();
        if let Some(ch) = char::from_u32(0x1F1E6 + u32::from(upper - b'A')) {
            out.push(ch);
        } else {
            return "🏳".to_owned();
        }
    }
    out
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditorValues {
    pub log_level: String,
    pub bandwidth: u64,
    pub share: u64,
    pub ntp_enabled: bool,
    pub ntp_interval: u64,
    pub servers: Vec<String>,
    pub port: u16,
    pub ipv4: bool,
    pub ipv6: bool,
    pub nat: bool,
    pub upnp_enabled: bool,
    pub upnp_name: String,
    pub host: String,
    pub ntcp2_enabled: bool,
    pub ntcp2_published: bool,
    pub ntcp2_port: u16,
    pub ssu2_enabled: bool,
    pub ssu2_published: bool,
    pub ssu2_port: u16,
    pub addressbook_enabled: bool,
    pub sam_enabled: bool,
    pub sam_address: String,
    pub sam_port: u16,
    pub sam_udp_port: u16,
    pub bob_enabled: bool,
    pub bob_address: String,
    pub bob_port: u16,
    pub i2cp_enabled: bool,
    pub i2cp_address: String,
    pub i2cp_port: u16,
    pub persist_profiles: bool,
    pub persist_addressbook: bool,
    pub persist_netdb_interval_seconds: u32,
    pub trust_enabled: bool,
    pub trust_hidden: bool,
    pub trust_routers: Vec<String>,
    pub family: String,
    pub trust_family: String,
    pub notransit: bool,
    pub max_transit_tunnels: u32,
    pub i2pcontrol_enabled: bool,
    pub i2pcontrol_address: String,
    pub i2pcontrol_port: u16,
    pub i2pcontrol_cert: String,
    pub i2pcontrol_key: String,
    pub i2pcontrol_password: String,
    pub certs_dir: String,
    pub httpproxy_enabled: bool,
    pub httpproxy_address: String,
    pub httpproxy_port: u16,
    pub socksproxy_enabled: bool,
    pub socksproxy_address: String,
    pub socksproxy_port: u16,
    pub http_enabled: bool,
    pub http_address: String,
    pub http_port: u16,
    pub http_auth: bool,
    pub http_user: String,
    pub http_strict_headers: bool,
    pub http_hostname: String,
    pub http_webroot: String,
    pub http_lang: String,
    pub http_show_total_tcsr: bool,
    pub http_theme: String,
    pub http_password: String,
    pub exploratory_outbound_length: u8,
    pub exploratory_outbound_quantity: u8,
    pub exploratory_inbound_length: u8,
    pub exploratory_inbound_quantity: u8,
    pub httpproxy_inbound_length: u8,
    pub httpproxy_outbound_length: u8,
    pub httpproxy_inbound_quantity: u8,
    pub httpproxy_outbound_quantity: u8,
    pub httpproxy_profile: u8,
    pub httpproxy_max_window: u16,
    pub httpproxy_close_idle_ms: u64,
    pub httpproxy_new_dest_on_resume: bool,
    pub socksproxy_inbound_length: u8,
    pub socksproxy_outbound_length: u8,
    pub socksproxy_inbound_quantity: u8,
    pub socksproxy_outbound_quantity: u8,
    pub socksproxy_profile: u8,
    pub socksproxy_max_window: u16,
    pub socksproxy_close_idle_ms: u64,
    pub socksproxy_new_dest_on_resume: bool,
    pub shareddest_inbound_length: u8,
    pub shareddest_outbound_length: u8,
    pub shareddest_inbound_quantity: u8,
    pub shareddest_outbound_quantity: u8,
    pub shareddest_profile: u8,
}

impl std::fmt::Debug for ConfigEditorValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfigEditorValues { values: <redacted> }")
    }
}

/// Typed set of editor fields touched by a configuration preset.
///
/// Presets intentionally edit only throughput, transit and tunnel-policy
/// fields. Identity, trust, listener addresses/ports, credentials, paths and
/// NTP configuration stay under explicit operator control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigPresetValues {
    pub bandwidth: u64,
    pub share: u64,
    pub notransit: bool,
    pub max_transit_tunnels: u32,
    pub exploratory_outbound_length: u8,
    pub exploratory_outbound_quantity: u8,
    pub exploratory_inbound_length: u8,
    pub exploratory_inbound_quantity: u8,
    pub httpproxy_inbound_length: u8,
    pub httpproxy_outbound_length: u8,
    pub httpproxy_inbound_quantity: u8,
    pub httpproxy_outbound_quantity: u8,
    pub httpproxy_profile: u8,
    pub httpproxy_max_window: u16,
    pub httpproxy_close_idle_ms: u64,
    pub httpproxy_new_dest_on_resume: bool,
    pub socksproxy_inbound_length: u8,
    pub socksproxy_outbound_length: u8,
    pub socksproxy_inbound_quantity: u8,
    pub socksproxy_outbound_quantity: u8,
    pub socksproxy_profile: u8,
    pub socksproxy_max_window: u16,
    pub socksproxy_close_idle_ms: u64,
    pub socksproxy_new_dest_on_resume: bool,
    pub shareddest_inbound_length: u8,
    pub shareddest_outbound_length: u8,
    pub shareddest_inbound_quantity: u8,
    pub shareddest_outbound_quantity: u8,
    pub shareddest_profile: u8,
}

/// Client-side Settings presets that fill editor fields for explicit
/// preview/validate/apply. They never submit changes to the daemon themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigPreset {
    LowBandwidth,
    Balanced,
    HighThroughput,
}

impl ConfigPreset {
    #[cfg(test)]
    pub const ALL: [Self; 3] = [Self::LowBandwidth, Self::Balanced, Self::HighThroughput];

    /// Parse the selector value used by the Slint Settings form. `"custom"`
    /// and unknown values return `None` so they never modify editor fields.
    pub fn from_value(value: &str) -> Option<Self> {
        match value.trim() {
            "low bandwidth" => Some(Self::LowBandwidth),
            "balanced" => Some(Self::Balanced),
            "high throughput" => Some(Self::HighThroughput),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::LowBandwidth => "low bandwidth",
            Self::Balanced => "balanced",
            Self::HighThroughput => "high throughput",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::LowBandwidth => {
                "64 KiB/s, no transit, lightweight 2-hop client tunnels and 2-tunnel pools"
            }
            Self::Balanced => {
                "512 KiB/s, 50% transit, default 3-hop proxy tunnels and 5-tunnel pools"
            }
            Self::HighThroughput => {
                "2048 KiB/s, 75% transit, interactive proxy profile and larger tunnel pools"
            }
        }
    }

    /// Current bounded values for this preset. These are validated again by
    /// the daemon through ConfigValidate/ConfigApply after preview.
    pub fn values(self) -> ConfigPresetValues {
        match self {
            Self::LowBandwidth => ConfigPresetValues {
                bandwidth: 64,
                share: 0,
                notransit: true,
                max_transit_tunnels: 2,
                exploratory_outbound_length: 2,
                exploratory_outbound_quantity: 2,
                exploratory_inbound_length: 2,
                exploratory_inbound_quantity: 2,
                httpproxy_inbound_length: 2,
                httpproxy_outbound_length: 2,
                httpproxy_inbound_quantity: 2,
                httpproxy_outbound_quantity: 2,
                httpproxy_profile: 1,
                httpproxy_max_window: 128,
                httpproxy_close_idle_ms: 0,
                httpproxy_new_dest_on_resume: false,
                socksproxy_inbound_length: 2,
                socksproxy_outbound_length: 2,
                socksproxy_inbound_quantity: 2,
                socksproxy_outbound_quantity: 2,
                socksproxy_profile: 1,
                socksproxy_max_window: 128,
                socksproxy_close_idle_ms: 0,
                socksproxy_new_dest_on_resume: false,
                shareddest_inbound_length: 2,
                shareddest_outbound_length: 2,
                shareddest_inbound_quantity: 2,
                shareddest_outbound_quantity: 2,
                shareddest_profile: 1,
            },
            Self::Balanced => ConfigPresetValues {
                bandwidth: 512,
                share: 50,
                notransit: false,
                max_transit_tunnels: 512,
                exploratory_outbound_length: 2,
                exploratory_outbound_quantity: 3,
                exploratory_inbound_length: 2,
                exploratory_inbound_quantity: 3,
                httpproxy_inbound_length: 3,
                httpproxy_outbound_length: 3,
                httpproxy_inbound_quantity: 5,
                httpproxy_outbound_quantity: 5,
                httpproxy_profile: 1,
                httpproxy_max_window: 512,
                httpproxy_close_idle_ms: 0,
                httpproxy_new_dest_on_resume: false,
                socksproxy_inbound_length: 3,
                socksproxy_outbound_length: 3,
                socksproxy_inbound_quantity: 5,
                socksproxy_outbound_quantity: 5,
                socksproxy_profile: 1,
                socksproxy_max_window: 512,
                socksproxy_close_idle_ms: 0,
                socksproxy_new_dest_on_resume: false,
                shareddest_inbound_length: 3,
                shareddest_outbound_length: 3,
                shareddest_inbound_quantity: 3,
                shareddest_outbound_quantity: 3,
                shareddest_profile: 2,
            },
            Self::HighThroughput => ConfigPresetValues {
                bandwidth: 2048,
                share: 75,
                notransit: false,
                max_transit_tunnels: 4096,
                exploratory_outbound_length: 3,
                exploratory_outbound_quantity: 5,
                exploratory_inbound_length: 3,
                exploratory_inbound_quantity: 5,
                httpproxy_inbound_length: 3,
                httpproxy_outbound_length: 3,
                httpproxy_inbound_quantity: 6,
                httpproxy_outbound_quantity: 6,
                httpproxy_profile: 2,
                httpproxy_max_window: 512,
                httpproxy_close_idle_ms: 0,
                httpproxy_new_dest_on_resume: false,
                socksproxy_inbound_length: 3,
                socksproxy_outbound_length: 3,
                socksproxy_inbound_quantity: 6,
                socksproxy_outbound_quantity: 6,
                socksproxy_profile: 2,
                socksproxy_max_window: 512,
                socksproxy_close_idle_ms: 0,
                socksproxy_new_dest_on_resume: false,
                shareddest_inbound_length: 3,
                shareddest_outbound_length: 3,
                shareddest_inbound_quantity: 5,
                shareddest_outbound_quantity: 5,
                shareddest_profile: 2,
            },
        }
    }

    /// Apply this preset to an editor draft while leaving all non-preset
    /// fields (including write-only passwords and listener configuration)
    /// untouched.
    #[cfg(test)]
    pub fn apply(self, draft: &mut ConfigEditorValues) {
        let values = self.values();
        draft.bandwidth = values.bandwidth;
        draft.share = values.share;
        draft.notransit = values.notransit;
        draft.max_transit_tunnels = values.max_transit_tunnels;
        draft.exploratory_outbound_length = values.exploratory_outbound_length;
        draft.exploratory_outbound_quantity = values.exploratory_outbound_quantity;
        draft.exploratory_inbound_length = values.exploratory_inbound_length;
        draft.exploratory_inbound_quantity = values.exploratory_inbound_quantity;
        draft.httpproxy_inbound_length = values.httpproxy_inbound_length;
        draft.httpproxy_outbound_length = values.httpproxy_outbound_length;
        draft.httpproxy_inbound_quantity = values.httpproxy_inbound_quantity;
        draft.httpproxy_outbound_quantity = values.httpproxy_outbound_quantity;
        draft.httpproxy_profile = values.httpproxy_profile;
        draft.httpproxy_max_window = values.httpproxy_max_window;
        draft.httpproxy_close_idle_ms = values.httpproxy_close_idle_ms;
        draft.httpproxy_new_dest_on_resume = values.httpproxy_new_dest_on_resume;
        draft.socksproxy_inbound_length = values.socksproxy_inbound_length;
        draft.socksproxy_outbound_length = values.socksproxy_outbound_length;
        draft.socksproxy_inbound_quantity = values.socksproxy_inbound_quantity;
        draft.socksproxy_outbound_quantity = values.socksproxy_outbound_quantity;
        draft.socksproxy_profile = values.socksproxy_profile;
        draft.socksproxy_max_window = values.socksproxy_max_window;
        draft.socksproxy_close_idle_ms = values.socksproxy_close_idle_ms;
        draft.socksproxy_new_dest_on_resume = values.socksproxy_new_dest_on_resume;
        draft.shareddest_inbound_length = values.shareddest_inbound_length;
        draft.shareddest_outbound_length = values.shareddest_outbound_length;
        draft.shareddest_inbound_quantity = values.shareddest_inbound_quantity;
        draft.shareddest_outbound_quantity = values.shareddest_outbound_quantity;
        draft.shareddest_profile = values.shareddest_profile;
    }
}

/// Human-readable client-side diff preview between the loaded configuration
/// snapshot and editor values, flagging restart-only network fields.
pub fn config_diff_text(snapshot: &ConfigSnapshot, draft: &ConfigEditorValues) -> String {
    let mut changes = Vec::new();
    if snapshot.log_level != draft.log_level {
        changes.push(format!(
            "logLevel: {} -> {}",
            snapshot.log_level, draft.log_level
        ));
    }
    if snapshot.bandwidth_kbps != draft.bandwidth {
        changes.push(format!(
            "bandwidthKbps: {} -> {}",
            snapshot.bandwidth_kbps, draft.bandwidth
        ));
    }
    if snapshot.share != draft.share {
        changes.push(format!("share: {} -> {}", snapshot.share, draft.share));
    }
    if snapshot.ntp_enabled != draft.ntp_enabled {
        changes.push(format!(
            "ntpEnabled: {} -> {}",
            snapshot.ntp_enabled, draft.ntp_enabled
        ));
    }
    if snapshot.ntp_interval_hours != draft.ntp_interval {
        changes.push(format!(
            "ntpIntervalHours: {} -> {}",
            snapshot.ntp_interval_hours, draft.ntp_interval
        ));
    }
    let old_servers = snapshot.ntp_servers.join(", ");
    let new_servers = draft.servers.join(", ");
    if old_servers != new_servers {
        changes.push(format!("ntpServers: {old_servers} -> {new_servers}"));
    }
    if snapshot.port != draft.port {
        changes.push(format!(
            "port: {} -> {} (restart)",
            snapshot.port, draft.port
        ));
    }
    if snapshot.ipv4 != draft.ipv4 {
        changes.push(format!(
            "ipv4: {} -> {} (restart)",
            snapshot.ipv4, draft.ipv4
        ));
    }
    if snapshot.ipv6 != draft.ipv6 {
        changes.push(format!(
            "ipv6: {} -> {} (restart)",
            snapshot.ipv6, draft.ipv6
        ));
    }
    if snapshot.nat != draft.nat {
        changes.push(format!("nat: {} -> {} (restart)", snapshot.nat, draft.nat));
    }
    if snapshot.upnp_enabled != draft.upnp_enabled {
        changes.push(format!(
            "upnpEnabled: {} -> {} (restart)",
            snapshot.upnp_enabled, draft.upnp_enabled
        ));
    }
    if snapshot.upnp_name != draft.upnp_name {
        changes.push(format!(
            "upnpName: {} -> {} (restart)",
            snapshot.upnp_name, draft.upnp_name
        ));
    }
    if snapshot.host != draft.host {
        let old = if snapshot.host.is_empty() {
            "(none)"
        } else {
            snapshot.host.as_str()
        };
        let new = if draft.host.is_empty() {
            "(none)"
        } else {
            draft.host.as_str()
        };
        changes.push(format!("host: {old} -> {new} (restart)"));
    }
    if snapshot.ntcp2_enabled != draft.ntcp2_enabled {
        changes.push(format!(
            "ntcp2Enabled: {} -> {} (restart)",
            snapshot.ntcp2_enabled, draft.ntcp2_enabled
        ));
    }
    if snapshot.ntcp2_published != draft.ntcp2_published {
        changes.push(format!(
            "ntcp2Published: {} -> {} (restart)",
            snapshot.ntcp2_published, draft.ntcp2_published
        ));
    }
    if snapshot.ntcp2_port != draft.ntcp2_port {
        changes.push(format!(
            "ntcp2Port: {} -> {} (restart)",
            snapshot.ntcp2_port, draft.ntcp2_port
        ));
    }
    if snapshot.ssu2_enabled != draft.ssu2_enabled {
        changes.push(format!(
            "ssu2Enabled: {} -> {} (restart)",
            snapshot.ssu2_enabled, draft.ssu2_enabled
        ));
    }
    if snapshot.ssu2_published != draft.ssu2_published {
        changes.push(format!(
            "ssu2Published: {} -> {} (restart)",
            snapshot.ssu2_published, draft.ssu2_published
        ));
    }
    if snapshot.ssu2_port != draft.ssu2_port {
        changes.push(format!(
            "ssu2Port: {} -> {} (restart)",
            snapshot.ssu2_port, draft.ssu2_port
        ));
    }
    if snapshot.addressbook_enabled != draft.addressbook_enabled {
        changes.push(format!(
            "addressbookEnabled: {} -> {} (restart)",
            snapshot.addressbook_enabled, draft.addressbook_enabled
        ));
    }
    if snapshot.sam_enabled != draft.sam_enabled {
        changes.push(format!(
            "samEnabled: {} -> {} (restart)",
            snapshot.sam_enabled, draft.sam_enabled
        ));
    }
    if snapshot.sam_address != draft.sam_address {
        changes.push(format!(
            "samAddress: {} -> {} (restart)",
            snapshot.sam_address, draft.sam_address
        ));
    }
    if snapshot.sam_port != draft.sam_port {
        changes.push(format!(
            "samPort: {} -> {} (restart)",
            snapshot.sam_port, draft.sam_port
        ));
    }
    if snapshot.sam_udp_port != draft.sam_udp_port {
        changes.push(format!(
            "samPortUdp: {} -> {} (restart)",
            snapshot.sam_udp_port, draft.sam_udp_port
        ));
    }
    if snapshot.bob_enabled != draft.bob_enabled {
        changes.push(format!(
            "bobEnabled: {} -> {} (restart)",
            snapshot.bob_enabled, draft.bob_enabled
        ));
    }
    if snapshot.bob_address != draft.bob_address {
        changes.push(format!(
            "bobAddress: {} -> {} (restart)",
            snapshot.bob_address, draft.bob_address
        ));
    }
    if snapshot.bob_port != draft.bob_port {
        changes.push(format!(
            "bobPort: {} -> {} (restart)",
            snapshot.bob_port, draft.bob_port
        ));
    }
    if snapshot.i2cp_enabled != draft.i2cp_enabled {
        changes.push(format!(
            "i2cpEnabled: {} -> {} (restart)",
            snapshot.i2cp_enabled, draft.i2cp_enabled
        ));
    }
    if snapshot.i2cp_address != draft.i2cp_address {
        changes.push(format!(
            "i2cpAddress: {} -> {} (restart)",
            snapshot.i2cp_address, draft.i2cp_address
        ));
    }
    if snapshot.i2cp_port != draft.i2cp_port {
        changes.push(format!(
            "i2cpPort: {} -> {} (restart)",
            snapshot.i2cp_port, draft.i2cp_port
        ));
    }
    if snapshot.persist_profiles != draft.persist_profiles {
        changes.push(format!(
            "persistProfiles: {} -> {}",
            snapshot.persist_profiles, draft.persist_profiles
        ));
    }
    if snapshot.persist_addressbook != draft.persist_addressbook {
        changes.push(format!(
            "persistAddressbook: {} -> {}",
            snapshot.persist_addressbook, draft.persist_addressbook
        ));
    }
    if snapshot.persist_netdb_interval_seconds != draft.persist_netdb_interval_seconds {
        changes.push(format!(
            "persistNetdbInterval: {} -> {}",
            snapshot.persist_netdb_interval_seconds, draft.persist_netdb_interval_seconds
        ));
    }
    if snapshot.trust_enabled != draft.trust_enabled {
        changes.push(format!(
            "trustEnabled: {} -> {} (restart)",
            snapshot.trust_enabled, draft.trust_enabled
        ));
    }
    if snapshot.trust_hidden != draft.trust_hidden {
        changes.push(format!(
            "trustHidden: {} -> {} (restart)",
            snapshot.trust_hidden, draft.trust_hidden
        ));
    }
    let old_routers = snapshot.trust_routers.join(", ");
    let new_routers = draft.trust_routers.join(", ");
    if old_routers != new_routers {
        changes.push(format!(
            "trustRouters: {old_routers} -> {new_routers} (restart)"
        ));
    }
    if snapshot.family != draft.family {
        changes.push(format!(
            "family: {} -> {} (restart)",
            snapshot.family, draft.family
        ));
    }
    if snapshot.trust_family != draft.trust_family {
        changes.push(format!(
            "trustFamily: {} -> {} (restart)",
            snapshot.trust_family, draft.trust_family
        ));
    }
    if snapshot.notransit != draft.notransit {
        changes.push(format!(
            "notransit: {} -> {}",
            snapshot.notransit, draft.notransit
        ));
    }
    if snapshot.max_transit_tunnels != draft.max_transit_tunnels {
        changes.push(format!(
            "maxTransitTunnels: {} -> {}",
            snapshot.max_transit_tunnels, draft.max_transit_tunnels
        ));
    }
    if snapshot.i2pcontrol_enabled != draft.i2pcontrol_enabled {
        changes.push(format!(
            "i2pControlEnabled: {} -> {} (restart)",
            snapshot.i2pcontrol_enabled, draft.i2pcontrol_enabled
        ));
    }
    if snapshot.i2pcontrol_address != draft.i2pcontrol_address {
        changes.push(format!(
            "i2pControlAddress: {} -> {} (restart)",
            snapshot.i2pcontrol_address, draft.i2pcontrol_address
        ));
    }
    if snapshot.i2pcontrol_port != draft.i2pcontrol_port {
        changes.push(format!(
            "i2pControlPort: {} -> {} (restart)",
            snapshot.i2pcontrol_port, draft.i2pcontrol_port
        ));
    }
    if snapshot.i2pcontrol_cert != draft.i2pcontrol_cert {
        changes.push(format!(
            "i2pControlCert: {} -> {} (restart)",
            snapshot.i2pcontrol_cert, draft.i2pcontrol_cert
        ));
    }
    if snapshot.i2pcontrol_key != draft.i2pcontrol_key {
        changes.push(format!(
            "i2pControlKey: {} -> {} (restart)",
            snapshot.i2pcontrol_key, draft.i2pcontrol_key
        ));
    }
    if !draft.i2pcontrol_password.is_empty() {
        changes.push("i2pControlPassword: (write-only) set (restart)".to_owned());
    }
    if snapshot.certs_dir != draft.certs_dir {
        changes.push(format!(
            "certsDir: {} -> {} (restart)",
            snapshot.certs_dir, draft.certs_dir
        ));
    }
    if snapshot.httpproxy_enabled != draft.httpproxy_enabled {
        changes.push(format!(
            "httpProxyEnabled: {} -> {} (restart)",
            snapshot.httpproxy_enabled, draft.httpproxy_enabled
        ));
    }
    if snapshot.httpproxy_address != draft.httpproxy_address {
        changes.push(format!(
            "httpProxyAddress: {} -> {} (restart)",
            snapshot.httpproxy_address, draft.httpproxy_address
        ));
    }
    if snapshot.httpproxy_port != draft.httpproxy_port {
        changes.push(format!(
            "httpProxyPort: {} -> {} (restart)",
            snapshot.httpproxy_port, draft.httpproxy_port
        ));
    }
    if snapshot.socksproxy_enabled != draft.socksproxy_enabled {
        changes.push(format!(
            "socksProxyEnabled: {} -> {} (restart)",
            snapshot.socksproxy_enabled, draft.socksproxy_enabled
        ));
    }
    if snapshot.socksproxy_address != draft.socksproxy_address {
        changes.push(format!(
            "socksProxyAddress: {} -> {} (restart)",
            snapshot.socksproxy_address, draft.socksproxy_address
        ));
    }
    if snapshot.socksproxy_port != draft.socksproxy_port {
        changes.push(format!(
            "socksProxyPort: {} -> {} (restart)",
            snapshot.socksproxy_port, draft.socksproxy_port
        ));
    }
    if snapshot.http_enabled != draft.http_enabled {
        changes.push(format!(
            "httpEnabled: {} -> {} (restart)",
            snapshot.http_enabled, draft.http_enabled
        ));
    }
    if snapshot.http_address != draft.http_address {
        changes.push(format!(
            "httpAddress: {} -> {} (restart)",
            snapshot.http_address, draft.http_address
        ));
    }
    if snapshot.http_port != draft.http_port {
        changes.push(format!(
            "httpPort: {} -> {} (restart)",
            snapshot.http_port, draft.http_port
        ));
    }
    if snapshot.http_auth != draft.http_auth {
        changes.push(format!(
            "httpAuth: {} -> {} (restart)",
            snapshot.http_auth, draft.http_auth
        ));
    }
    if snapshot.http_user != draft.http_user {
        changes.push(format!(
            "httpUser: {} -> {} (restart)",
            snapshot.http_user, draft.http_user
        ));
    }
    if snapshot.http_strict_headers != draft.http_strict_headers {
        changes.push(format!(
            "httpStrictHeaders: {} -> {} (restart)",
            snapshot.http_strict_headers, draft.http_strict_headers
        ));
    }
    if snapshot.http_hostname != draft.http_hostname {
        changes.push(format!(
            "httpHostname: {} -> {} (restart)",
            snapshot.http_hostname, draft.http_hostname
        ));
    }
    if snapshot.http_webroot != draft.http_webroot {
        changes.push(format!(
            "httpWebroot: {} -> {} (restart)",
            snapshot.http_webroot, draft.http_webroot
        ));
    }
    if snapshot.http_lang != draft.http_lang {
        changes.push(format!(
            "httpLang: {} -> {} (restart)",
            snapshot.http_lang, draft.http_lang
        ));
    }
    if snapshot.http_show_total_tcsr != draft.http_show_total_tcsr {
        changes.push(format!(
            "httpShowTotalTcsr: {} -> {} (restart)",
            snapshot.http_show_total_tcsr, draft.http_show_total_tcsr
        ));
    }
    if snapshot.http_theme != draft.http_theme {
        changes.push(format!(
            "httpTheme: {} -> {} (restart)",
            snapshot.http_theme, draft.http_theme
        ));
    }
    if !draft.http_password.is_empty() {
        changes.push("httpPassword: (write-only) set (restart)".to_owned());
    }
    if snapshot.exploratory_outbound_length != draft.exploratory_outbound_length {
        changes.push(format!(
            "exploratoryOutboundLength: {} -> {} (restart)",
            snapshot.exploratory_outbound_length, draft.exploratory_outbound_length
        ));
    }
    if snapshot.exploratory_outbound_quantity != draft.exploratory_outbound_quantity {
        changes.push(format!(
            "exploratoryOutboundQuantity: {} -> {} (restart)",
            snapshot.exploratory_outbound_quantity, draft.exploratory_outbound_quantity
        ));
    }
    if snapshot.exploratory_inbound_length != draft.exploratory_inbound_length {
        changes.push(format!(
            "exploratoryInboundLength: {} -> {} (restart)",
            snapshot.exploratory_inbound_length, draft.exploratory_inbound_length
        ));
    }
    if snapshot.exploratory_inbound_quantity != draft.exploratory_inbound_quantity {
        changes.push(format!(
            "exploratoryInboundQuantity: {} -> {} (restart)",
            snapshot.exploratory_inbound_quantity, draft.exploratory_inbound_quantity
        ));
    }
    if snapshot.httpproxy_inbound_length != draft.httpproxy_inbound_length {
        changes.push(format!(
            "httpProxyInboundLength: {} -> {} (restart)",
            snapshot.httpproxy_inbound_length, draft.httpproxy_inbound_length
        ));
    }
    if snapshot.httpproxy_outbound_length != draft.httpproxy_outbound_length {
        changes.push(format!(
            "httpProxyOutboundLength: {} -> {} (restart)",
            snapshot.httpproxy_outbound_length, draft.httpproxy_outbound_length
        ));
    }
    if snapshot.httpproxy_inbound_quantity != draft.httpproxy_inbound_quantity {
        changes.push(format!(
            "httpProxyInboundQuantity: {} -> {} (restart)",
            snapshot.httpproxy_inbound_quantity, draft.httpproxy_inbound_quantity
        ));
    }
    if snapshot.httpproxy_outbound_quantity != draft.httpproxy_outbound_quantity {
        changes.push(format!(
            "httpProxyOutboundQuantity: {} -> {} (restart)",
            snapshot.httpproxy_outbound_quantity, draft.httpproxy_outbound_quantity
        ));
    }
    if snapshot.httpproxy_profile != draft.httpproxy_profile {
        changes.push(format!(
            "httpProxyProfile: {} -> {} (restart)",
            snapshot.httpproxy_profile, draft.httpproxy_profile
        ));
    }
    if snapshot.httpproxy_max_window != draft.httpproxy_max_window {
        changes.push(format!(
            "httpProxyMaxWindow: {} -> {} (restart)",
            snapshot.httpproxy_max_window, draft.httpproxy_max_window
        ));
    }
    if snapshot.httpproxy_close_idle_ms != draft.httpproxy_close_idle_ms {
        changes.push(format!(
            "httpProxyCloseIdleMs: {} -> {} (restart)",
            snapshot.httpproxy_close_idle_ms, draft.httpproxy_close_idle_ms
        ));
    }
    if snapshot.httpproxy_new_dest_on_resume != draft.httpproxy_new_dest_on_resume {
        changes.push(format!(
            "httpProxyNewDestOnResume: {} -> {} (restart)",
            snapshot.httpproxy_new_dest_on_resume, draft.httpproxy_new_dest_on_resume
        ));
    }
    if snapshot.socksproxy_inbound_length != draft.socksproxy_inbound_length {
        changes.push(format!(
            "socksProxyInboundLength: {} -> {} (restart)",
            snapshot.socksproxy_inbound_length, draft.socksproxy_inbound_length
        ));
    }
    if snapshot.socksproxy_outbound_length != draft.socksproxy_outbound_length {
        changes.push(format!(
            "socksProxyOutboundLength: {} -> {} (restart)",
            snapshot.socksproxy_outbound_length, draft.socksproxy_outbound_length
        ));
    }
    if snapshot.socksproxy_inbound_quantity != draft.socksproxy_inbound_quantity {
        changes.push(format!(
            "socksProxyInboundQuantity: {} -> {} (restart)",
            snapshot.socksproxy_inbound_quantity, draft.socksproxy_inbound_quantity
        ));
    }
    if snapshot.socksproxy_outbound_quantity != draft.socksproxy_outbound_quantity {
        changes.push(format!(
            "socksProxyOutboundQuantity: {} -> {} (restart)",
            snapshot.socksproxy_outbound_quantity, draft.socksproxy_outbound_quantity
        ));
    }
    if snapshot.socksproxy_profile != draft.socksproxy_profile {
        changes.push(format!(
            "socksProxyProfile: {} -> {} (restart)",
            snapshot.socksproxy_profile, draft.socksproxy_profile
        ));
    }
    if snapshot.socksproxy_max_window != draft.socksproxy_max_window {
        changes.push(format!(
            "socksProxyMaxWindow: {} -> {} (restart)",
            snapshot.socksproxy_max_window, draft.socksproxy_max_window
        ));
    }
    if snapshot.socksproxy_close_idle_ms != draft.socksproxy_close_idle_ms {
        changes.push(format!(
            "socksProxyCloseIdleMs: {} -> {} (restart)",
            snapshot.socksproxy_close_idle_ms, draft.socksproxy_close_idle_ms
        ));
    }
    if snapshot.socksproxy_new_dest_on_resume != draft.socksproxy_new_dest_on_resume {
        changes.push(format!(
            "socksProxyNewDestOnResume: {} -> {} (restart)",
            snapshot.socksproxy_new_dest_on_resume, draft.socksproxy_new_dest_on_resume
        ));
    }
    if snapshot.shareddest_inbound_length != draft.shareddest_inbound_length {
        changes.push(format!(
            "sharedDestInboundLength: {} -> {} (restart)",
            snapshot.shareddest_inbound_length, draft.shareddest_inbound_length
        ));
    }
    if snapshot.shareddest_outbound_length != draft.shareddest_outbound_length {
        changes.push(format!(
            "sharedDestOutboundLength: {} -> {} (restart)",
            snapshot.shareddest_outbound_length, draft.shareddest_outbound_length
        ));
    }
    if snapshot.shareddest_inbound_quantity != draft.shareddest_inbound_quantity {
        changes.push(format!(
            "sharedDestInboundQuantity: {} -> {} (restart)",
            snapshot.shareddest_inbound_quantity, draft.shareddest_inbound_quantity
        ));
    }
    if snapshot.shareddest_outbound_quantity != draft.shareddest_outbound_quantity {
        changes.push(format!(
            "sharedDestOutboundQuantity: {} -> {} (restart)",
            snapshot.shareddest_outbound_quantity, draft.shareddest_outbound_quantity
        ));
    }
    if snapshot.shareddest_profile != draft.shareddest_profile {
        changes.push(format!(
            "sharedDestProfile: {} -> {} (restart)",
            snapshot.shareddest_profile, draft.shareddest_profile
        ));
    }
    if changes.is_empty() {
        "No changes against the loaded configuration.".to_owned()
    } else {
        format!("Pending changes: {}", changes.join(" · "))
    }
}

pub const MIN_WINDOW_WIDTH: u32 = 820;
pub const MIN_WINDOW_HEIGHT: u32 = 700;
pub const MAX_WINDOW_DIMENSION: u32 = 16_384;

/// Persisted logical window state. A missing state file defaults to a
/// maximized window with the preferred 1080×760 normal size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowGeometry {
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            width: 1080,
            height: 760,
            maximized: true,
        }
    }
}

/// Tray left-click toggles visibility: a visible, non-minimized window hides;
/// a hidden or minimized window is shown/restored.
pub fn tray_click_should_hide(visible: bool, minimized: bool) -> bool {
    visible && !minimized
}

/// Returns an updated geometry when a visible window sample differs from the
/// saved state, keeping the last normal size while maximized.
pub fn next_window_geometry(
    current: WindowGeometry,
    maximized: bool,
    logical_width: u32,
    logical_height: u32,
) -> Option<WindowGeometry> {
    if maximized {
        return (!current.maximized).then_some(WindowGeometry {
            maximized: true,
            ..current
        });
    }
    let width = logical_width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIMENSION);
    let height = logical_height.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIMENSION);
    let next = WindowGeometry {
        width,
        height,
        maximized: false,
    };
    (next != current).then_some(next)
}

pub fn parse_window_geometry(text: &str) -> Option<WindowGeometry> {
    if text.len() > 1024 {
        return None;
    }
    let mut version = None;
    let mut width = None;
    let mut height = None;
    let mut maximized = None;
    for line in text.lines().take(16) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        match key.trim() {
            "version" => version = Some(value.trim().parse::<u32>().ok()?),
            "width" => width = Some(value.trim().parse::<u32>().ok()?),
            "height" => height = Some(value.trim().parse::<u32>().ok()?),
            "maximized" => {
                maximized = Some(match value.trim() {
                    "true" => true,
                    "false" => false,
                    _ => return None,
                });
            }
            _ => return None,
        }
    }
    if version? != 2 {
        return None;
    }
    Some(WindowGeometry {
        width: width?.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIMENSION),
        height: height?.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIMENSION),
        maximized: maximized?,
    })
}

pub fn format_window_geometry(geometry: WindowGeometry) -> String {
    format!(
        "version=2\nwidth={}\nheight={}\nmaximized={}\n",
        geometry.width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_DIMENSION),
        geometry
            .height
            .clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_DIMENSION),
        geometry.maximized
    )
}

pub fn window_state_path(state_home: &std::path::Path) -> std::path::PathBuf {
    state_home.join("ghosts-i2p/ui-window.conf")
}

pub fn load_window_geometry(state_home: &std::path::Path) -> Option<WindowGeometry> {
    let path = window_state_path(state_home);
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > 1024 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    parse_window_geometry(&text)
}

pub fn save_window_geometry(
    state_home: &std::path::Path,
    geometry: WindowGeometry,
) -> Result<std::path::PathBuf, String> {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };
    let dir = state_home.join("ghosts-i2p");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|error| format!("cannot create window-state directory: {error}"))?;
    let metadata = fs::symlink_metadata(&dir)
        .map_err(|error| format!("cannot inspect window-state directory: {error}"))?;
    if !metadata.is_dir() {
        return Err("window-state path is not a directory".to_owned());
    }
    let path = window_state_path(state_home);
    let tmp = dir.join(format!(".ui-window.conf.tmp.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|error| format!("cannot write window state: {error}"))?;
    file.write_all(format_window_geometry(geometry).as_bytes())
        .map_err(|error| format!("cannot write window state: {error}"))?;
    let _ = file.sync_all();
    drop(file);
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &path).map_err(|error| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace window state: {error}")
    })?;
    Ok(path)
}

pub const DEFAULT_FONT_SCALE: f32 = 1.15;
pub const DEFAULT_REFRESH_MS: u64 = 1_000;
pub const FONT_SCALE_OPTIONS: [(&str, f32); 3] = [("100%", 1.0), ("115%", 1.15), ("130%", 1.3)];
pub const REFRESH_OPTIONS: [(&str, u64); 6] = [
    ("0.5 s", 500),
    ("1 s", 1_000),
    ("2 s", 2_000),
    ("3 s", 3_000),
    ("5 s", 5_000),
    ("10 s", 10_000),
];

/// Client-only appearance preferences persisted privately under XDG state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UiPreferences {
    pub font_scale: f32,
    pub refresh_ms: u64,
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            font_scale: DEFAULT_FONT_SCALE,
            refresh_ms: DEFAULT_REFRESH_MS,
        }
    }
}

pub fn parse_font_scale(label: &str) -> Option<f32> {
    let label = label.trim();
    FONT_SCALE_OPTIONS
        .iter()
        .find(|(name, _)| *name == label)
        .map(|(_, value)| *value)
}

pub fn normalize_font_scale(scale: f32) -> f32 {
    if !scale.is_finite() || scale <= 0.0 {
        return DEFAULT_FONT_SCALE;
    }
    FONT_SCALE_OPTIONS
        .iter()
        .min_by(|a, b| (a.1 - scale).abs().total_cmp(&(b.1 - scale).abs()))
        .map(|(_, value)| *value)
        .unwrap_or(DEFAULT_FONT_SCALE)
}

pub fn font_scale_label(scale: f32) -> &'static str {
    let normalized = normalize_font_scale(scale);
    FONT_SCALE_OPTIONS
        .iter()
        .find(|(_, value)| *value == normalized)
        .map(|(label, _)| *label)
        .unwrap_or("115%")
}

pub fn parse_refresh_interval(label: &str) -> Option<u64> {
    let label = label.trim();
    REFRESH_OPTIONS
        .iter()
        .find(|(name, _)| *name == label)
        .map(|(_, value)| *value)
}

pub fn normalize_refresh_ms(ms: u64) -> u64 {
    REFRESH_OPTIONS
        .iter()
        .min_by_key(|(_, value)| value.abs_diff(ms))
        .map(|(_, value)| *value)
        .unwrap_or(DEFAULT_REFRESH_MS)
}

pub fn refresh_interval_label(ms: u64) -> &'static str {
    let normalized = normalize_refresh_ms(ms);
    REFRESH_OPTIONS
        .iter()
        .find(|(_, value)| *value == normalized)
        .map(|(label, _)| *label)
        .unwrap_or("1 s")
}

pub fn parse_ui_preferences(text: &str) -> Option<UiPreferences> {
    if text.len() > 1024 {
        return None;
    }
    let mut version = None;
    let mut font_scale = None;
    let mut refresh_ms = None;
    for line in text.lines().take(16) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        match key.trim() {
            "version" => version = Some(value.trim().parse::<u32>().ok()?),
            "font_scale" => {
                let value = value.trim().parse::<f32>().ok()?;
                if !value.is_finite() || value <= 0.0 {
                    return None;
                }
                font_scale = Some(value);
            }
            "refresh_ms" => {
                let value = value.trim().parse::<u64>().ok()?;
                if value == 0 {
                    return None;
                }
                refresh_ms = Some(value);
            }
            _ => return None,
        }
    }
    if version? != 1 {
        return None;
    }
    Some(UiPreferences {
        font_scale: normalize_font_scale(font_scale?),
        refresh_ms: normalize_refresh_ms(refresh_ms?),
    })
}

pub fn format_ui_preferences(preferences: UiPreferences) -> String {
    format!(
        "version=1\nfont_scale={:.2}\nrefresh_ms={}\n",
        normalize_font_scale(preferences.font_scale),
        normalize_refresh_ms(preferences.refresh_ms)
    )
}

pub fn ui_preferences_path(state_home: &std::path::Path) -> std::path::PathBuf {
    state_home.join("ghosts-i2p/ui-preferences.conf")
}

pub fn load_ui_preferences(state_home: &std::path::Path) -> Option<UiPreferences> {
    let path = ui_preferences_path(state_home);
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > 1024 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    parse_ui_preferences(&text)
}

pub fn save_ui_preferences(
    state_home: &std::path::Path,
    preferences: UiPreferences,
) -> Result<std::path::PathBuf, String> {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };
    let dir = state_home.join("ghosts-i2p");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|error| format!("cannot create UI preference directory: {error}"))?;
    let metadata = fs::symlink_metadata(&dir)
        .map_err(|error| format!("cannot inspect UI preference directory: {error}"))?;
    if !metadata.is_dir() {
        return Err("UI preference path is not a directory".to_owned());
    }
    let path = ui_preferences_path(state_home);
    let tmp = dir.join(format!(".ui-preferences.conf.tmp.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|error| format!("cannot write UI preferences: {error}"))?;
    file.write_all(format_ui_preferences(preferences).as_bytes())
        .map_err(|error| format!("cannot write UI preferences: {error}"))?;
    let _ = file.sync_all();
    drop(file);
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &path).map_err(|error| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace UI preferences: {error}")
    })?;
    Ok(path)
}

/// Write a bounded diagnostics report with a private 0600 file and 0700 parent
/// directory under the caller-provided XDG state root.
pub fn write_diagnostics_file(
    state_home: &std::path::Path,
    generated_unix: u64,
    pid: u32,
    report: &str,
) -> Result<std::path::PathBuf, String> {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };
    if report.len() > 1_048_576 {
        return Err("diagnostics report too large".to_owned());
    }
    let dir = state_home.join("ghosts-i2p");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|error| format!("cannot create diagnostics directory: {error}"))?;
    let metadata = fs::symlink_metadata(&dir)
        .map_err(|error| format!("cannot inspect diagnostics directory: {error}"))?;
    if !metadata.is_dir() {
        return Err("diagnostics path is not a directory".to_owned());
    }
    for attempt in 0..16u32 {
        let name = if attempt == 0 {
            format!("diagnostics-{generated_unix}-{pid}.txt")
        } else {
            format!("diagnostics-{generated_unix}-{pid}-{attempt}.txt")
        };
        let path = dir.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(report.as_bytes())
                    .map_err(|error| format!("cannot write diagnostics report: {error}"))?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("cannot create diagnostics report: {error}")),
        }
    }
    Err("too many diagnostics files for this timestamp".to_owned())
}

#[derive(Debug, Default)]
pub struct DashboardModel {
    pub snapshot: Option<StateSnapshot>,
    pub netdb_page: Option<NetDbRouterPage>,
    pub logs: Vec<LogEntry>,
}

fn format_utc(seconds: u64) -> String {
    let day = seconds % 86_400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}

impl DashboardModel {
    pub fn apply_snapshot(&mut self, snapshot: StateSnapshot) {
        self.snapshot = Some(snapshot);
    }

    pub fn set_offline(&mut self) {
        self.snapshot = None;
        self.netdb_page = None;
    }

    pub fn apply_netdb_page(&mut self, page: NetDbRouterPage) {
        self.netdb_page = Some(page);
    }

    pub fn clear_netdb_page(&mut self) {
        self.netdb_page = None;
    }

    pub fn netdb_floodfills_text(&self) -> String {
        self.netdb_page
            .as_ref()
            .map(|page| page.floodfills.to_string())
            .unwrap_or_else(|| "—".to_owned())
    }

    pub fn netdb_countries_text(&self) -> String {
        self.netdb_page
            .as_ref()
            .map(|page| page.countries.to_string())
            .unwrap_or_else(|| "—".to_owned())
    }

    pub fn netdb_page_count(&self) -> u64 {
        self.netdb_page
            .as_ref()
            .map(|page| {
                if page.matched == 0 || page.limit == 0 {
                    1
                } else {
                    page.matched.div_ceil(page.limit)
                }
            })
            .unwrap_or(1)
    }

    pub fn netdb_page_text(&self) -> String {
        let Some(page) = &self.netdb_page else {
            return "No router list loaded yet.".to_owned();
        };
        if page.total == 0 {
            return "No routers are stored in the local NetDb yet.".to_owned();
        }
        if page.matched == 0 {
            return format!(
                "No known routers match the current filter · {} total known",
                page.total
            );
        }
        if page.routers.is_empty() {
            return format!(
                "No routers on this page · {} matching · {} total known",
                page.matched, page.total
            );
        }
        let start = page.offset.saturating_add(1);
        let end = page
            .offset
            .saturating_add(page.routers.len() as u64)
            .min(page.matched);
        format!(
            "Showing {start}–{end} of {} matching routers · {} total known",
            page.matched, page.total
        )
    }

    pub fn netdb_table_rows(&self) -> Vec<Vec<String>> {
        let Some(page) = &self.netdb_page else {
            return Vec::new();
        };
        page.routers
            .iter()
            .map(|router| {
                let country = if router.country == "Unknown" || router.country.is_empty() {
                    "🏳 Unknown".to_owned()
                } else if router.country_name == "Unknown" || router.country_name.is_empty() {
                    format!("{} {}", country_flag(&router.country), router.country)
                } else {
                    format!(
                        "{} {} · {}",
                        country_flag(&router.country),
                        router.country,
                        router.country_name
                    )
                };
                let role = match (router.connected, router.floodfill) {
                    (true, true) => "● Floodfill",
                    (true, false) => "● Router",
                    (false, true) => "Floodfill",
                    (false, false) => "Router",
                };
                let short_router: String = router.router.chars().take(12).collect();
                let age = if router.age_seconds >= 86_400 {
                    format!("{}d", router.age_seconds / 86_400)
                } else if router.age_seconds >= 3_600 {
                    format!("{}h", router.age_seconds / 3_600)
                } else if router.age_seconds >= 60 {
                    format!("{}m", router.age_seconds / 60)
                } else {
                    format!("{}s", router.age_seconds)
                };
                vec![
                    country,
                    if short_router.is_empty() {
                        "—".to_owned()
                    } else {
                        short_router
                    },
                    role.to_owned(),
                    if router.caps.is_empty() {
                        "—".to_owned()
                    } else {
                        router.caps.clone()
                    },
                    if router.version.is_empty() {
                        "—".to_owned()
                    } else {
                        router.version.clone()
                    },
                    if router.endpoint.is_empty() {
                        "—".to_owned()
                    } else {
                        router.endpoint.clone()
                    },
                    age,
                ]
            })
            .collect()
    }

    pub fn runtime(&self) -> Option<&RuntimeStatus> {
        self.snapshot.as_ref().map(|snapshot| &snapshot.runtime)
    }

    pub fn config(&self) -> Option<&ConfigSnapshot> {
        self.snapshot.as_ref().map(|snapshot| &snapshot.config)
    }

    pub fn transit_tunnels_text(&self) -> String {
        self.runtime()
            .map(|runtime| runtime.transit_tunnels.to_string())
            .unwrap_or_else(|| "—".to_owned())
    }

    pub fn transit_note_text(&self) -> String {
        let Some(config) = self.config() else {
            return "transit relays".to_owned();
        };
        if config.notransit {
            "disabled by config".to_owned()
        } else if config.share == 0 {
            format!("cap {} · transit share 0%", config.max_transit_tunnels)
        } else {
            format!("cap {}", config.max_transit_tunnels)
        }
    }

    pub fn services(&self) -> &[ServiceSnapshot] {
        self.snapshot
            .as_ref()
            .map(|snapshot| snapshot.services.as_slice())
            .unwrap_or(&[])
    }

    pub fn destinations(&self) -> &[ghosts_i2p_client::daemon_client::DestinationSnapshot] {
        self.snapshot
            .as_ref()
            .map(|snapshot| snapshot.destinations.as_slice())
            .unwrap_or(&[])
    }

    pub fn apply_logs(&mut self, logs: Vec<LogEntry>) {
        self.logs = logs;
        if self.logs.len() > 256 {
            let keep = self.logs.len() - 256;
            self.logs.drain(..keep);
        }
    }

    pub fn uptime_text(&self) -> String {
        let Some(runtime) = self.runtime() else {
            return "—".to_owned();
        };
        let seconds = runtime.uptime_seconds;
        if seconds >= 86_400 {
            format!(
                "{}d {}h {}m",
                seconds / 86_400,
                (seconds % 86_400) / 3600,
                (seconds % 3600) / 60
            )
        } else if seconds >= 3600 {
            format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60)
        } else if seconds >= 60 {
            format!("{}m {}s", seconds / 60, seconds % 60)
        } else {
            format!("{seconds}s")
        }
    }

    pub fn enabled_services_text(&self) -> String {
        let Some(runtime) = self.runtime() else {
            return "None".to_owned();
        };
        let mut enabled = Vec::new();
        for (on, name) in [
            (runtime.socks, "SOCKS"),
            (runtime.http_proxy, "HTTP"),
            (runtime.sam, "SAM"),
            (runtime.i2cp, "I2CP"),
        ] {
            if on {
                enabled.push(name);
            }
        }
        if enabled.is_empty() {
            "None".to_owned()
        } else {
            enabled.join(" · ")
        }
    }

    pub fn forwarders_text(&self) -> String {
        let Some(runtime) = self.runtime() else {
            return "None".to_owned();
        };
        format!(
            "TCP {} client / {} server · UDP {}",
            runtime.tcp_client_forwards, runtime.tcp_server_forwards, runtime.udp_forwarders
        )
    }

    pub fn services_list_text(&self) -> String {
        let services = self.services();
        if services.is_empty() {
            return "No client services or forwarders are configured.\n\nAdd SOCKS, HTTP, SAM, I2CP, TCP or UDP services in the daemon configuration; listener details will appear here once active.".to_owned();
        }
        let mut lines = Vec::new();
        for service in services {
            let state = if service.enabled { "●" } else { "○" };
            let mut line = format!(
                "{state} {:<18} {:<10} listen {}",
                service.name,
                service.kind,
                if service.listen.is_empty() {
                    "—"
                } else {
                    service.listen.as_str()
                }
            );
            if !service.target.is_empty() {
                line.push_str(&format!(" → {}", service.target));
            }
            line.push_str(&format!("  [{}", service.acl));
            if service.max_connections > 0 {
                line.push_str(&format!(" · max {}", service.max_connections));
            }
            line.push(']');
            lines.push(line);
        }
        lines.join("\n")
    }

    pub fn destinations_list_text(&self) -> String {
        let destinations = self.destinations();
        if destinations.is_empty() {
            return "No local destinations yet. Create one to get a destination address; private keys stay inside the daemon.\n\nPersistent destinations are saved by the daemon; transient identities are marked explicitly and never exported.".to_owned();
        }
        let mut lines = Vec::new();
        for destination in destinations {
            lines.push(format!(
                "{} {}",
                if destination.transient { "⚠" } else { "▣" },
                destination.address
            ));
            if destination.transient {
                lines.push(
                    "   TRANSIENT destination: not persisted; addresses and keys are lost on daemon restart."
                        .to_owned(),
                );
            }
            if destination.aliases.len() > 1 {
                lines.push(format!("   aliases: {}", destination.aliases.join(", ")));
            }
            if destination.leasesets.is_empty() {
                lines
                    .push("   LeaseSet: none active (build inbound tunnels or publish)".to_owned());
            } else {
                let types = destination
                    .leasesets
                    .iter()
                    .map(|lease| format!("type {} / enc {}", lease.store_type, lease.enc_type))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!(
                    "   LeaseSet: {} active ({types})",
                    destination.leasesets.len()
                ));
            }
            if destination.streams.is_empty() {
                lines.push("   streams: none".to_owned());
            } else {
                for stream in &destination.streams {
                    lines.push(format!(
                        "   stream {} → {} · sent {} / recv {}",
                        stream.id, stream.destination, stream.sent, stream.received
                    ));
                }
            }
            lines.push(String::new());
        }
        lines.push("Private key material never leaves the daemon; only public addresses, leases and stream counters are shown.".to_owned());
        lines.join("\n")
    }

    pub fn logs_text(&self) -> String {
        self.logs_text_filtered("", "", "")
    }

    pub fn logs_text_filtered(&self, level: &str, source: &str, query: &str) -> String {
        if self.logs.is_empty() {
            return "No log entries yet.\n\nDaemon startup, reload, bandwidth and NTCP2 events appear here in a bounded redacted ring buffer.".to_owned();
        }
        let level = level.trim().to_ascii_lowercase();
        let source = source.trim().to_ascii_lowercase();
        let query = query.trim().to_ascii_lowercase();
        let matching: Vec<&LogEntry> = self
            .logs
            .iter()
            .filter(|entry| {
                (level.is_empty() || entry.level.eq_ignore_ascii_case(&level))
                    && (source.is_empty() || entry.source.to_ascii_lowercase().contains(&source))
                    && (query.is_empty() || entry.message.to_ascii_lowercase().contains(&query))
            })
            .collect();
        if matching.is_empty() {
            return format!(
                "No log entries match filter (level='{level}', source='{source}', search='{query}')."
            );
        }
        let start = matching.len().saturating_sub(28);
        matching[start..]
            .iter()
            .map(|entry| {
                format!(
                    "{} {:<5} {:<10} {}",
                    format_utc(entry.time),
                    entry.level.to_uppercase(),
                    entry.source,
                    entry.message
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn country_badge_text(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "Unknown".to_owned();
        };
        let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        for peer in &snapshot.peers {
            if peer.country != "Unknown" && !peer.country.is_empty() {
                *counts.entry(peer.country.clone()).or_default() += 1;
            }
        }
        let mut ranked: Vec<(String, u64)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        match ranked.first() {
            Some((code, _)) if ranked.len() > 1 => format!("{code} +{}", ranked.len() - 1),
            Some((code, _)) => code.clone(),
            None => "Unknown".to_owned(),
        }
    }

    pub fn tunnels_list_text(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        if snapshot.tunnels.is_empty() {
            return "No tunnel entries.\n\nActive, building and inbound tunnel pool entries appear here with direction, first hop, hop count and age.".to_owned();
        }
        let mut lines = vec![format!(
            "{:<8} {:<8} {:<14} {:<4} {:>6}  {}",
            "DIR", "STATE", "FIRST HOP", "HOPS", "AGE", "ID"
        )];
        for tunnel in &snapshot.tunnels {
            let first: String = tunnel.first_hop.chars().take(12).collect();
            lines.push(format!(
                "{:<8} {:<8} {:<14} {:<4} {:>5}s  {}",
                tunnel.direction.to_uppercase(),
                tunnel.state,
                first,
                tunnel.hops,
                tunnel.age_seconds,
                if tunnel.tunnel_id == 0 {
                    "—".to_owned()
                } else {
                    tunnel.tunnel_id.to_string()
                }
            ));
        }
        lines.join("\n")
    }

    fn matching_peers<'a>(&'a self, query: &str, transport: &str) -> Option<Vec<&'a PeerSnapshot>> {
        let snapshot = self.snapshot.as_ref()?;
        let query = query.trim().to_ascii_lowercase();
        let transport = transport.trim().to_ascii_lowercase();
        Some(
            snapshot
                .peers
                .iter()
                .filter(|peer| {
                    let transport_matches =
                        transport.is_empty() || peer.transport.eq_ignore_ascii_case(&transport);
                    let query_matches = query.is_empty()
                        || [
                            peer.router.as_str(),
                            peer.transport.as_str(),
                            peer.endpoint.as_str(),
                            peer.country.as_str(),
                            peer.country_name.as_str(),
                            peer.caps.as_str(),
                            peer.version.as_str(),
                        ]
                        .iter()
                        .any(|field| field.to_ascii_lowercase().contains(&query));
                    transport_matches && query_matches
                })
                .collect(),
        )
    }

    pub fn peers_list_text(&self) -> String {
        self.peers_list_text_filtered("", "")
    }

    pub fn peers_list_text_filtered(&self, query: &str, transport: &str) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        if snapshot.peers.is_empty() {
            return "No established peers.\n\nConnected NTCP2/SSU2 sessions appear here with transport, endpoint, router hash prefix and local-only country attribution.".to_owned();
        }
        let peers = self.matching_peers(query, transport).unwrap_or_default();
        if peers.is_empty() {
            return format!(
                "No peers match filter (transport='{}', search='{}').",
                transport.trim(),
                query.trim()
            );
        }
        let mut lines = vec![format!(
            "{:<6} {:<22} {:<14} {:<4} {}",
            "TYPE", "ENDPOINT", "ROUTER", "CAPS", "COUNTRY"
        )];
        for peer in peers {
            let router: String = peer.router.chars().take(12).collect();
            let country = if peer.country == "Unknown" || peer.country.is_empty() {
                "Unknown".to_owned()
            } else if peer.country_name == "Unknown" || peer.country_name.is_empty() {
                format!("{} {}", country_flag(&peer.country), peer.country)
            } else {
                format!(
                    "{} {} · {}",
                    country_flag(&peer.country),
                    peer.country,
                    peer.country_name
                )
            };
            lines.push(format!(
                "{:<6} {:<22} {:<14} {:<4} {}",
                peer.transport.to_uppercase(),
                if peer.endpoint.is_empty() {
                    "—"
                } else {
                    peer.endpoint.as_str()
                },
                router,
                if peer.caps.is_empty() {
                    "—"
                } else {
                    peer.caps.as_str()
                },
                country
            ));
            if !peer.version.is_empty() || peer.addresses > 0 {
                let mut detail = Vec::new();
                if !peer.version.is_empty() {
                    detail.push(format!("version {}", peer.version));
                }
                if peer.addresses > 0 {
                    detail.push(format!(
                        "{} address{}",
                        peer.addresses,
                        if peer.addresses == 1 { "" } else { "es" }
                    ));
                }
                lines.push(format!("       {}", detail.join(" · ")));
            }
        }
        lines.join("\n")
    }

    pub fn tunnels_table_rows(&self) -> Vec<Vec<String>> {
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        snapshot
            .tunnels
            .iter()
            .map(|tunnel| {
                let first: String = tunnel.first_hop.chars().take(12).collect();
                vec![
                    tunnel.direction.to_uppercase(),
                    tunnel.state.clone(),
                    if first.is_empty() {
                        "—".to_owned()
                    } else {
                        first
                    },
                    tunnel.hops.to_string(),
                    format!("{}s", tunnel.age_seconds),
                    if tunnel.tunnel_id == 0 {
                        "—".to_owned()
                    } else {
                        tunnel.tunnel_id.to_string()
                    },
                ]
            })
            .collect()
    }

    pub fn peers_table_rows_filtered(&self, query: &str, transport: &str) -> Vec<Vec<String>> {
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        if snapshot.peers.is_empty() {
            return Vec::new();
        }
        let Some(peers) = self.matching_peers(query, transport) else {
            return Vec::new();
        };
        peers
            .into_iter()
            .map(|peer| {
                let router: String = peer.router.chars().take(12).collect();
                let country = if peer.country == "Unknown" || peer.country.is_empty() {
                    "Unknown".to_owned()
                } else if peer.country_name == "Unknown" || peer.country_name.is_empty() {
                    format!("{} {}", country_flag(&peer.country), peer.country)
                } else {
                    format!(
                        "{} {} · {}",
                        country_flag(&peer.country),
                        peer.country,
                        peer.country_name
                    )
                };
                let mut details = Vec::new();
                if !peer.caps.is_empty() {
                    details.push(format!("caps {}", peer.caps));
                }
                if !peer.version.is_empty() {
                    details.push(format!("v {}", peer.version));
                }
                if peer.addresses > 0 {
                    details.push(format!(
                        "{} addr{}",
                        peer.addresses,
                        if peer.addresses == 1 { "" } else { "s" }
                    ));
                }
                vec![
                    peer.transport.to_uppercase(),
                    if peer.endpoint.is_empty() {
                        "—".to_owned()
                    } else {
                        peer.endpoint.clone()
                    },
                    if router.is_empty() {
                        "—".to_owned()
                    } else {
                        router
                    },
                    country,
                    if details.is_empty() {
                        "—".to_owned()
                    } else {
                        details.join(" · ")
                    },
                ]
            })
            .collect()
    }

    pub fn country_table_status_filtered(&self, query: &str, transport: &str) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        let geoip = self.geoip_status_text();
        if snapshot.peers.is_empty() {
            return format!("{geoip} · no active peers");
        }
        let peers = self.matching_peers(query, transport).unwrap_or_default();
        if peers.is_empty() {
            return format!(
                "No peers match filter (transport='{}', search='{}').",
                transport.trim(),
                query.trim()
            );
        }
        format!("{geoip} · local-only; no DNS or clearnet lookups")
    }

    pub fn country_table_rows_filtered(&self, query: &str, transport: &str) -> Vec<Vec<String>> {
        let Some(snapshot) = &self.snapshot else {
            return Vec::new();
        };
        if snapshot.peers.is_empty() {
            return Vec::new();
        }
        let Some(peers) = self.matching_peers(query, transport) else {
            return Vec::new();
        };
        if peers.is_empty() {
            return Vec::new();
        }
        let total = peers.len() as u64;
        let mut countries: std::collections::BTreeMap<(String, String), u64> =
            std::collections::BTreeMap::new();
        let mut unknown = 0u64;
        for peer in peers {
            if peer.country == "Unknown" || peer.country.is_empty() {
                unknown += 1;
            } else {
                *countries
                    .entry((peer.country.clone(), peer.country_name.clone()))
                    .or_default() += 1;
            }
        }
        let mut ranked: Vec<((String, String), u64)> = countries.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let share = |count: u64| {
            let percent = (count * 100 + total / 2).checked_div(total).unwrap_or(0);
            format!("{percent}%")
        };
        let mut rows: Vec<Vec<String>> = ranked
            .into_iter()
            .map(|((iso, name), count)| {
                let label = if name.is_empty() || name == "Unknown" {
                    format!("{} {}", country_flag(&iso), iso)
                } else {
                    format!("{} {} · {}", country_flag(&iso), iso, name)
                };
                vec![label, count.to_string(), share(count)]
            })
            .collect();
        if unknown > 0 {
            rows.push(vec![
                "Unknown / private / reserved".to_owned(),
                unknown.to_string(),
                share(unknown),
            ]);
        }
        rows
    }

    pub fn services_table_rows(&self) -> Vec<Vec<String>> {
        self.services()
            .iter()
            .map(|service| {
                let route = match (
                    service.target.trim().is_empty(),
                    service.local_destination.trim().is_empty(),
                ) {
                    (false, false) => format!(
                        "{} ← {}",
                        service.target.trim(),
                        service.local_destination.trim()
                    ),
                    (false, true) => service.target.trim().to_owned(),
                    (true, false) => format!("local {}", service.local_destination.trim()),
                    (true, true) => "—".to_owned(),
                };
                let acl = if service.allowed_peers.is_empty() {
                    if service.acl.is_empty() {
                        "—".to_owned()
                    } else {
                        service.acl.clone()
                    }
                } else if service.acl.is_empty() {
                    format!("{} allowed peers", service.allowed_peers.len())
                } else {
                    format!(
                        "{} · {} allowed peers",
                        service.acl,
                        service.allowed_peers.len()
                    )
                };
                vec![
                    if service.enabled { "On" } else { "Off" }.to_owned(),
                    service.kind.clone(),
                    service.name.clone(),
                    if service.listen.is_empty() {
                        "—".to_owned()
                    } else {
                        service.listen.clone()
                    },
                    route,
                    if service.max_connections > 0 {
                        service.max_connections.to_string()
                    } else {
                        "—".to_owned()
                    },
                    acl,
                ]
            })
            .collect()
    }

    pub fn destinations_table_rows(&self) -> Vec<Vec<String>> {
        self.destinations()
            .iter()
            .map(|destination| {
                let leasesets = if destination.leasesets.is_empty() {
                    "None".to_owned()
                } else {
                    let types = destination
                        .leasesets
                        .iter()
                        .map(|lease| format!("type {} / enc {}", lease.store_type, lease.enc_type))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{} active ({types})", destination.leasesets.len())
                };
                vec![
                    if destination.transient {
                        "Transient"
                    } else {
                        "Persistent"
                    }
                    .to_owned(),
                    destination.address.clone(),
                    if destination.aliases.is_empty() {
                        "—".to_owned()
                    } else {
                        destination.aliases.join(", ")
                    },
                    leasesets,
                    if destination.streams.is_empty() {
                        "None".to_owned()
                    } else {
                        format!("{} active", destination.streams.len())
                    },
                ]
            })
            .collect()
    }

    pub fn streams_table_rows(&self) -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        for destination in self.destinations() {
            for stream in &destination.streams {
                rows.push(vec![
                    destination.address.clone(),
                    stream.id.to_string(),
                    if stream.destination.is_empty() {
                        "—".to_owned()
                    } else {
                        stream.destination.clone()
                    },
                    format!("{} B", stream.sent),
                    format!("{} B", stream.received),
                ]);
            }
        }
        rows
    }

    pub fn logs_table_rows_filtered(
        &self,
        level: &str,
        source: &str,
        query: &str,
    ) -> Vec<Vec<String>> {
        let level = level.trim().to_ascii_lowercase();
        let source = source.trim().to_ascii_lowercase();
        let query = query.trim().to_ascii_lowercase();
        let matching: Vec<&LogEntry> = self
            .logs
            .iter()
            .filter(|entry| {
                (level.is_empty() || entry.level.eq_ignore_ascii_case(&level))
                    && (source.is_empty() || entry.source.to_ascii_lowercase().contains(&source))
                    && (query.is_empty() || entry.message.to_ascii_lowercase().contains(&query))
            })
            .collect();
        if matching.is_empty() {
            return Vec::new();
        }
        let start = matching.len().saturating_sub(28);
        matching[start..]
            .iter()
            .rev()
            .map(|entry| {
                vec![
                    format_utc(entry.time),
                    entry.level.to_uppercase(),
                    entry.source.clone(),
                    entry.message.clone(),
                ]
            })
            .collect()
    }

    pub fn geoip_status_text(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "GeoIP: no daemon snapshot".to_owned();
        };
        let geoip = &snapshot.geoip;
        if !geoip.configured {
            return "GeoIP: not configured (offline dataset optional)".to_owned();
        }
        if geoip.loaded {
            let mut status = format!(
                "GeoIP: loaded · {} prefixes · {} countries",
                geoip.prefixes, geoip.countries
            );
            if geoip.message.contains("DB-IP") {
                status.push_str(" · DB-IP Lite (CC BY 4.0)");
            }
            status
        } else if geoip.message.is_empty() {
            "GeoIP: configured but unavailable".to_owned()
        } else {
            format!("GeoIP: unavailable · {}", geoip.message)
        }
    }

    pub fn country_summary_text(&self) -> String {
        self.country_summary_text_filtered("", "")
    }

    pub fn country_summary_text_filtered(&self, query: &str, transport: &str) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        if snapshot.peers.is_empty() {
            return format!(
                "{}\n\nNo active peers to attribute.\n\nCountry attribution is local-only (bundled DB-IP Lite data or an operator-supplied offline dataset); no DNS or clearnet lookups are performed.",
                self.geoip_status_text()
            );
        }
        let peers = self.matching_peers(query, transport).unwrap_or_default();
        if peers.is_empty() {
            return format!(
                "No peers match filter (transport='{}', search='{}').",
                transport.trim(),
                query.trim()
            );
        }
        let mut countries: std::collections::BTreeMap<(String, String), u64> =
            std::collections::BTreeMap::new();
        let mut unknown = 0u64;
        for peer in peers {
            if peer.country == "Unknown" || peer.country.is_empty() {
                unknown += 1;
            } else {
                *countries
                    .entry((peer.country.clone(), peer.country_name.clone()))
                    .or_default() += 1;
            }
        }
        let mut ranked: Vec<((String, String), u64)> = countries.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let max_count = ranked.first().map_or(1, |(_, count)| (*count).max(1));
        let mut lines = vec![self.geoip_status_text(), String::new()];
        for ((iso, name), count) in ranked.iter().take(8) {
            let filled = ((*count * 10).div_ceil(max_count) as usize).clamp(1, 10);
            let bar = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));
            lines.push(format!(
                "{} {iso:<2}{name:<22}{bar} {count} peer{}",
                country_flag(iso),
                if *count == 1 { "" } else { "s" }
            ));
        }
        if ranked.len() > 8 {
            lines.push(format!("+{} more countries", ranked.len() - 8));
        }
        if unknown > 0 {
            lines.push(format!("Unknown / private / reserved: {unknown}"));
        }
        lines.push(String::new());
        lines.push(
            "Local-only offline attribution; no DNS or clearnet lookups. Destinations are never geolocated."
                .to_owned(),
        );
        lines.join("\n")
    }

    /// Build a bounded local diagnostics report from public snapshot data and
    /// redacted daemon logs. Private key material never enters the UI model.
    pub fn diagnostics_report(&self, info: Option<&RouterInfo>, generated_unix: u64) -> String {
        let mut out = String::new();
        out.push_str("Ghosts-I2P diagnostics (redacted)\n");
        out.push_str(&format!("generated_unix={generated_unix}\n"));
        if let Some(info) = info {
            out.push_str(&format!(
                "daemon_version={}\ndaemon_status={}\ndaemon_uptime_seconds={}\n",
                info.version, info.status, info.uptime_seconds
            ));
        }
        let Some(snapshot) = &self.snapshot else {
            out.push_str("daemon_state=offline\n");
            out.push_str(
                "\n-- redacted: private keys, passwords and raw key material are never present --\n",
            );
            return out;
        };
        let runtime = &snapshot.runtime;
        let config = &snapshot.config;
        out.push_str("\n[router]\n");
        out.push_str(&format!("revision={}\n", snapshot.revision));
        out.push_str(&format!("network={}\n", runtime.network));
        out.push_str(&format!("descriptor_bytes={}\n", runtime.descriptor_bytes));
        out.push_str(&format!("peers={}\n", runtime.peers));
        out.push_str(&format!("ntcp_connections={}\n", runtime.ntcp_connections));
        out.push_str(&format!("ssu2_enabled={}\n", runtime.ssu2_enabled));
        out.push_str(&format!("outbound_tunnels={}\n", runtime.outbound_tunnels));
        out.push_str(&format!(
            "outbound_tunnel_pending={}\n",
            runtime.outbound_tunnel_pending
        ));
        out.push_str(&format!("inbound_tunnels={}\n", runtime.inbound_tunnels));
        out.push_str(&format!(
            "inbound_tunnel_pending={}\n",
            runtime.inbound_tunnel_pending
        ));
        out.push_str(&format!("netdb_routers={}\n", runtime.netdb_routers));
        out.push_str(&format!("streams={}\n", runtime.streams));
        out.push_str(&format!(
            "client_connections={}\n",
            runtime.client_connections
        ));
        out.push_str(&format!("client_listeners={}\n", runtime.client_listeners));
        out.push_str(&format!("bandwidth_kbps={}\n", runtime.bandwidth_kbps));
        out.push_str(&format!("transit_tunnels={}\n", runtime.transit_tunnels));
        out.push_str(&format!(
            "address_book_entries={}\n",
            runtime.address_book_entries
        ));
        out.push_str("\n[config]\n");
        out.push_str(&format!("log_level={}\n", config.log_level));
        out.push_str(&format!("share={}\n", config.share));
        out.push_str(&format!("ntp_enabled={}\n", config.ntp_enabled));
        out.push_str(&format!(
            "ntp_interval_hours={}\n",
            config.ntp_interval_hours
        ));
        out.push_str(&format!(
            "config_path_configured={}\n",
            config.config_path_configured
        ));
        out.push_str(&format!("port={}\n", config.port));
        out.push_str(&format!("ipv4={}\n", config.ipv4));
        out.push_str(&format!("ipv6={}\n", config.ipv6));
        out.push_str(&format!("persist_profiles={}\n", config.persist_profiles));
        out.push_str(&format!(
            "persist_addressbook={}\n",
            config.persist_addressbook
        ));
        out.push_str(&format!(
            "persist_netdb_interval_seconds={}\n",
            config.persist_netdb_interval_seconds
        ));
        out.push_str(&format!("trust_enabled={}\n", config.trust_enabled));
        out.push_str(&format!("trust_hidden={}\n", config.trust_hidden));
        out.push_str(&format!(
            "trusted_router_count={}\n",
            config.trust_routers.len()
        ));
        out.push_str(&format!("family={}\n", config.family));
        out.push_str(&format!("trust_family={}\n", config.trust_family));
        out.push_str(&format!("notransit={}\n", config.notransit));
        out.push_str(&format!(
            "max_transit_tunnels={}\n",
            config.max_transit_tunnels
        ));
        out.push_str(&format!("ntp_from_peers={}\n", config.ntp_from_peers));
        out.push_str(&format!(
            "addressbook_enabled={}\n",
            config.addressbook_enabled
        ));
        out.push_str(&format!("httpproxy_enabled={}\n", config.httpproxy_enabled));
        out.push_str(&format!(
            "socksproxy_enabled={}\n",
            config.socksproxy_enabled
        ));
        out.push_str(&format!("http_enabled={}\n", config.http_enabled));
        out.push_str(&format!("sam_enabled={}\n", config.sam_enabled));
        out.push_str(&format!("i2cp_enabled={}\n", config.i2cp_enabled));
        out.push_str(&format!("httpproxy_enabled={}\n", config.httpproxy_enabled));
        out.push_str(&format!("httpproxy_address={}\n", config.httpproxy_address));
        out.push_str(&format!("httpproxy_port={}\n", config.httpproxy_port));
        out.push_str(&format!(
            "socksproxy_enabled={}\n",
            config.socksproxy_enabled
        ));
        out.push_str(&format!(
            "socksproxy_address={}\n",
            config.socksproxy_address
        ));
        out.push_str(&format!("socksproxy_port={}\n", config.socksproxy_port));
        out.push_str(&format!("http_enabled={}\n", config.http_enabled));
        out.push_str(&format!("http_address={}\n", config.http_address));
        out.push_str(&format!("http_port={}\n", config.http_port));
        out.push_str(&format!("http_auth={}\n", config.http_auth));
        out.push_str(&format!(
            "http_strict_headers={}\n",
            config.http_strict_headers
        ));
        out.push_str(&format!("http_hostname={}\n", config.http_hostname));
        out.push_str(&format!("http_webroot={}\n", config.http_webroot));
        out.push_str(&format!("http_lang={}\n", config.http_lang));
        out.push_str(&format!(
            "http_show_total_tcsr={}\n",
            config.http_show_total_tcsr
        ));
        out.push_str(&format!("http_theme={}\n", config.http_theme));
        out.push_str(&format!("http_password_set={}\n", config.http_password_set));
        out.push_str(&format!(
            "i2pcontrol_enabled={}\n",
            config.i2pcontrol_enabled
        ));
        out.push_str(&format!(
            "i2pcontrol_address={}\n",
            config.i2pcontrol_address
        ));
        out.push_str(&format!("i2pcontrol_port={}\n", config.i2pcontrol_port));
        out.push_str(&format!(
            "i2pcontrol_cert_configured={}\n",
            !config.i2pcontrol_cert.is_empty()
        ));
        out.push_str(&format!(
            "i2pcontrol_key_configured={}\n",
            !config.i2pcontrol_key.is_empty()
        ));
        out.push_str(&format!(
            "i2pcontrol_password_set={}\n",
            config.i2pcontrol_password_set
        ));
        out.push_str(&format!(
            "certs_dir_configured={}\n",
            !config.certs_dir.is_empty()
        ));
        out.push_str(&format!(
            "precomputation_elgamal={}\n",
            config.precomputation_elgamal
        ));
        out.push_str(&format!("floodfill={}\n", config.floodfill));
        out.push_str(&format!(
            "exploratory_outbound_length={}\n",
            config.exploratory_outbound_length
        ));
        out.push_str(&format!(
            "exploratory_outbound_quantity={}\n",
            config.exploratory_outbound_quantity
        ));
        out.push_str(&format!(
            "exploratory_inbound_length={}\n",
            config.exploratory_inbound_length
        ));
        out.push_str(&format!(
            "exploratory_inbound_quantity={}\n",
            config.exploratory_inbound_quantity
        ));
        out.push_str(&format!(
            "httpproxy_inbound_length={}\n",
            config.httpproxy_inbound_length
        ));
        out.push_str(&format!(
            "httpproxy_outbound_length={}\n",
            config.httpproxy_outbound_length
        ));
        out.push_str(&format!(
            "httpproxy_inbound_quantity={}\n",
            config.httpproxy_inbound_quantity
        ));
        out.push_str(&format!(
            "httpproxy_outbound_quantity={}\n",
            config.httpproxy_outbound_quantity
        ));
        out.push_str(&format!("httpproxy_profile={}\n", config.httpproxy_profile));
        out.push_str(&format!(
            "httpproxy_max_window={}\n",
            config.httpproxy_max_window
        ));
        out.push_str(&format!(
            "httpproxy_close_idle_ms={}\n",
            config.httpproxy_close_idle_ms
        ));
        out.push_str(&format!(
            "httpproxy_new_dest_on_resume={}\n",
            config.httpproxy_new_dest_on_resume
        ));
        out.push_str(&format!(
            "socksproxy_inbound_length={}\n",
            config.socksproxy_inbound_length
        ));
        out.push_str(&format!(
            "socksproxy_outbound_length={}\n",
            config.socksproxy_outbound_length
        ));
        out.push_str(&format!(
            "socksproxy_inbound_quantity={}\n",
            config.socksproxy_inbound_quantity
        ));
        out.push_str(&format!(
            "socksproxy_outbound_quantity={}\n",
            config.socksproxy_outbound_quantity
        ));
        out.push_str(&format!(
            "socksproxy_profile={}\n",
            config.socksproxy_profile
        ));
        out.push_str(&format!(
            "socksproxy_max_window={}\n",
            config.socksproxy_max_window
        ));
        out.push_str(&format!(
            "socksproxy_close_idle_ms={}\n",
            config.socksproxy_close_idle_ms
        ));
        out.push_str(&format!(
            "socksproxy_new_dest_on_resume={}\n",
            config.socksproxy_new_dest_on_resume
        ));
        out.push_str(&format!(
            "shareddest_inbound_length={}\n",
            config.shareddest_inbound_length
        ));
        out.push_str(&format!(
            "shareddest_outbound_length={}\n",
            config.shareddest_outbound_length
        ));
        out.push_str(&format!(
            "shareddest_inbound_quantity={}\n",
            config.shareddest_inbound_quantity
        ));
        out.push_str(&format!(
            "shareddest_outbound_quantity={}\n",
            config.shareddest_outbound_quantity
        ));
        out.push_str(&format!(
            "shareddest_profile={}\n",
            config.shareddest_profile
        ));
        out.push_str("\n[services]\n");
        out.push_str(&self.services_list_text());
        out.push_str("\n\n[destinations]\n");
        out.push_str(&self.destinations_list_text());
        out.push_str("\n\n[geoip]\n");
        out.push_str(&self.geoip_status_text());
        out.push_str("\n\n[peers]\n");
        out.push_str(&self.peers_list_text());
        out.push_str("\n\n[countries]\n");
        out.push_str(&self.country_summary_text());
        out.push_str("\n\n[tunnels]\n");
        out.push_str(&self.tunnels_list_text());
        out.push_str("\n\n[logs]\n");
        out.push_str(&self.logs_text());
        out.push_str(
            "\n-- redacted: private keys, passwords and raw key material are never present --\n",
        );
        out
    }

    pub fn config_reload_note(&self) -> String {
        let Some(config) = self.config() else {
            return String::new();
        };
        match config.last_reload_ok {
            Some(true) => format!("Reload OK · {}", config.last_reload_message),
            Some(false) => format!("Reload rejected · {}", config.last_reload_message),
            None => "No reload requested yet".to_owned(),
        }
    }

    pub fn config_apply_note(&self) -> String {
        let Some(config) = self.config() else {
            return String::new();
        };
        match config.last_apply_ok {
            Some(true) => format!("Apply OK · {}", config.last_apply_message),
            Some(false) => format!("Apply rejected · {}", config.last_apply_message),
            None => "No apply requested yet".to_owned(),
        }
    }

    pub fn tunnel_config_text(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        let config = &snapshot.tunnel_config;
        if !config.configured {
            return "No tunconf file configured in main config.\nSet tunconf=/path/to/tunnels.conf and restart the daemon to manage client/server sections here."
                .to_owned();
        }
        let mut out = String::from("Managed tunconf sections (writes require daemon restart):\n");
        if config.sections.is_empty() {
            out.push_str("  (no client or server sections)\n");
        } else {
            for section in config.sections.iter().take(64) {
                out.push_str(&format!(
                    "  {} [{}]: {}\n",
                    section.name, section.kind, section.summary
                ));
            }
        }
        if let Some(ok) = config.last_ok {
            out.push_str(&format!(
                "Last file change: {} · {}\n",
                if ok { "saved" } else { "rejected" },
                config.last_message
            ));
        }
        out.trim_end().to_owned()
    }

    pub fn runtime_policy_text(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        let config = &snapshot.config;
        let on_off = |enabled: bool| if enabled { "enabled" } else { "disabled" };
        format!(
            "Listeners: HTTP proxy {} · SOCKS proxy {} · Web console {} · SAM {} · I2CP {} · I2PControl {}\nControl listener: {}:{} · cert {} · key {} · certs dir {}\nPolicy: address book {} · NTP from peers {} · ElGamal precompute {} · floodfill {}\nGeoIP: {}\nConfig file: {}",
            on_off(config.httpproxy_enabled),
            on_off(config.socksproxy_enabled),
            on_off(config.http_enabled),
            on_off(config.sam_enabled),
            on_off(config.i2cp_enabled),
            on_off(config.i2pcontrol_enabled),
            config.i2pcontrol_address,
            config.i2pcontrol_port,
            config.i2pcontrol_cert,
            config.i2pcontrol_key,
            if config.certs_dir.is_empty() {
                "not configured"
            } else {
                config.certs_dir.as_str()
            },
            on_off(config.addressbook_enabled),
            on_off(config.ntp_from_peers),
            on_off(config.precomputation_elgamal),
            on_off(config.floodfill),
            self.geoip_status_text(),
            if config.config_path_configured {
                "configured"
            } else {
                "not configured"
            }
        )
    }

    /// Redacted status for the write-only listener password fields.
    pub fn credential_status_text(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return "No daemon snapshot loaded.".to_owned();
        };
        let config = &snapshot.config;
        format!(
            "Current state: web console password {} · I2PControl password {}. Entering a new value replaces it; blank keeps it unchanged. Secrets are never returned by ConfigGet, logs or diagnostics.",
            if config.http_password_set {
                "set"
            } else {
                "not set"
            },
            if config.i2pcontrol_password_set {
                "set"
            } else {
                "not set"
            }
        )
    }
}

fn benchmark_snapshot(peers: u64) -> StateSnapshot {
    StateSnapshot {
        revision: 42,
        runtime: RuntimeStatus {
            version: "0.1.0-dev".into(),
            status: "live".into(),
            uptime_seconds: 86_400,
            network: 2,
            descriptor_bytes: 1_024,
            peers,
            ntcp_connections: peers / 2,
            outbound_tunnels: 16,
            outbound_tunnel_pending: 2,
            inbound_tunnels: 16,
            inbound_tunnel_pending: 2,
            netdb_routers: 512,
            streams: 8,
            client_connections: 4,
            client_listeners: 4,
            socks: true,
            http_proxy: true,
            sam: true,
            i2cp: false,
            tcp_client_forwards: 1,
            tcp_server_forwards: 1,
            udp_forwarders: 1,
            address_book_entries: 12,
            ssu2_enabled: true,
            bandwidth_kbps: 256,
            transit_tunnels: 5,
        },
        config: ConfigSnapshot {
            bandwidth_kbps: 256,
            log_level: "info".into(),
            share: 80,
            ntp_enabled: true,
            ntp_interval_hours: 72,
            ntp_servers: vec![
                "127.0.0.2:123".into(),
                "127.0.0.3:123".into(),
                "127.0.0.4:123".into(),
            ],
            config_path_configured: true,
            port: 4567,
            ipv4: true,
            ipv6: false,
            nat: true,
            upnp_enabled: true,
            upnp_name: "I2Pd".into(),
            host: String::new(),
            ntcp2_enabled: true,
            ntcp2_published: true,
            ntcp2_port: 0,
            ssu2_enabled: true,
            ssu2_published: true,
            ssu2_port: 0,
            sam_address: "127.0.0.1".into(),
            sam_port: 7656,
            sam_udp_port: 0,
            bob_enabled: false,
            bob_address: "127.0.0.1".into(),
            bob_port: 2827,
            i2cp_address: "127.0.0.1".into(),
            i2cp_port: 7654,
            persist_profiles: true,
            persist_addressbook: true,
            persist_netdb_interval_seconds: 60,
            trust_enabled: false,
            trust_hidden: false,
            trust_routers: Vec::new(),
            family: String::new(),
            trust_family: String::new(),
            notransit: false,
            max_transit_tunnels: 25_000,
            ntp_from_peers: true,
            addressbook_enabled: true,
            httpproxy_enabled: true,
            httpproxy_address: "127.0.0.1".into(),
            httpproxy_port: 4444,
            socksproxy_enabled: true,
            socksproxy_address: "127.0.0.1".into(),
            socksproxy_port: 4447,
            http_enabled: false,
            http_address: "127.0.0.1".into(),
            http_port: 7070,
            http_auth: false,
            http_user: "i2pd".into(),
            http_strict_headers: true,
            http_hostname: "localhost".into(),
            http_webroot: "/".into(),
            http_lang: "english".into(),
            http_show_total_tcsr: false,
            http_theme: "light".into(),
            http_password_set: false,
            i2pcontrol_password_set: false,
            sam_enabled: true,
            i2cp_enabled: false,
            i2pcontrol_enabled: false,
            i2pcontrol_address: "127.0.0.1".into(),
            i2pcontrol_port: 7650,
            i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
            i2pcontrol_key: "i2pcontrol.key.pem".into(),
            certs_dir: String::new(),
            precomputation_elgamal: false,
            floodfill: false,
            exploratory_outbound_length: 2,
            exploratory_outbound_quantity: 3,
            exploratory_inbound_length: 2,
            exploratory_inbound_quantity: 3,
            httpproxy_inbound_length: 3,
            httpproxy_outbound_length: 3,
            httpproxy_inbound_quantity: 5,
            httpproxy_outbound_quantity: 5,
            httpproxy_profile: 1,
            httpproxy_max_window: 512,
            httpproxy_close_idle_ms: 0,
            httpproxy_new_dest_on_resume: false,
            socksproxy_inbound_length: 3,
            socksproxy_outbound_length: 3,
            socksproxy_inbound_quantity: 5,
            socksproxy_outbound_quantity: 5,
            socksproxy_profile: 1,
            socksproxy_max_window: 512,
            socksproxy_close_idle_ms: 0,
            socksproxy_new_dest_on_resume: false,
            shareddest_inbound_length: 3,
            shareddest_outbound_length: 3,
            shareddest_inbound_quantity: 3,
            shareddest_outbound_quantity: 3,
            shareddest_profile: 2,
            last_reload_ok: Some(true),
            last_reload_message: "configuration applied".into(),
            last_apply_ok: Some(true),
            last_apply_message: "configuration applied and saved".into(),
        },
        tunnel_config: ghosts_i2p_client::daemon_client::TunnelConfigSnapshot {
            configured: true,
            sections: vec![TunnelConfigSectionSnapshot {
                name: "web".into(),
                kind: "client".into(),
                summary: "client 127.0.0.1:16668 -> example.i2p:80 keys=transient".into(),
            }],
            last_ok: Some(true),
            last_message: "tunnel section web updated; restart required".into(),
        },
        services: (0..4)
            .map(|index| ServiceSnapshot {
                name: format!("service-{index}"),
                kind: ["socks", "http", "sam", "tcp-client"][index % 4].into(),
                enabled: index % 2 == 0,
                listen: format!("127.0.0.1:{}", 4447 + index),
                local_destination: "site.i2p".into(),
                target: if index == 3 {
                    "remote.i2p:80".into()
                } else {
                    String::new()
                },
                acl: "local service".into(),
                max_connections: 64,
                allowed_peers: Vec::new(),
            })
            .collect(),
        peers: (0..peers)
            .map(|index| PeerSnapshot {
                router: format!("{:064x}", index + 1),
                transport: if index % 2 == 0 { "ssu2" } else { "ntcp2" }.into(),
                endpoint: format!("192.0.2.{}:{}", (index % 250) + 1, 4567),
                country: match index % 4 {
                    0 => "US",
                    1 => "DE",
                    2 => "JP",
                    _ => "Unknown",
                }
                .into(),
                country_name: match index % 4 {
                    0 => "United States",
                    1 => "Germany",
                    2 => "Japan",
                    _ => "Unknown",
                }
                .into(),
                caps: if index % 3 == 0 {
                    "R".into()
                } else {
                    "fR".into()
                },
                version: "0.9.71".into(),
                addresses: 2,
            })
            .collect(),
        destinations: (0..4)
            .map(
                |index| ghosts_i2p_client::daemon_client::DestinationSnapshot {
                    address: format!("site{index}.i2p"),
                    aliases: vec![format!("site{index}.i2p"), format!("{index:052x}.b32.i2p")],
                    transient: false,
                    leasesets: vec![ghosts_i2p_client::daemon_client::LeaseSetSnapshot {
                        address: format!("{index:052x}.b32.i2p"),
                        store_type: 3,
                        enc_type: 4,
                    }],
                    streams: (0..2)
                        .map(|stream| ghosts_i2p_client::daemon_client::StreamSnapshot {
                            id: index * 2 + stream + 1,
                            destination: "remote.b32.i2p".into(),
                            sent: 100 + index,
                            received: 200 + stream,
                        })
                        .collect(),
                },
            )
            .collect(),
        geoip: ghosts_i2p_client::daemon_client::GeoIpSnapshot {
            configured: true,
            loaded: true,
            prefixes: 512,
            countries: 96,
            message: "Offline GeoIP dataset loaded".into(),
        },
        tunnels: (0..32)
            .map(|index| ghosts_i2p_client::daemon_client::TunnelSnapshot {
                direction: if index < 16 { "outbound" } else { "inbound" }.into(),
                state: if index % 4 == 0 { "building" } else { "active" }.into(),
                first_hop: format!("{:064x}", index + 100),
                hops: 2,
                age_seconds: 30 + index as u64,
                tunnel_id: if index % 4 == 0 {
                    0
                } else {
                    1000 + index as u64
                },
            })
            .collect(),
    }
}

fn benchmark_logs() -> Vec<LogEntry> {
    (0..64)
        .map(|index| LogEntry {
            time: 86_000 + index as u64,
            level: if index % 4 == 0 { "warn" } else { "info" }.into(),
            source: if index % 2 == 0 { "router" } else { "peer" }.into(),
            message: format!("bounded benchmark log entry {index} with destination site.i2p"),
        })
        .collect()
}

fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("VmRSS:")
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
    })
}

/// Repeatable headless benchmark for the UI worker/model data path. This does
/// not include GPU present/frame timing; it measures snapshot ingestion,
/// formatting/filtering work and process RSS so regressions can be tracked
/// without a display session.
pub fn run_benchmark(iterations: usize) -> String {
    use std::time::Instant;
    let iterations = iterations.max(1);
    let template = benchmark_snapshot(64);
    let logs = benchmark_logs();
    let mut model = DashboardModel::default();
    let start = Instant::now();
    for _ in 0..iterations {
        model.apply_snapshot(std::hint::black_box(template.clone()));
    }
    let apply_ms = start.elapsed().as_secs_f64() * 1_000.0 / iterations as f64;
    model.apply_snapshot(template);
    model.apply_logs(logs);
    let start = Instant::now();
    let mut checksum = 0usize;
    for _ in 0..iterations {
        checksum += std::hint::black_box(model.peers_list_text_filtered("", "").len());
        checksum += std::hint::black_box(model.country_summary_text().len());
        checksum += std::hint::black_box(model.tunnels_list_text().len());
        checksum += std::hint::black_box(model.destinations_list_text().len());
        checksum += std::hint::black_box(model.services_list_text().len());
        checksum +=
            std::hint::black_box(model.logs_text_filtered("warn", "config", "site.i2p").len());
    }
    let format_ms = start.elapsed().as_secs_f64() * 1_000.0 / iterations as f64;
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = std::hint::black_box(model.peers_list_text_filtered("DE", "ssu2").len());
    }
    let peers_filter_ms = start.elapsed().as_secs_f64() * 1_000.0 / iterations as f64;
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = std::hint::black_box(model.logs_text_filtered("warn", "config", "site.i2p").len());
    }
    let logs_filter_ms = start.elapsed().as_secs_f64() * 1_000.0 / iterations as f64;
    let rss = rss_kib()
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unavailable".to_owned());
    format!(
        "ghosts-i2p-ui model benchmark (iterations={iterations})\nsnapshot_apply_ms={apply_ms:.4}\nfull_view_format_ms={format_ms:.4}\npeers_filter_ms={peers_filter_ms:.4}\nlogs_filter_ms={logs_filter_ms:.4}\nrss_kib={rss}\noutput_checksum={checksum}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghosts_i2p_client::daemon_client::{PeerSnapshot, ServiceSnapshot};

    fn snapshot(peers: u64, netdb: u64, outbound: u64, inbound: u64) -> StateSnapshot {
        StateSnapshot {
            revision: 1,
            runtime: RuntimeStatus {
                version: "0.1.0-dev".into(),
                status: "live".into(),
                uptime_seconds: 3_661,
                network: 2,
                descriptor_bytes: 900,
                peers,
                ntcp_connections: 1,
                outbound_tunnels: outbound,
                outbound_tunnel_pending: 0,
                inbound_tunnels: inbound,
                inbound_tunnel_pending: 0,
                netdb_routers: netdb,
                streams: 2,
                client_connections: 1,
                client_listeners: 2,
                socks: true,
                http_proxy: false,
                sam: true,
                i2cp: false,
                tcp_client_forwards: 1,
                tcp_server_forwards: 0,
                udp_forwarders: 1,
                address_book_entries: 2,
                ssu2_enabled: true,
                bandwidth_kbps: 64,
                transit_tunnels: 5,
            },
            config: ConfigSnapshot {
                bandwidth_kbps: 64,
                log_level: "info".into(),
                share: 50,
                ntp_enabled: true,
                ntp_interval_hours: 24,
                ntp_servers: vec!["127.0.0.2:123".into()],
                config_path_configured: true,
                port: 4567,
                ipv4: true,
                ipv6: false,
                nat: true,
                upnp_enabled: true,
                upnp_name: "I2Pd".into(),
                host: String::new(),
                ntcp2_enabled: true,
                ntcp2_published: true,
                ntcp2_port: 0,
                ssu2_enabled: true,
                ssu2_published: true,
                ssu2_port: 0,
                sam_address: "127.0.0.1".into(),
                sam_port: 7656,
                sam_udp_port: 0,
                bob_enabled: false,
                bob_address: "127.0.0.1".into(),
                bob_port: 2827,
                i2cp_address: "127.0.0.1".into(),
                i2cp_port: 7654,
                persist_profiles: true,
                persist_addressbook: true,
                persist_netdb_interval_seconds: 60,
                trust_enabled: false,
                trust_hidden: false,
                trust_routers: Vec::new(),
                family: String::new(),
                trust_family: String::new(),
                notransit: false,
                max_transit_tunnels: 25_000,
                ntp_from_peers: true,
                addressbook_enabled: true,
                httpproxy_enabled: true,
                httpproxy_address: "127.0.0.1".into(),
                httpproxy_port: 4444,
                socksproxy_enabled: true,
                socksproxy_address: "127.0.0.1".into(),
                socksproxy_port: 4447,
                http_enabled: false,
                http_address: "127.0.0.1".into(),
                http_port: 7070,
                http_auth: false,
                http_user: "i2pd".into(),
                http_strict_headers: true,
                http_hostname: "localhost".into(),
                http_webroot: "/".into(),
                http_lang: "english".into(),
                http_show_total_tcsr: false,
                http_theme: "light".into(),
                http_password_set: false,
                i2pcontrol_password_set: false,
                sam_enabled: true,
                i2cp_enabled: false,
                i2pcontrol_enabled: false,
                i2pcontrol_address: "127.0.0.1".into(),
                i2pcontrol_port: 7650,
                i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
                i2pcontrol_key: "i2pcontrol.key.pem".into(),
                certs_dir: String::new(),
                precomputation_elgamal: false,
                floodfill: false,
                exploratory_outbound_length: 2,
                exploratory_outbound_quantity: 3,
                exploratory_inbound_length: 2,
                exploratory_inbound_quantity: 3,
                httpproxy_inbound_length: 3,
                httpproxy_outbound_length: 3,
                httpproxy_inbound_quantity: 5,
                httpproxy_outbound_quantity: 5,
                httpproxy_profile: 1,
                httpproxy_max_window: 512,
                httpproxy_close_idle_ms: 0,
                httpproxy_new_dest_on_resume: false,
                socksproxy_inbound_length: 3,
                socksproxy_outbound_length: 3,
                socksproxy_inbound_quantity: 5,
                socksproxy_outbound_quantity: 5,
                socksproxy_profile: 1,
                socksproxy_max_window: 512,
                socksproxy_close_idle_ms: 0,
                socksproxy_new_dest_on_resume: false,
                shareddest_inbound_length: 3,
                shareddest_outbound_length: 3,
                shareddest_inbound_quantity: 3,
                shareddest_outbound_quantity: 3,
                shareddest_profile: 2,
                last_reload_ok: Some(true),
                last_reload_message: "configuration applied".into(),
                last_apply_ok: Some(true),
                last_apply_message: "configuration applied and saved".into(),
            },
            tunnel_config: ghosts_i2p_client::daemon_client::TunnelConfigSnapshot {
                configured: true,
                sections: vec![TunnelConfigSectionSnapshot {
                    name: "web".into(),
                    kind: "client".into(),
                    summary: "client 127.0.0.1:16668 -> example.i2p:80 keys=transient".into(),
                }],
                last_ok: Some(true),
                last_message: "tunnel section web updated; restart required".into(),
            },
            services: vec![ServiceSnapshot {
                name: "SOCKS".into(),
                kind: "socks".into(),
                enabled: true,
                listen: "127.0.0.1:4447".into(),
                local_destination: "site.i2p".into(),
                target: String::new(),
                acl: "local service".into(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            }],
            tunnels: vec![ghosts_i2p_client::daemon_client::TunnelSnapshot {
                direction: "outbound".into(),
                state: "active".into(),
                first_hop: "deadbeef".into(),
                hops: 2,
                age_seconds: 30,
                tunnel_id: 0,
            }],
            destinations: vec![ghosts_i2p_client::daemon_client::DestinationSnapshot {
                address: "site.i2p".into(),
                aliases: vec!["site.i2p".into(), "abcdef.b32.i2p".into()],
                transient: true,
                leasesets: vec![ghosts_i2p_client::daemon_client::LeaseSetSnapshot {
                    address: "abcdef.b32.i2p".into(),
                    store_type: 3,
                    enc_type: 4,
                }],
                streams: vec![ghosts_i2p_client::daemon_client::StreamSnapshot {
                    id: 7,
                    destination: "remote.b32.i2p".into(),
                    sent: 10,
                    received: 20,
                }],
            }],
            geoip: ghosts_i2p_client::daemon_client::GeoIpSnapshot {
                configured: true,
                loaded: true,
                prefixes: 123,
                countries: 45,
                message: "Offline GeoIP dataset loaded".into(),
            },
            peers: vec![
                PeerSnapshot {
                    router: "aa".into(),
                    transport: "ssu2".into(),
                    endpoint: "8.8.8.8:4567".into(),
                    country: "US".into(),
                    country_name: "United States".into(),
                    caps: "R".into(),
                    version: "0.9.71".into(),
                    addresses: 2,
                },
                PeerSnapshot {
                    router: "bb".into(),
                    transport: "ntcp2".into(),
                    endpoint: "127.0.0.1:4567".into(),
                    country: "Unknown".into(),
                    country_name: "Unknown".into(),
                    caps: String::new(),
                    version: String::new(),
                    addresses: 0,
                },
                PeerSnapshot {
                    router: "cc".into(),
                    transport: "ssu2".into(),
                    endpoint: "1.1.1.1:4567".into(),
                    country: "US".into(),
                    country_name: "United States".into(),
                    caps: "R".into(),
                    version: "0.9.71".into(),
                    addresses: 1,
                },
            ],
        }
    }

    #[test]
    fn table_rows_cover_tunnels_peers_countries_services_destinations_streams_logs() {
        let mut model = DashboardModel::default();
        model.apply_snapshot(snapshot(3, 9, 2, 1));
        let tunnels = model.tunnels_table_rows();
        assert_eq!(tunnels.len(), 1);
        assert_eq!(
            tunnels[0],
            vec!["OUTBOUND", "active", "deadbeef", "2", "30s", "—"]
        );
        let peers = model.peers_table_rows_filtered("", "");
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0][0], "SSU2");
        assert_eq!(peers[0][1], "8.8.8.8:4567");
        assert_eq!(peers[0][2], "aa");
        assert!(peers[0][3].contains("US"), "{:?}", peers[0]);
        assert!(
            peers[0][4].contains("caps R")
                && peers[0][4].contains("v 0.9.71")
                && peers[0][4].contains("2 addrs"),
            "{:?}",
            peers[0]
        );
        let filtered = model.peers_table_rows_filtered("US", "ssu2");
        assert_eq!(filtered.len(), 2);
        let countries = model.country_table_rows_filtered("", "");
        assert_eq!(countries.len(), 2, "{countries:?}");
        assert!(countries[0][0].contains("US"), "{countries:?}");
        assert_eq!(countries[0][1], "2");
        assert_eq!(countries[0][2], "67%");
        assert_eq!(countries[1][0], "Unknown / private / reserved");
        assert_eq!(countries[1][1], "1");
        assert_eq!(countries[1][2], "33%");
        let status = model.country_table_status_filtered("", "");
        assert!(status.contains("GeoIP: loaded"), "{status}");
        assert!(status.contains("local-only"), "{status}");
        assert!(
            model
                .country_table_status_filtered("does-not-exist", "")
                .contains("No peers match filter")
        );
        let services = model.services_table_rows();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0][0], "On");
        assert_eq!(services[0][1], "socks");
        assert_eq!(services[0][2], "SOCKS");
        assert_eq!(services[0][3], "127.0.0.1:4447");
        assert_eq!(services[0][4], "local site.i2p");
        assert_eq!(services[0][5], "—");
        assert_eq!(services[0][6], "local service");
        let destinations = model.destinations_table_rows();
        assert_eq!(destinations.len(), 1);
        assert_eq!(destinations[0][0], "Transient");
        assert_eq!(destinations[0][1], "site.i2p");
        assert!(destinations[0][2].contains("abcdef.b32.i2p"));
        assert!(destinations[0][3].contains("type 3 / enc 4"));
        assert_eq!(destinations[0][4], "1 active");
        let streams = model.streams_table_rows();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0][0], "site.i2p");
        assert_eq!(streams[0][1], "7");
        assert_eq!(streams[0][2], "remote.b32.i2p");
        assert_eq!(streams[0][3], "10 B");
        assert_eq!(streams[0][4], "20 B");
        model.apply_logs(vec![
            LogEntry {
                time: 3_661,
                level: "warn".into(),
                source: "config".into(),
                message: "restart required".into(),
            },
            LogEntry {
                time: 3_700,
                level: "info".into(),
                source: "router".into(),
                message: "latest event".into(),
            },
        ]);
        let logs = model.logs_table_rows_filtered("", "", "");
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0][0], format_utc(3_700));
        assert_eq!(logs[0][1], "INFO");
        assert_eq!(logs[0][2], "router");
        assert_eq!(logs[0][3], "latest event");
        let warn = model.logs_table_rows_filtered("warn", "config", "restart");
        assert_eq!(warn.len(), 1);
        assert_eq!(warn[0][1], "WARN");
        assert!(model.logs_table_rows_filtered("error", "", "").is_empty());
    }

    #[test]
    fn uptime_services_logs_and_config_notes_format() {
        let mut model = DashboardModel::default();
        model.apply_snapshot(snapshot(3, 9, 2, 1));
        assert_eq!(model.uptime_text(), "1h 1m");
        assert_eq!(model.enabled_services_text(), "SOCKS · SAM");
        assert!(model.services_list_text().contains("SOCKS"));
        assert!(model.services_list_text().contains("127.0.0.1:4447"));
        assert!(model.services_list_text().contains("local service"));
        let destinations = model.destinations_list_text();
        assert!(destinations.contains("site.i2p"), "{destinations}");
        assert!(
            destinations.contains("TRANSIENT destination: not persisted"),
            "{destinations}"
        );
        assert!(destinations.contains("stream 7"), "{destinations}");
        assert!(destinations.contains("sent 10 / recv 20"), "{destinations}");
        assert!(
            destinations.contains("Private key material never leaves"),
            "{destinations}"
        );
        assert_eq!(
            model.config_reload_note(),
            "Reload OK · configuration applied"
        );
        assert_eq!(
            model.config_apply_note(),
            "Apply OK · configuration applied and saved"
        );
        let policy = model.runtime_policy_text();
        let credentials = model.credential_status_text();
        assert!(
            credentials.contains("web console password not set"),
            "{credentials}"
        );
        assert!(
            credentials.contains("I2PControl password not set"),
            "{credentials}"
        );
        assert!(policy.contains("HTTP proxy enabled"), "{policy}");
        assert!(policy.contains("SOCKS proxy enabled"), "{policy}");
        assert!(policy.contains("Web console disabled"), "{policy}");
        assert!(policy.contains("SAM enabled"), "{policy}");
        assert!(policy.contains("address book enabled"), "{policy}");
        assert!(policy.contains("NTP from peers enabled"), "{policy}");
        assert!(
            policy.contains("Control listener: 127.0.0.1:7650"),
            "{policy}"
        );
        assert!(policy.contains("GeoIP: loaded"), "{policy}");
        assert!(policy.contains("Config file: configured"), "{policy}");
        let tunnel_config = model.tunnel_config_text();
        assert!(tunnel_config.contains("web [client]"), "{tunnel_config}");
        assert!(
            tunnel_config.contains("restart required"),
            "{tunnel_config}"
        );
        assert_eq!(model.country_badge_text(), "US");
        let tunnels = model.tunnels_list_text();
        assert!(tunnels.contains("OUTBOUND"), "{tunnels}");
        assert!(tunnels.contains("active"), "{tunnels}");
        assert!(tunnels.contains("deadbeef"), "{tunnels}");
        assert!(tunnels.contains("30s"), "{tunnels}");
        let peers = model.peers_list_text();
        assert!(peers.contains("SSU2"), "{peers}");
        assert!(peers.contains("8.8.8.8:4567"), "{peers}");
        assert!(peers.contains("US · United States"), "{peers}");
        assert!(peers.contains("version 0.9.71"), "{peers}");
        assert!(peers.contains("2 addresses"), "{peers}");
        let countries = model.country_summary_text();
        assert!(countries.contains("GeoIP: loaded"), "{countries}");
        assert!(countries.contains("123 prefixes"), "{countries}");
        assert!(countries.contains("US"), "{countries}");
        assert!(countries.contains("United States"), "{countries}");
        assert!(countries.contains("2 peers"), "{countries}");
        assert!(countries.contains("██████████"), "{countries}");
        assert!(countries.contains("Unknown"), "{countries}");
        assert!(countries.contains("no DNS"), "{countries}");
        model.apply_logs(vec![LogEntry {
            time: 3_661,
            level: "warn".into(),
            source: "config".into(),
            message: "restart required".into(),
        }]);
        let text = model.logs_text();
        assert!(text.contains("01:01:01"), "{text}");
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains("restart required"), "{text}");
        let filtered = model.logs_text_filtered("warn", "config", "restart");
        assert!(filtered.contains("WARN"), "{filtered}");
        assert!(filtered.contains("restart required"), "{filtered}");
        assert!(
            model
                .logs_text_filtered("warn", "router", "restart")
                .contains("No log entries match")
        );
        assert!(
            model
                .logs_text_filtered("error", "", "")
                .contains("No log entries match")
        );
        model.set_offline();
        assert!(model.runtime().is_none());
        assert_eq!(model.uptime_text(), "—");
    }
    #[test]
    fn benchmark_reports_metrics_for_bounded_iterations() {
        let report = run_benchmark(3);
        for expected in [
            "iterations=3",
            "snapshot_apply_ms=",
            "full_view_format_ms=",
            "peers_filter_ms=",
            "logs_filter_ms=",
            "rss_kib=",
            "output_checksum=",
        ] {
            assert!(report.contains(expected), "missing {expected}\n{report}");
        }
    }

    #[test]
    fn diagnostics_file_is_private_bounded_and_written() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "ghosts-i2p-ui-diag-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = write_diagnostics_file(&root, 100, 7, "line1\nline2\n").unwrap();
        assert_eq!(path.file_name().unwrap(), "diagnostics-100-7.txt");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "line1\nline2\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(root.join("ghosts-i2p"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let second = write_diagnostics_file(&root, 100, 7, "again").unwrap();
        assert_eq!(second.file_name().unwrap(), "diagnostics-100-7-1.txt");
        let huge = "x".repeat(1_048_577);
        assert!(write_diagnostics_file(&root, 100, 7, &huge).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn window_geometry_defaults_clamps_and_persists_privately() {
        use std::os::unix::fs::PermissionsExt;
        assert!(WindowGeometry::default().maximized);
        assert_eq!(
            parse_window_geometry("version=2\nwidth=900\nheight=800\nmaximized=false\n"),
            Some(WindowGeometry {
                width: 900,
                height: 800,
                maximized: false
            })
        );
        assert_eq!(
            parse_window_geometry("version=2\nwidth=10\nheight=20\nmaximized=true\n"),
            Some(WindowGeometry {
                width: MIN_WINDOW_WIDTH,
                height: MIN_WINDOW_HEIGHT,
                maximized: true
            })
        );
        assert!(parse_window_geometry("width=900\nheight=800\nmaximized=false\n").is_none());
        assert!(
            parse_window_geometry("version=1\nwidth=900\nheight=800\nmaximized=true\n").is_none()
        );
        assert!(
            parse_window_geometry("version=2\nwidth=abc\nheight=800\nmaximized=false\n").is_none()
        );
        assert!(parse_window_geometry("version=2\nwidth=900\nheight=800\n").is_none());
        let current = WindowGeometry::default();
        assert_eq!(next_window_geometry(current, true, 1920, 1080), None);
        assert!(tray_click_should_hide(true, false));
        assert!(!tray_click_should_hide(true, true));
        assert!(!tray_click_should_hide(false, false));
        let normal = next_window_geometry(current, false, 1200, 900).unwrap();
        assert_eq!(
            normal,
            WindowGeometry {
                width: 1200,
                height: 900,
                maximized: false
            }
        );
        assert_eq!(next_window_geometry(normal, false, 1200, 900), None);
        let maxed = next_window_geometry(normal, true, 1920, 1080).unwrap();
        assert_eq!(
            maxed,
            WindowGeometry {
                width: 1200,
                height: 900,
                maximized: true
            }
        );
        let root = std::env::temp_dir().join(format!(
            "ghosts-i2p-ui-window-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = save_window_geometry(&root, normal).unwrap();
        assert_eq!(load_window_geometry(&root), Some(normal));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(root.join("ghosts-i2p"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        std::fs::write(&path, "broken").unwrap();
        assert!(load_window_geometry(&root).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn peer_filters_match_transport_fields_and_country_summary() {
        let mut model = DashboardModel::default();
        model.apply_snapshot(snapshot(3, 9, 2, 1));
        let ssu2 = model.peers_list_text_filtered("", "ssu2");
        assert!(ssu2.contains("8.8.8.8:4567"), "{ssu2}");
        assert!(ssu2.contains("1.1.1.1:4567"), "{ssu2}");
        assert!(!ssu2.contains("127.0.0.1:4567"), "{ssu2}");
        let ntcp = model.peers_list_text_filtered("", "ntcp2");
        assert!(ntcp.contains("127.0.0.1:4567"), "{ntcp}");
        assert!(!ntcp.contains("8.8.8.8:4567"), "{ntcp}");
        let version = model.peers_list_text_filtered("0.9.71", "ssu2");
        assert!(version.contains("8.8.8.8:4567"), "{version}");
        assert!(!version.contains("127.0.0.1:4567"), "{version}");
        let endpoint = model.peers_list_text_filtered("8.8.8.8", "");
        assert!(endpoint.contains("SSU2"), "{endpoint}");
        assert!(!endpoint.contains("127.0.0.1"), "{endpoint}");
        let none = model.peers_list_text_filtered("no-such-peer", "");
        assert!(none.contains("No peers match filter"), "{none}");
        let summary = model.country_summary_text_filtered("", "ssu2");
        assert!(summary.contains("US"), "{summary}");
        assert!(summary.contains("2 peers"), "{summary}");
        assert!(!summary.contains("Unknown /"), "{summary}");
        let summary = model.country_summary_text_filtered("127.0.0.1", "");
        assert!(
            summary.contains("Unknown / private / reserved: 1"),
            "{summary}"
        );
    }

    #[test]
    fn diagnostics_report_is_redacted_and_contains_sections() {
        let mut model = DashboardModel::default();
        assert!(
            model
                .diagnostics_report(None, 42)
                .contains("daemon_state=offline")
        );
        model.apply_snapshot(snapshot(3, 9, 2, 1));
        model.apply_logs(vec![LogEntry {
            time: 3_661,
            level: "info".into(),
            source: "router".into(),
            message: "live runtime started".into(),
        }]);
        let info = RouterInfo {
            version: "0.1.0-dev".into(),
            status: "live".into(),
            uptime_seconds: 3_661,
        };
        let report = model.diagnostics_report(Some(&info), 1234);
        for section in [
            "[router]",
            "[config]",
            "[services]",
            "[destinations]",
            "[peers]",
            "[countries]",
            "[tunnels]",
            "[logs]",
            "generated_unix=1234",
            "daemon_version=0.1.0-dev",
            "httpproxy_enabled=true",
            "addressbook_enabled=true",
            "i2pcontrol_address=127.0.0.1",
            "i2pcontrol_cert_configured=true",
            "http_address=127.0.0.1",
            "http_password_set=false",
            "i2pcontrol_password_set=false",
            "httpproxy_inbound_length=3",
            "shareddest_profile=2",
            "transit_tunnels=5",
            "site.i2p",
            "live runtime started",
            "redacted: private keys, passwords and raw key material are never present",
        ] {
            assert!(report.contains(section), "missing {section}\n{report}");
        }
        assert!(!report.contains("PRIVATE KEY"));
    }

    #[test]
    fn transit_tunnels_text_reflects_live_count_and_config() {
        let mut model = DashboardModel::default();
        assert_eq!(model.transit_tunnels_text(), "—");
        assert_eq!(model.transit_note_text(), "transit relays");
        model.apply_snapshot(snapshot(3, 9, 2, 1));
        assert_eq!(model.transit_tunnels_text(), "5");
        assert_eq!(model.transit_note_text(), "cap 25000");
        let mut disabled = model.snapshot.clone().unwrap();
        disabled.runtime.transit_tunnels = 0;
        disabled.config.notransit = true;
        model.apply_snapshot(disabled);
        assert_eq!(model.transit_tunnels_text(), "0");
        assert_eq!(model.transit_note_text(), "disabled by config");
        let mut zero_share = model.snapshot.clone().unwrap();
        zero_share.config.notransit = false;
        zero_share.config.share = 0;
        model.apply_snapshot(zero_share);
        assert_eq!(model.transit_note_text(), "cap 25000 · transit share 0%");
    }

    #[test]
    fn netdb_page_formats_flags_roles_pages_and_ages() {
        use ghosts_i2p_client::daemon_client::{NetDbRouterPage, NetDbRouterSnapshot};
        let mut model = DashboardModel::default();
        model.apply_netdb_page(NetDbRouterPage {
            total: 4_467,
            matched: 250,
            offset: 100,
            limit: 100,
            floodfills: 431,
            countries: 52,
            routers: vec![
                NetDbRouterSnapshot {
                    router: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
                        .into(),
                    country: "DE".into(),
                    country_name: "Germany".into(),
                    caps: "Rf".into(),
                    version: "0.9.71".into(),
                    endpoint: "ntcp2 185.248.14.220:51777".into(),
                    addresses: 2,
                    age_seconds: 120,
                    floodfill: true,
                    connected: true,
                },
                NetDbRouterSnapshot {
                    router: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                        .into(),
                    country: "Unknown".into(),
                    country_name: "Unknown".into(),
                    caps: "R".into(),
                    version: "".into(),
                    endpoint: "".into(),
                    addresses: 1,
                    age_seconds: 7_200,
                    floodfill: false,
                    connected: false,
                },
            ],
        });
        assert_eq!(model.netdb_floodfills_text(), "431");
        assert_eq!(model.netdb_countries_text(), "52");
        assert_eq!(model.netdb_page_count(), 3);
        assert_eq!(
            model.netdb_page_text(),
            "Showing 101–102 of 250 matching routers · 4467 total known"
        );
        let rows = model.netdb_table_rows();
        assert_eq!(rows.len(), 2);
        assert!(rows[0][0].contains("🇩🇪") && rows[0][0].contains("Germany"));
        assert_eq!(rows[0][1], "aabbccddeeff");
        assert_eq!(rows[0][2], "● Floodfill");
        assert_eq!(rows[0][3], "Rf");
        assert_eq!(rows[0][4], "0.9.71");
        assert_eq!(rows[0][6], "2m");
        assert!(rows[1][0].contains("Unknown"));
        assert_eq!(rows[1][2], "Router");
        assert_eq!(rows[1][6], "2h");
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::{clamp_dashboard_page, next_reconnect_backoff, worker_poll_interval_ms};

    #[test]
    fn reconnect_backoff_is_bounded_and_exponential() {
        assert_eq!(next_reconnect_backoff(50, 5_000), 200);
        let mut delay = 200;
        for expected in [400, 800, 1600, 3200, 5000, 5000] {
            delay = next_reconnect_backoff(delay, 5_000);
            assert_eq!(delay, expected);
        }
    }

    #[test]
    fn worker_poll_cadence_tracks_visibility_and_connection_state() {
        assert_eq!(
            worker_poll_interval_ms(false, Some(true), 200, 1_000),
            5_000
        );
        assert_eq!(
            worker_poll_interval_ms(false, Some(false), 3_200, 1_000),
            5_000
        );
        assert_eq!(worker_poll_interval_ms(true, Some(true), 200, 1_000), 1_000);
        assert_eq!(worker_poll_interval_ms(true, None, 200, 3_000), 3_000);
        assert_eq!(worker_poll_interval_ms(true, Some(true), 200, 60), 250);
        assert_eq!(
            worker_poll_interval_ms(true, Some(false), 3_200, 1_000),
            3_200
        );
        assert_eq!(clamp_dashboard_page(-4), 0);
        assert_eq!(clamp_dashboard_page(3), 3);
        assert_eq!(clamp_dashboard_page(99), 7);
    }
}

#[cfg(test)]
mod ui_polish_tests {
    use super::*;

    fn draft() -> ConfigEditorValues {
        ConfigEditorValues {
            log_level: "info".to_owned(),
            bandwidth: 256,
            share: 80,
            ntp_enabled: true,
            ntp_interval: 72,
            servers: vec!["127.0.0.2:123".to_owned(), "127.0.0.3:123".to_owned()],
            port: 4567,
            ipv4: true,
            ipv6: false,
            nat: true,
            upnp_enabled: true,
            upnp_name: "I2Pd".into(),
            host: String::new(),
            ntcp2_enabled: true,
            ntcp2_published: true,
            ntcp2_port: 0,
            ssu2_enabled: true,
            ssu2_published: true,
            ssu2_port: 0,
            addressbook_enabled: true,
            sam_enabled: true,
            sam_address: "127.0.0.1".into(),
            sam_port: 7656,
            sam_udp_port: 0,
            bob_enabled: false,
            bob_address: "127.0.0.1".into(),
            bob_port: 2827,
            i2cp_enabled: false,
            i2cp_address: "127.0.0.1".into(),
            i2cp_port: 7654,
            persist_profiles: true,
            persist_addressbook: true,
            persist_netdb_interval_seconds: 60,
            trust_enabled: false,
            trust_hidden: false,
            trust_routers: Vec::new(),
            family: String::new(),
            trust_family: String::new(),
            notransit: false,
            max_transit_tunnels: 25_000,
            i2pcontrol_enabled: false,
            i2pcontrol_address: "127.0.0.1".into(),
            i2pcontrol_port: 7650,
            i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
            i2pcontrol_key: "i2pcontrol.key.pem".into(),
            i2pcontrol_password: String::new(),
            certs_dir: String::new(),
            httpproxy_enabled: true,
            httpproxy_address: "127.0.0.1".into(),
            httpproxy_port: 4444,
            socksproxy_enabled: true,
            socksproxy_address: "127.0.0.1".into(),
            socksproxy_port: 4447,
            http_enabled: false,
            http_address: "127.0.0.1".into(),
            http_port: 7070,
            http_auth: false,
            http_user: "i2pd".into(),
            http_strict_headers: true,
            http_hostname: "localhost".into(),
            http_webroot: "/".into(),
            http_lang: "english".into(),
            http_show_total_tcsr: false,
            http_theme: "light".into(),
            http_password: String::new(),
            exploratory_outbound_length: 2,
            exploratory_outbound_quantity: 3,
            exploratory_inbound_length: 2,
            exploratory_inbound_quantity: 3,
            httpproxy_inbound_length: 3,
            httpproxy_outbound_length: 3,
            httpproxy_inbound_quantity: 5,
            httpproxy_outbound_quantity: 5,
            httpproxy_profile: 1,
            httpproxy_max_window: 512,
            httpproxy_close_idle_ms: 0,
            httpproxy_new_dest_on_resume: false,
            socksproxy_inbound_length: 3,
            socksproxy_outbound_length: 3,
            socksproxy_inbound_quantity: 5,
            socksproxy_outbound_quantity: 5,
            socksproxy_profile: 1,
            socksproxy_max_window: 512,
            socksproxy_close_idle_ms: 0,
            socksproxy_new_dest_on_resume: false,
            shareddest_inbound_length: 3,
            shareddest_outbound_length: 3,
            shareddest_inbound_quantity: 3,
            shareddest_outbound_quantity: 3,
            shareddest_profile: 2,
        }
    }

    #[test]
    fn ui_preferences_parse_labels_and_persist_privately() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(parse_font_scale("100%"), Some(1.0));
        assert_eq!(parse_font_scale("115%"), Some(1.15));
        assert_eq!(parse_font_scale("130%"), Some(1.3));
        assert_eq!(parse_font_scale("huge"), None);
        assert_eq!(parse_refresh_interval("0.5 s"), Some(500));
        assert_eq!(parse_refresh_interval("1 s"), Some(1_000));
        assert_eq!(parse_refresh_interval("3 s"), Some(3_000));
        assert_eq!(parse_refresh_interval("10 s"), Some(10_000));
        assert_eq!(parse_refresh_interval("bogus"), None);
        assert_eq!(font_scale_label(1.0), "100%");
        assert_eq!(font_scale_label(1.27), "130%");
        assert_eq!(refresh_interval_label(2_900), "3 s");
        assert_eq!(normalize_font_scale(f32::NAN), DEFAULT_FONT_SCALE);
        assert_eq!(
            UiPreferences::default(),
            UiPreferences {
                font_scale: DEFAULT_FONT_SCALE,
                refresh_ms: DEFAULT_REFRESH_MS,
            }
        );
        let parsed = parse_ui_preferences("version=1\nfont_scale=1.30\nrefresh_ms=3000\n").unwrap();
        assert_eq!(parsed.font_scale, 1.3);
        assert_eq!(parsed.refresh_ms, 3_000);
        assert!(parse_ui_preferences("version=2\nfont_scale=1.0\nrefresh_ms=1000\n").is_none());
        assert!(parse_ui_preferences("version=1\nfont_scale=1.0\nrefresh_ms=0\n").is_none());
        assert_eq!(
            format_ui_preferences(parsed),
            "version=1\nfont_scale=1.30\nrefresh_ms=3000\n"
        );
        let root = std::env::temp_dir().join(format!(
            "ghosts-i2p-ui-prefs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(load_ui_preferences(&root).is_none());
        let path = save_ui_preferences(&root, parsed).unwrap();
        assert_eq!(path.file_name().unwrap(), "ui-preferences.conf");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(root.join("ghosts-i2p"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(load_ui_preferences(&root), Some(parsed));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn country_flags_map_iso_codes_and_neutral_fallback() {
        assert_eq!(country_flag("US"), "🇺🇸");
        assert_eq!(country_flag("de"), "🇩🇪");
        assert_eq!(country_flag("Unknown"), "🏳");
        assert_eq!(country_flag("U1"), "🏳");
        assert_eq!(country_flag(""), "🏳");
        let mut model = DashboardModel::default();
        model.apply_snapshot(benchmark_snapshot(3));
        let summary = model.country_summary_text();
        assert!(summary.contains("🇺🇸 US"), "{summary}");
        let peers = model.peers_list_text();
        assert!(peers.contains("🇺🇸 US"), "{peers}");
    }

    #[test]
    fn config_diff_preview_reports_live_and_restart_changes() {
        let snapshot = benchmark_snapshot(2);
        let current = draft();
        let snapshot_config = snapshot.config.clone();
        let unchanged = ConfigSnapshot {
            bandwidth_kbps: 256,
            log_level: "info".into(),
            share: 80,
            ntp_enabled: true,
            ntp_interval_hours: 72,
            ntp_servers: vec!["127.0.0.2:123".into(), "127.0.0.3:123".into()],
            ..snapshot_config
        };
        assert_eq!(
            config_diff_text(&unchanged, &current),
            "No changes against the loaded configuration."
        );
        let mut changed = current;
        changed.log_level = "debug".into();
        changed.bandwidth = 512;
        changed.share = 50;
        changed.ntp_enabled = false;
        changed.ntp_interval = 24;
        changed.servers = vec!["time.example:123".into()];
        changed.port = 0;
        changed.ipv4 = false;
        changed.ipv6 = true;
        changed.nat = false;
        changed.upnp_enabled = false;
        changed.upnp_name = "Ghosts-I2P Router".into();
        changed.host = "8.8.8.8".into();
        changed.ntcp2_published = false;
        changed.ntcp2_port = 14567;
        changed.ssu2_enabled = false;
        changed.ssu2_published = false;
        changed.ssu2_port = 14568;
        changed.addressbook_enabled = false;
        changed.sam_enabled = false;
        changed.sam_address = "127.0.0.2".into();
        changed.sam_port = 7657;
        changed.sam_udp_port = 7658;
        changed.bob_enabled = true;
        changed.bob_address = "127.0.0.3".into();
        changed.bob_port = 2828;
        changed.i2cp_enabled = true;
        changed.i2cp_address = "127.0.0.4".into();
        changed.i2cp_port = 7655;
        changed.persist_profiles = false;
        changed.persist_addressbook = false;
        changed.persist_netdb_interval_seconds = 30;
        changed.trust_enabled = true;
        changed.trust_hidden = true;
        changed.trust_routers = vec!["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()];
        changed.family = "myfamily".into();
        changed.trust_family = "family-a".into();
        changed.notransit = true;
        changed.max_transit_tunnels = 64;
        changed.i2pcontrol_enabled = true;
        changed.i2pcontrol_address = "127.0.0.2".into();
        changed.i2pcontrol_port = 7651;
        changed.i2pcontrol_cert = "control.crt.pem".into();
        changed.i2pcontrol_key = "control.key.pem".into();
        changed.i2pcontrol_password = "test-control-secret".into();
        changed.certs_dir = "/etc/ghosts-i2p/certs".into();
        changed.httpproxy_enabled = false;
        changed.httpproxy_address = "127.0.0.5".into();
        changed.httpproxy_port = 4445;
        changed.socksproxy_enabled = false;
        changed.socksproxy_address = "127.0.0.6".into();
        changed.socksproxy_port = 4448;
        changed.http_enabled = true;
        changed.http_address = "127.0.0.7".into();
        changed.http_port = 7071;
        changed.http_auth = true;
        changed.http_user = "console-user".into();
        changed.http_strict_headers = false;
        changed.http_hostname = "console.local".into();
        changed.http_webroot = "/console".into();
        changed.http_lang = "german".into();
        changed.http_show_total_tcsr = true;
        changed.http_theme = "dark".into();
        changed.http_password = "test-http-secret".into();
        changed.exploratory_outbound_length = 3;
        changed.exploratory_outbound_quantity = 4;
        changed.httpproxy_inbound_length = 2;
        changed.httpproxy_outbound_quantity = 6;
        changed.httpproxy_profile = 2;
        changed.httpproxy_max_window = 256;
        changed.httpproxy_close_idle_ms = 1000;
        changed.httpproxy_new_dest_on_resume = true;
        changed.socksproxy_inbound_length = 4;
        changed.socksproxy_outbound_quantity = 4;
        changed.socksproxy_profile = 2;
        changed.socksproxy_max_window = 128;
        changed.socksproxy_close_idle_ms = 2000;
        changed.socksproxy_new_dest_on_resume = true;
        changed.shareddest_inbound_length = 2;
        changed.shareddest_outbound_quantity = 5;
        changed.shareddest_profile = 1;
        let text = config_diff_text(&unchanged, &changed);
        assert!(text.starts_with("Pending changes: "), "{text}");
        for expected in [
            "logLevel: info -> debug",
            "bandwidthKbps: 256 -> 512",
            "share: 80 -> 50",
            "ntpEnabled: true -> false",
            "ntpIntervalHours: 72 -> 24",
            "ntpServers: 127.0.0.2:123, 127.0.0.3:123 -> time.example:123",
            "port: 4567 -> 0 (restart)",
            "ipv4: true -> false (restart)",
            "ipv6: false -> true (restart)",
            "nat: true -> false (restart)",
            "upnpEnabled: true -> false (restart)",
            "upnpName: I2Pd -> Ghosts-I2P Router (restart)",
            "host: (none) -> 8.8.8.8 (restart)",
            "ntcp2Published: true -> false (restart)",
            "ntcp2Port: 0 -> 14567 (restart)",
            "ssu2Enabled: true -> false (restart)",
            "ssu2Published: true -> false (restart)",
            "ssu2Port: 0 -> 14568 (restart)",
            "addressbookEnabled: true -> false (restart)",
            "samEnabled: true -> false (restart)",
            "samAddress: 127.0.0.1 -> 127.0.0.2 (restart)",
            "samPort: 7656 -> 7657 (restart)",
            "samPortUdp: 0 -> 7658 (restart)",
            "bobEnabled: false -> true (restart)",
            "bobAddress: 127.0.0.1 -> 127.0.0.3 (restart)",
            "bobPort: 2827 -> 2828 (restart)",
            "i2cpEnabled: false -> true (restart)",
            "i2cpAddress: 127.0.0.1 -> 127.0.0.4 (restart)",
            "i2cpPort: 7654 -> 7655 (restart)",
            "persistProfiles: true -> false",
            "persistAddressbook: true -> false",
            "persistNetdbInterval: 60 -> 30",
            "trustEnabled: false -> true (restart)",
            "trustHidden: false -> true (restart)",
            "trustRouters:  -> AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= (restart)",
            "family:  -> myfamily (restart)",
            "trustFamily:  -> family-a (restart)",
            "notransit: false -> true",
            "maxTransitTunnels: 25000 -> 64",
            "i2pControlEnabled: false -> true (restart)",
            "i2pControlAddress: 127.0.0.1 -> 127.0.0.2 (restart)",
            "i2pControlPort: 7650 -> 7651 (restart)",
            "i2pControlCert: i2pcontrol.crt.pem -> control.crt.pem (restart)",
            "i2pControlKey: i2pcontrol.key.pem -> control.key.pem (restart)",
            "i2pControlPassword: (write-only) set (restart)",
            "certsDir:  -> /etc/ghosts-i2p/certs (restart)",
            "httpProxyEnabled: true -> false (restart)",
            "httpProxyAddress: 127.0.0.1 -> 127.0.0.5 (restart)",
            "httpProxyPort: 4444 -> 4445 (restart)",
            "socksProxyEnabled: true -> false (restart)",
            "socksProxyAddress: 127.0.0.1 -> 127.0.0.6 (restart)",
            "socksProxyPort: 4447 -> 4448 (restart)",
            "httpEnabled: false -> true (restart)",
            "httpAddress: 127.0.0.1 -> 127.0.0.7 (restart)",
            "httpPort: 7070 -> 7071 (restart)",
            "httpAuth: false -> true (restart)",
            "httpUser: i2pd -> console-user (restart)",
            "httpStrictHeaders: true -> false (restart)",
            "httpHostname: localhost -> console.local (restart)",
            "httpWebroot: / -> /console (restart)",
            "httpLang: english -> german (restart)",
            "httpShowTotalTcsr: false -> true (restart)",
            "httpTheme: light -> dark (restart)",
            "httpPassword: (write-only) set (restart)",
            "exploratoryOutboundLength: 2 -> 3 (restart)",
            "exploratoryOutboundQuantity: 3 -> 4 (restart)",
            "httpProxyInboundLength: 3 -> 2 (restart)",
            "httpProxyOutboundQuantity: 5 -> 6 (restart)",
            "httpProxyProfile: 1 -> 2 (restart)",
            "httpProxyMaxWindow: 512 -> 256 (restart)",
            "httpProxyCloseIdleMs: 0 -> 1000 (restart)",
            "httpProxyNewDestOnResume: false -> true (restart)",
            "socksProxyInboundLength: 3 -> 4 (restart)",
            "socksProxyOutboundQuantity: 5 -> 4 (restart)",
            "socksProxyProfile: 1 -> 2 (restart)",
            "socksProxyMaxWindow: 512 -> 128 (restart)",
            "socksProxyCloseIdleMs: 0 -> 2000 (restart)",
            "socksProxyNewDestOnResume: false -> true (restart)",
            "sharedDestInboundLength: 3 -> 2 (restart)",
            "sharedDestOutboundQuantity: 3 -> 5 (restart)",
            "sharedDestProfile: 2 -> 1 (restart)",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        assert!(!text.contains("test-control-secret"), "{text}");
        assert!(!text.contains("test-http-secret"), "{text}");
        let debug = format!("{changed:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("test-control-secret"), "{debug}");
        assert!(!debug.contains("test-http-secret"), "{debug}");
    }

    #[test]
    fn config_presets_fill_bounded_policy_fields_and_preserve_operator_settings() {
        let original = draft();
        assert_eq!(
            ConfigPreset::from_value("low bandwidth"),
            Some(ConfigPreset::LowBandwidth)
        );
        assert_eq!(
            ConfigPreset::from_value("balanced"),
            Some(ConfigPreset::Balanced)
        );
        assert_eq!(
            ConfigPreset::from_value("high throughput"),
            Some(ConfigPreset::HighThroughput)
        );
        assert_eq!(ConfigPreset::from_value("custom"), None);
        assert_eq!(ConfigPreset::from_value("unknown"), None);

        for preset in ConfigPreset::ALL {
            let values = preset.values();
            assert!((1..=1_000_000).contains(&values.bandwidth));
            assert!(values.share <= 100);
            assert!((2..=25_000).contains(&values.max_transit_tunnels));
            for length in [
                values.exploratory_outbound_length,
                values.exploratory_inbound_length,
            ] {
                assert!((1..=8).contains(&length));
            }
            for quantity in [
                values.exploratory_outbound_quantity,
                values.exploratory_inbound_quantity,
            ] {
                assert!(quantity <= 16);
            }
            for length in [
                values.httpproxy_inbound_length,
                values.httpproxy_outbound_length,
                values.socksproxy_inbound_length,
                values.socksproxy_outbound_length,
                values.shareddest_inbound_length,
                values.shareddest_outbound_length,
            ] {
                assert!((1..=7).contains(&length));
            }
            for quantity in [
                values.httpproxy_inbound_quantity,
                values.httpproxy_outbound_quantity,
                values.socksproxy_inbound_quantity,
                values.socksproxy_outbound_quantity,
                values.shareddest_inbound_quantity,
                values.shareddest_outbound_quantity,
            ] {
                assert!((1..=16).contains(&quantity));
            }
            for profile in [
                values.httpproxy_profile,
                values.socksproxy_profile,
                values.shareddest_profile,
            ] {
                assert!(matches!(profile, 1 | 2));
            }
            for window in [values.httpproxy_max_window, values.socksproxy_max_window] {
                assert!((1..=512).contains(&window));
            }
            assert!(values.httpproxy_close_idle_ms <= 86_400_000);
            assert!(values.socksproxy_close_idle_ms <= 86_400_000);

            let mut filled = original.clone();
            preset.apply(&mut filled);
            // Operator identity, trust, listener, console, NTP, persistence,
            // paths and write-only credentials are untouched by presets.
            assert_eq!(filled.log_level, original.log_level);
            assert_eq!(filled.port, original.port);
            assert_eq!(filled.ipv4, original.ipv4);
            assert_eq!(filled.ipv6, original.ipv6);
            assert_eq!(filled.ntp_enabled, original.ntp_enabled);
            assert_eq!(filled.ntp_interval, original.ntp_interval);
            assert_eq!(filled.servers, original.servers);
            assert_eq!(filled.port, original.port);
            assert_eq!(filled.persist_profiles, original.persist_profiles);
            assert_eq!(filled.persist_addressbook, original.persist_addressbook);
            assert_eq!(
                filled.persist_netdb_interval_seconds,
                original.persist_netdb_interval_seconds
            );
            assert_eq!(filled.trust_enabled, original.trust_enabled);
            assert_eq!(filled.trust_hidden, original.trust_hidden);
            assert_eq!(filled.trust_routers, original.trust_routers);
            assert_eq!(filled.family, original.family);
            assert_eq!(filled.trust_family, original.trust_family);
            assert_eq!(filled.i2pcontrol_enabled, original.i2pcontrol_enabled);
            assert_eq!(filled.i2pcontrol_address, original.i2pcontrol_address);
            assert_eq!(filled.i2pcontrol_port, original.i2pcontrol_port);
            assert_eq!(filled.i2pcontrol_cert, original.i2pcontrol_cert);
            assert_eq!(filled.i2pcontrol_key, original.i2pcontrol_key);
            assert_eq!(filled.i2pcontrol_password, original.i2pcontrol_password);
            assert_eq!(filled.certs_dir, original.certs_dir);
            assert_eq!(filled.httpproxy_enabled, original.httpproxy_enabled);
            assert_eq!(filled.httpproxy_address, original.httpproxy_address);
            assert_eq!(filled.httpproxy_port, original.httpproxy_port);
            assert_eq!(filled.socksproxy_enabled, original.socksproxy_enabled);
            assert_eq!(filled.socksproxy_address, original.socksproxy_address);
            assert_eq!(filled.socksproxy_port, original.socksproxy_port);
            assert_eq!(filled.http_enabled, original.http_enabled);
            assert_eq!(filled.http_address, original.http_address);
            assert_eq!(filled.http_port, original.http_port);
            assert_eq!(filled.http_auth, original.http_auth);
            assert_eq!(filled.http_user, original.http_user);
            assert_eq!(filled.http_strict_headers, original.http_strict_headers);
            assert_eq!(filled.http_hostname, original.http_hostname);
            assert_eq!(filled.http_webroot, original.http_webroot);
            assert_eq!(filled.http_lang, original.http_lang);
            assert_eq!(filled.http_show_total_tcsr, original.http_show_total_tcsr);
            assert_eq!(filled.http_theme, original.http_theme);
            assert_eq!(filled.http_password, original.http_password);
        }

        let low = ConfigPreset::LowBandwidth.values();
        assert_eq!(low.bandwidth, 64);
        assert_eq!(low.share, 0);
        assert!(low.notransit);
        assert_eq!(low.max_transit_tunnels, 2);
        assert_eq!(low.httpproxy_inbound_length, 2);
        assert_eq!(low.httpproxy_inbound_quantity, 2);
        assert_eq!(low.httpproxy_max_window, 128);
        assert_eq!(low.shareddest_profile, 1);

        let high = ConfigPreset::HighThroughput.values();
        assert_eq!(high.bandwidth, 2048);
        assert_eq!(high.share, 75);
        assert!(!high.notransit);
        assert_eq!(high.max_transit_tunnels, 4096);
        assert_eq!(high.exploratory_outbound_length, 3);
        assert_eq!(high.exploratory_outbound_quantity, 5);
        assert_eq!(high.socksproxy_profile, 2);
        assert_eq!(high.socksproxy_outbound_quantity, 6);
        assert_eq!(high.shareddest_outbound_quantity, 5);

        let mut preset_diff_draft = draft();
        preset_diff_draft.http_password = "preset-secret-http".into();
        preset_diff_draft.i2pcontrol_password = "preset-secret-control".into();
        ConfigPreset::LowBandwidth.apply(&mut preset_diff_draft);
        let diff = config_diff_text(&benchmark_snapshot(2).config, &preset_diff_draft);
        for expected in [
            "bandwidthKbps: 256 -> 64",
            "share: 80 -> 0",
            "notransit: false -> true",
            "maxTransitTunnels: 25000 -> 2",
            "exploratoryOutboundQuantity: 3 -> 2",
            "exploratoryInboundQuantity: 3 -> 2",
            "httpProxyInboundLength: 3 -> 2",
            "httpProxyMaxWindow: 512 -> 128",
            "socksProxyOutboundQuantity: 5 -> 2",
            "sharedDestProfile: 2 -> 1",
            "httpPassword: (write-only) set (restart)",
            "i2pControlPassword: (write-only) set (restart)",
        ] {
            assert!(diff.contains(expected), "missing {expected}: {diff}");
        }
        for untouched in [
            "logLevel:",
            "ntpEnabled:",
            "port:",
            "ipv4:",
            "trustEnabled:",
            "family:",
            "i2pControlEnabled:",
            "certsDir:",
            "httpProxyEnabled:",
            "httpProxyAddress:",
            "socksProxyEnabled:",
            "socksProxyAddress:",
            "httpEnabled:",
            "httpAddress:",
            "httpAuth:",
            "httpUser:",
            "httpHostname:",
            "httpWebroot:",
            "httpLang:",
            "httpTheme:",
        ] {
            assert!(!diff.contains(untouched), "unexpected {untouched}: {diff}");
        }
        assert!(!diff.contains("preset-secret-http"), "{diff}");
        assert!(!diff.contains("preset-secret-control"), "{diff}");
    }
}
