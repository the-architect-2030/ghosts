//! Bounded, offline configuration parsing. Schema support is not a running router.
//! Explicitly rejects unknown/deferred features; never echoes option values in
//! diagnostics/Debug. Filesystem discovery and live reload belong to M05/M50.

use crate::encoding::{Limits, base64_decode};
use crate::wire::RouterHash;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

mod destination;
mod snapshot;
mod tunnels;
pub use destination::{
    DESTINATION_OPTIONS, DestinationOptions, TunnelDemand, destination_option_status,
};
pub use snapshot::{ConfigurationSnapshot, MAIN_CONFIG_KIND, SnapshotError, TUNNEL_CONFIG_KIND};
pub use tunnels::{
    AccessPolicy, ConfigWarning, ParsedTunnels, TorrentTunnelSpec, TunnelSpec,
    parse_torrent_tunnels, parse_tunnels, parse_tunnels_config,
};

/// Pinned Config.cpp names, including platform/conditional options. Defaults and
/// runtime behavior of deferred keys are not implemented by this inventory.
pub const KNOWN_OPTIONS: &str = include_str!("config/catalog.txt");

/// Default HTTPS reseed mirrors from the PurpleI2P/i2pd `libi2pd/Config.cpp`
/// set, with known reachable mirrors ordered first so a fresh no-argument live
/// start does not stall on an unavailable mirror. Used when configuration does
/// not override the list; an explicit `reseed.urls=` disables HTTPS reseed.
pub const DEFAULT_RESEED_URLS: &[&str] = &[
    "https://reseed.diva.exchange/",
    "https://reseed.sahil.world/",
    "https://coconut.incognet.io/",
    "https://reseed2.i2p.net/",
    "https://reseed-fr.i2pd.xyz/",
    "https://reseed.onion.im/",
    "https://i2pseed.creativecowpat.net:8443/",
    "https://reseed-pl.i2pd.xyz/",
    "https://www2.mk16.de/",
    "https://i2p.novg.net/",
    "https://reseed.stormycloud.org/",
    "https://i2p.diyarciftci.xyz/",
    "https://furland.horoshij.space/reseed/",
    "https://spiral.likogan.dev/",
    "https://i2p.ntp.poweredbyberlin.de/",
    "https://reseed2.i2pgit.org/",
    "https://reseed.kiota.ch/",
    "https://sto01.i2p-reseed.hosted-by-skhron.eu/",
    "https://waw01.i2p-reseed.hosted-by-skhron.eu/",
];

/// Default Yggdrasil mesh reseed mirrors copied from PurpleI2P/i2pd
/// `libi2pd/Config.cpp` (`reseed.yggurls` default). Only used when Yggdrasil
/// mesh support is enabled and reachable; explicit `reseed.yggurls=` clears it.
pub const DEFAULT_YGG_RESEED_URLS: &[&str] = &[
    "http://[324:71e:281a:9ed3::ace]:7070/",
    "http://[301:65b9:c7cd:9a36::1]:18801/",
    "http://[320:f09a:f09f:7acd::216]/",
    "http://[316:f9e0:f22e:a74f::216]/",
];

/// Default NTP server list copied from PurpleI2P/i2pd `libi2pd/Config.cpp`
/// (`nettime.ntpservers` default).
pub const DEFAULT_NTP_SERVERS: &[&str] = &[
    "0.pool.ntp.org",
    "1.pool.ntp.org",
    "2.pool.ntp.org",
    "3.pool.ntp.org",
];

/// Default AddressBook initial subscription URL copied from i2pd
/// `libi2pd/Config.cpp` (`addressbook.defaulturl` default).
pub const DEFAULT_ADDRESSBOOK_URL: &str =
    "http://shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p/hosts.txt";

/// Default AddressBook subscriptions copied from i2pd `libi2pd/Config.cpp`.
pub const DEFAULT_ADDRESSBOOK_SUBSCRIPTIONS: &[&str] = &["http://reg.i2p/hosts.txt"];

/// Bounded maximum entries for operator-supplied `reseed.urls`/`reseed.yggurls`.
pub const MAX_RESEED_URLS: usize = 32;
pub const DEFAULT_ROUTER_PORT: u16 = 14_567;

/// Metadata-only configuration errors. No key/value text is copied into errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// Work/allocation cap exceeded.
    Limit,
    /// Invalid INI or CLI syntax at a one-based line/argument index.
    Syntax { location: usize },
    /// Duplicate section/key in one input layer.
    Duplicate { location: usize },
    /// Key not in the pinned/ghosts-i2p schema.
    UnknownOption,
    /// Known key/type not implemented; even a disabled value is not silently ignored.
    UnsupportedOption,
    /// Typed value/range/combination invalid; value intentionally redacted.
    InvalidValue,
    /// A security setting attempted to disable mandatory verification.
    UnsafeSetting,
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "configuration error: {self:?}")
    }
}
impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    Read(std::io::ErrorKind),
    Encoding,
    Config(ConfigError),
}
impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => error.fmt(f),
            Self::Encoding => f.write_str("configuration must be UTF-8"),
            Self::Read(kind) => write!(f, "configuration input failed: {kind}"),
        }
    }
}
impl std::error::Error for InputError {}

/// Bounds checked before storing entries or duplicating text.
#[derive(Debug, Clone, Copy)]
pub struct ParseLimits {
    pub bytes: usize,
    pub entries: usize,
    pub sections: usize,
    pub value_bytes: usize,
}
impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            bytes: 65_536,
            entries: 512,
            sections: 128,
            value_bytes: 4096,
        }
    }
}

type Section = BTreeMap<String, String>;
/// An INI document, with no interpolation, includes, shell expansion, quote
/// unescaping or inline-comment rewriting. Full-line `#`/`;` comments are accepted.
pub struct Document {
    sections: BTreeMap<String, Section>,
}
impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document")
            .field("sections", &self.sections.len())
            .finish_non_exhaustive()
    }
}

fn name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

impl Document {
    /// Parses a bounded document atomically. Duplicate sections/keys are errors.
    pub fn parse(text: &str, limits: ParseLimits) -> Result<Self, ConfigError> {
        if text.len() > limits.bytes {
            return Err(ConfigError::Limit);
        }
        let mut sections = BTreeMap::from([(String::new(), Section::new())]);
        let mut current = String::new();
        let mut entries = 0usize;
        for (index, line) in text.lines().enumerate() {
            let location = index + 1;
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.starts_with('[') {
                let name = line
                    .strip_prefix('[')
                    .and_then(|value| value.strip_suffix(']'))
                    .filter(|value| name_valid(value))
                    .ok_or(ConfigError::Syntax { location })?;
                if sections.contains_key(name) {
                    return Err(ConfigError::Duplicate { location });
                }
                if sections.len() > limits.sections {
                    return Err(ConfigError::Limit);
                }
                current = name.to_owned();
                sections.insert(current.clone(), Section::new());
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(ConfigError::Syntax { location })?;
            let (key, value) = (key.trim(), value.trim());
            if !name_valid(key) || value.chars().any(char::is_control) {
                return Err(ConfigError::Syntax { location });
            }
            if value.len() > limits.value_bytes || entries >= limits.entries {
                return Err(ConfigError::Limit);
            }
            let section = sections
                .get_mut(&current)
                .ok_or(ConfigError::Syntax { location })?;
            if section.contains_key(key) {
                return Err(ConfigError::Duplicate { location });
            }
            section.insert(key.to_owned(), value.to_owned());
            entries += 1;
        }
        Ok(Self { sections })
    }

    /// Flattens main INI `[section] key` to `section.key`. Detects collisions
    /// with already-qualified root keys rather than guessing which wins.
    fn main_values(&self) -> Result<Section, ConfigError> {
        let mut values = Section::new();
        for (section, entries) in &self.sections {
            for (key, value) in entries {
                let name = if section.is_empty() {
                    key.clone()
                } else {
                    format!("{section}.{key}")
                };
                if values.insert(name, value.clone()).is_some() {
                    return Err(ConfigError::Duplicate { location: 0 });
                }
            }
        }
        Ok(values)
    }
}

/// Status is schema capability, never a claim the configured subsystem runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionStatus {
    Supported,
    DeprecatedRejected,
    Deferred,
    Unknown,
}

/// Exact-name classification; no namespace wildcards or spelling guesses.
pub fn option_status(key: &str) -> OptionStatus {
    if matches!(
        key,
        "datadir"
            | "reservedrange"
            | "conf"
            | "family"
            | "service"
            | "insomnia"
            | "close"
            | "openbsd.pledge_file"
            | "openbsd.unveil_file"
            | "openbsd.unveil_enabled"
            | "openbsd.pledge_enabled"
            | "unix.handle_sigtstp"
            | "floodfill"
            | "socksproxy.outproxy.enabled"
            | "socksproxy.outproxy"
            | "socksproxy.outproxyport"
            | "tunconf"
            | "tunnelsdir"
            | "certsdir"
            | "reseed.file"
            | "reseed.zipfile"
            | "reseed.proxy"
            | "reseed.urls"
            | "reseed.yggurls"
            | "reseed.threshold"
            | "reseed.followredirect"
            | "host"
            | "address4"
            | "address6"
            | "nat"
            | "stan"
            | "daemon"
            | "netid"
            | "ipv4"
            | "ipv6"
            | "port"
            | "ifname"
            | "ifname4"
            | "ifname6"
            | "loglevel"
            | "bandwidth"
            | "share"
            | "reseed.verify"
            | "nettime.enabled"
            | "nettime.frompeers"
            | "nettime.ntpsyncinterval"
            | "nettime.ntpservers"
            | "persist.profiles"
            | "persist.addressbook"
            | "persist.netdbinterval"
            | "trust.enabled"
            | "trust.hidden"
            | "trust.family"
            | "trust.routers"
            | "log"
            | "logfile"
            | "logclftime"
            | "pidfile"
            | "upnp.enabled"
            | "upnp.name"
            | "addressbook.enabled"
            | "addressbook.defaulturl"
            | "addressbook.subscriptions"
            | "addressbook.hostsfile"
            | "sam.enabled"
            | "sam.address"
            | "sam.port"
            | "sam.portudp"
            | "bob.enabled"
            | "bob.address"
            | "bob.port"
            | "i2cp.enabled"
            | "i2cp.address"
            | "i2cp.port"
            | "sam.singlethread"
            | "i2cp.singlethread"
            | "i2cp.inboundlimit"
            | "i2cp.outboundlimit"
            | "i2pcontrol.enabled"
            | "i2pcontrol.address"
            | "i2pcontrol.port"
            | "i2pcontrol.password"
            | "i2pcontrol.cert"
            | "i2pcontrol.key"
            | "httpproxy.enabled"
            | "httpproxy.address"
            | "httpproxy.port"
            | "socksproxy.enabled"
            | "socksproxy.address"
            | "socksproxy.port"
            | "http.enabled"
            | "http.address"
            | "http.port"
            | "http.auth"
            | "http.user"
            | "http.pass"
            | "http.strictheaders"
            | "http.hostname"
            | "http.webroot"
            | "http.lang"
            | "http.showTotalTCSR"
            | "http.theme"
            | "httpproxy.signaturetype"
            | "httpproxy.i2cp.leaseSetType"
            | "httpproxy.i2cp.leaseSetEncType"
            | "httpproxy.i2cp.leaseSetPrivKey"
            | "httpproxy.keys"
            | "httpproxy.outproxy"
            | "httpproxy.inbound.length"
            | "httpproxy.outbound.length"
            | "httpproxy.inbound.quantity"
            | "httpproxy.outbound.quantity"
            | "httpproxy.inbound.lengthVariance"
            | "httpproxy.outbound.lengthVariance"
            | "httpproxy.latency.min"
            | "httpproxy.latency.max"
            | "httpproxy.i2p.streaming.maxOutboundSpeed"
            | "httpproxy.i2p.streaming.maxInboundSpeed"
            | "httpproxy.i2p.streaming.profile"
            | "httpproxy.i2p.streaming.maxWindowSize"
            | "httpproxy.i2cp.closeIdleTime"
            | "httpproxy.i2cp.newDestOnResume"
            | "httpproxy.addresshelper"
            | "httpproxy.senduseragent"
            | "socksproxy.keys"
            | "socksproxy.inbound.length"
            | "socksproxy.outbound.length"
            | "socksproxy.inbound.quantity"
            | "socksproxy.outbound.quantity"
            | "socksproxy.inbound.lengthVariance"
            | "socksproxy.outbound.lengthVariance"
            | "socksproxy.latency.min"
            | "socksproxy.latency.max"
            | "socksproxy.i2p.streaming.maxOutboundSpeed"
            | "socksproxy.i2p.streaming.maxInboundSpeed"
            | "socksproxy.i2p.streaming.profile"
            | "socksproxy.i2p.streaming.maxWindowSize"
            | "socksproxy.i2cp.closeIdleTime"
            | "socksproxy.i2cp.newDestOnResume"
            | "socksproxy.signaturetype"
            | "socksproxy.i2cp.leaseSetType"
            | "socksproxy.i2cp.leaseSetEncType"
            | "socksproxy.i2cp.leaseSetPrivKey"
            | "shareddest.inbound.length"
            | "shareddest.outbound.length"
            | "shareddest.inbound.quantity"
            | "shareddest.outbound.quantity"
            | "shareddest.i2cp.leaseSetType"
            | "shareddest.i2cp.leaseSetEncType"
            | "shareddest.i2p.streaming.profile"
            | "ntcp2.enabled"
            | "ntcp2.published"
            | "ntcp2.port"
            | "ntcp2.addressv6"
            | "ntcp2.proxy"
            | "ntcp2.version"
            | "ssu2.enabled"
            | "ssu2.published"
            | "ssu2.port"
            | "ssu2.mtu4"
            | "ssu2.mtu6"
            | "ssu2.proxy"
            | "ssu2.firewalled4"
            | "ssu2.firewalled6"
            | "ssu2.version"
            | "notransit"
            | "limits.coresize"
            | "limits.openfiles"
            | "limits.zombies"
            | "limits.transittunnels"
            | "precomputation.elgamal"
            | "meshnets.yggdrasil"
            | "meshnets.yggaddress"
            | "exploratory.inbound.length"
            | "exploratory.outbound.length"
            | "exploratory.inbound.quantity"
            | "exploratory.outbound.quantity"
    ) {
        OptionStatus::Supported
    } else if matches!(
        key,
        "ntcp"
            | "ssu"
            | "ntcpproxy"
            | "svcctl"
            | "limits.ntcpsoft"
            | "limits.ntcphard"
            | "limits.ntcpthreads"
            | "reseed.floodfill"
            | "websockets.enabled"
            | "websockets.address"
            | "websockets.port"
            | "cpuext.aesni"
            | "cpuext.avx"
            | "cpuext.force"
            | "help"
            | "version"
    ) {
        OptionStatus::DeprecatedRejected
    } else if KNOWN_OPTIONS.lines().any(|known| known == key) {
        OptionStatus::Deferred
    } else {
        OptionStatus::Unknown
    }
}

/// External logging destination selected by compatibility `log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogDestination {
    Default,
    Stdout,
    File,
    Syslog,
}

/// Log verbosity, parsed but not installed as a global logger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    Critical,
    None,
}
/// Bandwidth policy in the reference's configured KB/s units. Byte accounting is M26.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bandwidth {
    Limited(u32),
    Unlimited,
}

/// Parse a configured public host endpoint. Accepts a bare IP (advertised port
/// follows the listener) or `IP:PORT` / `[IPv6]:PORT` (advertised transport
/// port differs from the local listener, e.g. with NAT port forwarding).
pub fn parse_public_host(value: &str) -> Result<Option<(IpAddr, Option<u16>)>, ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(Some((ip, None)));
    }
    if let Ok(address) = value.parse::<SocketAddr>() {
        if address.port() == 0 {
            return Err(ConfigError::InvalidValue);
        }
        return Ok(Some((address.ip(), Some(address.port()))));
    }
    Err(ConfigError::InvalidValue)
}

/// Validated core configuration snapshot. Debug is deliberately metadata-only.
#[derive(Clone, PartialEq, Eq)]
pub struct RouterConfig {
    pub data_dir: PathBuf,
    pub conf: Option<PathBuf>,
    pub family: String,
    pub service: bool,
    pub reservedrange: bool,
    pub insomnia: bool,
    pub close_action: String,
    pub openbsd_pledge_file: Option<PathBuf>,
    pub openbsd_unveil_file: Option<PathBuf>,
    pub openbsd_unveil_enabled: bool,
    pub openbsd_pledge_enabled: bool,
    pub unix_handle_sigtstp: bool,
    pub floodfill: bool,
    pub host: Option<IpAddr>,
    pub host_port: Option<u16>,
    pub address4: Option<std::net::Ipv4Addr>,
    pub address6: Option<std::net::Ipv6Addr>,
    pub nat: bool,
    pub stan: bool,
    pub daemon: bool,
    pub tun_conf: Option<PathBuf>,
    pub tunnels_dir: Option<PathBuf>,
    pub certs_dir: Option<PathBuf>,
    pub reseed_file: Option<String>,
    pub reseed_zipfile: Option<PathBuf>,
    pub reseed_proxy: Option<String>,
    pub reseed_threshold: u16,
    pub reseed_urls: Vec<String>,
    pub reseed_ygg_urls: Vec<String>,
    pub reseed_follow_redirects: bool,
    pub network_id: u8,
    pub ipv4: bool,
    pub ipv6: bool,
    pub port: u16,
    pub ifname: Option<String>,
    pub ifname4: Option<String>,
    pub ifname6: Option<String>,
    pub log_level: LogLevel,
    pub log_destination: LogDestination,
    pub log_file: Option<PathBuf>,
    pub log_clftime: bool,
    pub pid_file: Option<PathBuf>,
    pub upnp_enabled: bool,
    pub upnp_name: String,
    pub addressbook_enabled: bool,
    pub addressbook_default_url: Option<String>,
    pub addressbook_subscriptions: Vec<String>,
    pub addressbook_hostsfile: Option<PathBuf>,
    pub sam_enabled: bool,
    pub sam_address: IpAddr,
    pub sam_port: u16,
    pub sam_udp_port: u16,
    pub bob_enabled: bool,
    pub bob_address: IpAddr,
    pub bob_port: u16,
    pub i2cp_enabled: bool,
    pub i2cp_address: IpAddr,
    pub i2cp_port: u16,
    pub sam_singlethread: bool,
    pub i2cp_singlethread: bool,
    pub i2cp_inbound_limit: u32,
    pub i2cp_outbound_limit: u32,
    pub i2pcontrol_enabled: bool,
    pub i2pcontrol_address: IpAddr,
    pub i2pcontrol_port: u16,
    pub i2pcontrol_password: String,
    pub i2pcontrol_cert: PathBuf,
    pub i2pcontrol_key: PathBuf,
    pub httpproxy_enabled: bool,
    pub httpproxy_address: IpAddr,
    pub httpproxy_port: u16,
    pub socksproxy_enabled: bool,
    pub socksproxy_address: IpAddr,
    pub socksproxy_port: u16,
    pub http_enabled: bool,
    pub http_address: IpAddr,
    pub http_port: u16,
    pub http_auth: bool,
    pub http_user: String,
    pub http_pass: String,
    pub http_strict_headers: bool,
    pub http_hostname: String,
    pub http_webroot: String,
    pub http_lang: String,
    pub http_show_total_tcsr: bool,
    pub http_theme: String,
    pub httpproxy_signaturetype: u16,
    pub httpproxy_lease_set_type: u8,
    pub httpproxy_lease_set_enc_type: String,
    pub httpproxy_lease_set_priv_key: String,
    pub httpproxy_keys: String,
    pub httpproxy_outproxy: Option<String>,
    pub httpproxy_destination: DestinationOptions,
    pub httpproxy_close_idle_ms: u64,
    pub httpproxy_new_dest_on_resume: bool,
    pub httpproxy_addresshelper: bool,
    pub httpproxy_senduseragent: bool,
    pub socksproxy_keys: String,
    pub socksproxy_outproxy_enabled: bool,
    pub socksproxy_outproxy: String,
    pub socksproxy_outproxy_port: u16,
    pub socksproxy_signaturetype: u16,
    pub socksproxy_lease_set_type: u8,
    pub socksproxy_lease_set_enc_type: String,
    pub socksproxy_lease_set_priv_key: String,
    pub socksproxy_destination: DestinationOptions,
    pub socksproxy_close_idle_ms: u64,
    pub socksproxy_new_dest_on_resume: bool,
    pub shareddest_destination: DestinationOptions,
    pub shareddest_lease_set_type: u8,
    pub shareddest_lease_set_enc_type: String,
    pub ntcp2_enabled: bool,
    pub ntcp2_published: bool,
    pub ntcp2_port: u16,
    pub ntcp2_addressv6: std::net::Ipv6Addr,
    pub ntcp2_proxy: Option<String>,
    pub ntcp2_version: u8,
    pub ssu2_enabled: bool,
    pub ssu2_published: bool,
    pub ssu2_port: u16,
    pub ssu2_mtu4: u16,
    pub ssu2_mtu6: u16,
    pub ssu2_proxy: Option<String>,
    pub ssu2_firewalled4: bool,
    pub ssu2_firewalled6: bool,
    pub ssu2_version: u8,
    pub bandwidth: Bandwidth,
    pub share: u8,
    pub ntp_interval_hours: u32,
    pub ntp_servers: Vec<String>,
    pub ntp_enabled: bool,
    pub ntp_from_peers: bool,
    pub persist_profiles: bool,
    pub persist_addressbook: bool,
    pub persist_netdb_interval_seconds: u32,
    pub trust_enabled: bool,
    pub trust_hidden: bool,
    pub trust_family: String,
    pub trust_routers: Vec<RouterHash>,
    pub notransit: bool,
    pub limits_coresize: u32,
    pub limits_openfiles: u16,
    pub limits_zombies_micros: u32,
    pub max_transit_tunnels: u32,
    pub precomputation_elgamal: bool,
    pub meshnets_yggdrasil: bool,
    pub meshnets_yggaddress: Option<std::net::Ipv6Addr>,
    pub outbound_length: u8,
    pub outbound_quantity: u8,
    pub inbound_length: u8,
    pub inbound_quantity: u8,
}
impl fmt::Debug for RouterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RouterConfig { values: <redacted> }")
    }
}
fn shared_destination_defaults() -> DestinationOptions {
    let mut options = DestinationOptions::defaults(false);
    options.inbound.quantity = 3;
    options.outbound.quantity = 3;
    options.profile = 2;
    options
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("ghosts-i2p-data"),
            conf: None,
            family: String::new(),
            service: false,
            reservedrange: true,
            insomnia: false,
            close_action: "ask".to_owned(),
            openbsd_pledge_file: None,
            openbsd_unveil_file: None,
            openbsd_unveil_enabled: true,
            openbsd_pledge_enabled: true,
            unix_handle_sigtstp: false,
            floodfill: true,
            host: None,
            host_port: None,
            address4: None,
            address6: None,
            nat: true,
            stan: false,
            daemon: false,
            tun_conf: None,
            tunnels_dir: None,
            certs_dir: None,
            reseed_file: None,
            reseed_zipfile: None,
            reseed_proxy: None,
            reseed_threshold: 25,
            reseed_urls: DEFAULT_RESEED_URLS
                .iter()
                .map(|url| (*url).to_owned())
                .collect(),
            reseed_ygg_urls: DEFAULT_YGG_RESEED_URLS
                .iter()
                .map(|url| (*url).to_owned())
                .collect(),
            reseed_follow_redirects: false,
            network_id: 2,
            ipv4: true,
            ipv6: false,
            port: 0,
            ifname: None,
            ifname4: None,
            ifname6: None,
            log_level: LogLevel::Info,
            log_destination: LogDestination::Default,
            log_file: None,
            log_clftime: false,
            pid_file: None,
            upnp_enabled: false,
            upnp_name: "Ghosts-I2P".to_owned(),
            addressbook_enabled: true,
            addressbook_default_url: Some(DEFAULT_ADDRESSBOOK_URL.to_owned()),
            addressbook_subscriptions: DEFAULT_ADDRESSBOOK_SUBSCRIPTIONS
                .iter()
                .map(|url| (*url).to_owned())
                .collect(),
            addressbook_hostsfile: None,
            sam_enabled: false,
            sam_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            sam_port: 17656,
            sam_udp_port: 0,
            bob_enabled: false,
            bob_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            bob_port: 12827,
            i2cp_enabled: false,
            i2cp_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            i2cp_port: 17654,
            sam_singlethread: true,
            i2cp_singlethread: true,
            i2cp_inbound_limit: 0,
            i2cp_outbound_limit: 0,
            i2pcontrol_enabled: false,
            i2pcontrol_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            i2pcontrol_port: 17650,
            i2pcontrol_password: "itoopie".to_owned(),
            i2pcontrol_cert: PathBuf::from("i2pcontrol.crt.pem"),
            i2pcontrol_key: PathBuf::from("i2pcontrol.key.pem"),
            httpproxy_enabled: true,
            httpproxy_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            httpproxy_port: 14444,
            socksproxy_enabled: true,
            socksproxy_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            socksproxy_port: 14447,
            http_enabled: false,
            http_address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            http_port: 17070,
            http_auth: false,
            http_user: "i2pd".to_owned(),
            http_pass: String::new(),
            http_strict_headers: true,
            http_hostname: "localhost".to_owned(),
            http_webroot: "/".to_owned(),
            http_lang: "english".to_owned(),
            http_show_total_tcsr: false,
            http_theme: "light".to_owned(),
            httpproxy_signaturetype: 7,
            httpproxy_lease_set_type: 3,
            httpproxy_lease_set_enc_type: "4,0".to_owned(),
            httpproxy_lease_set_priv_key: String::new(),
            httpproxy_keys: "transient-proxy".to_owned(),
            httpproxy_outproxy: None,
            httpproxy_destination: DestinationOptions::defaults(false),
            httpproxy_close_idle_ms: 0,
            httpproxy_new_dest_on_resume: false,
            httpproxy_addresshelper: true,
            httpproxy_senduseragent: false,
            socksproxy_keys: "transient-proxy".to_owned(),
            socksproxy_outproxy_enabled: false,
            socksproxy_outproxy: "127.0.0.1".to_owned(),
            socksproxy_outproxy_port: 9050,
            socksproxy_signaturetype: 7,
            socksproxy_lease_set_type: 3,
            socksproxy_lease_set_enc_type: "4,0".to_owned(),
            socksproxy_lease_set_priv_key: String::new(),
            socksproxy_destination: DestinationOptions::defaults(false),
            socksproxy_close_idle_ms: 0,
            socksproxy_new_dest_on_resume: false,
            shareddest_destination: shared_destination_defaults(),
            shareddest_lease_set_type: 3,
            shareddest_lease_set_enc_type: "4,0".to_owned(),
            ntcp2_enabled: true,
            ntcp2_published: true,
            ntcp2_port: 0,
            ntcp2_addressv6: std::net::Ipv6Addr::UNSPECIFIED,
            ntcp2_proxy: None,
            ntcp2_version: 2,
            ssu2_enabled: true,
            ssu2_published: true,
            ssu2_port: 0,
            ssu2_mtu4: 0,
            ssu2_mtu6: 0,
            ssu2_proxy: None,
            ssu2_firewalled4: false,
            ssu2_firewalled6: false,
            ssu2_version: 2,
            bandwidth: Bandwidth::Limited(32),
            share: 100,
            ntp_interval_hours: 72,
            ntp_servers: DEFAULT_NTP_SERVERS
                .iter()
                .map(|server| (*server).to_owned())
                .collect(),
            ntp_enabled: false,
            ntp_from_peers: true,
            persist_profiles: true,
            persist_addressbook: true,
            persist_netdb_interval_seconds: 60,
            trust_enabled: false,
            trust_hidden: false,
            trust_family: String::new(),
            trust_routers: Vec::new(),
            notransit: false,
            limits_coresize: 0,
            limits_openfiles: 0,
            limits_zombies_micros: 0,
            max_transit_tunnels: 3_500,
            precomputation_elgamal: false,
            meshnets_yggdrasil: false,
            meshnets_yggaddress: None,
            outbound_length: 2,
            outbound_quantity: 3,
            inbound_length: 2,
            inbound_quantity: 3,
        }
    }
}

fn boolean(value: &str) -> Result<bool, ConfigError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::InvalidValue),
    }
}
fn number<T: std::str::FromStr>(value: &str) -> Result<T, ConfigError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ConfigError::InvalidValue);
    }
    value.parse().map_err(|_| ConfigError::InvalidValue)
}
pub fn parse_percent_micros(value: &str) -> Result<u32, ConfigError> {
    let (whole_text, frac_text) = match value.split_once('.') {
        Some((whole, frac)) => (whole, Some(frac)),
        None => (value, None),
    };
    if whole_text.is_empty() || !whole_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ConfigError::InvalidValue);
    }
    let whole = whole_text
        .parse::<u32>()
        .map_err(|_| ConfigError::InvalidValue)?;
    if whole > 100 {
        return Err(ConfigError::InvalidValue);
    }
    let frac = if let Some(frac_text) = frac_text {
        if frac_text.is_empty()
            || frac_text.len() > 6
            || !frac_text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(ConfigError::InvalidValue);
        }
        let mut padded = String::with_capacity(6);
        padded.push_str(frac_text);
        while padded.len() < 6 {
            padded.push('0');
        }
        padded
            .parse::<u32>()
            .map_err(|_| ConfigError::InvalidValue)?
    } else {
        0
    };
    let micros = whole
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(frac))
        .ok_or(ConfigError::InvalidValue)?;
    if micros > 100_000_000 {
        return Err(ConfigError::InvalidValue);
    }
    Ok(micros)
}

pub fn format_percent_micros(micros: u32) -> String {
    let whole = micros / 1_000_000;
    let fraction = micros % 1_000_000;
    if fraction == 0 {
        return whole.to_string();
    }
    let fraction = format!("{fraction:06}");
    format!("{whole}.{}", fraction.trim_end_matches('0'))
}

fn valid_proxy_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return false;
    }
    let mut url = crate::http::Url::default();
    url.parse(value)
        && matches!(url.schema.as_str(), "http" | "socks" | "socks5")
        && !url.host.is_empty()
        && url.host.len() <= 253
        && (url.path.is_empty() || url.path == "/")
        && !url.has_query
        && url.frag.is_empty()
        && url.user.len() <= 255
        && url.pass.len() <= 255
        && (url.schema == "http" || (url.user.is_empty() && url.pass.is_empty()))
}

fn valid_lease_set_priv_key(value: &str) -> bool {
    value.is_empty() || destination::decode_fixed32(value).is_ok()
}

fn valid_lease_set_enc_type(value: &str) -> bool {
    let mut entries = Vec::new();
    let mut has_x25519 = false;
    for entry in value.split(',') {
        if entries.len() == 8
            || !matches!(entry, "0" | "4" | "5" | "6" | "7")
            || entries.contains(&entry)
        {
            return false;
        }
        if matches!(entry, "4" | "5" | "6" | "7") {
            has_x25519 = true;
        }
        entries.push(entry);
    }
    has_x25519
}

fn valid_subscription_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return false;
    }
    let mut url = crate::http::Url::default();
    url.parse(value)
        && url.schema == "http"
        && !url.ipv6
        && url.host.len() <= 255
        && url.host.ends_with(".i2p")
        && url
            .host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
        && url.user.is_empty()
        && url.pass.is_empty()
        && url.path.starts_with('/')
        && !url.has_query
        && url.frag.is_empty()
}

fn valid_outproxy_host(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || (!value.is_empty()
            && value.len() <= 253
            && !value.starts_with('.')
            && !value.ends_with('.')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-'))
}

fn valid_interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte))
}

/// True for i2pd's Yggdrasil mesh IPv6 range (first octet 0x02 or 0x03).
pub fn is_yggdrasil_ipv6(address: std::net::Ipv6Addr) -> bool {
    matches!(address.octets()[0], 0x02 | 0x03)
}

/// True for any IP in the Yggdrasil mesh IPv6 range.
pub fn is_yggdrasil_ip(address: std::net::IpAddr) -> bool {
    matches!(address, std::net::IpAddr::V6(v6) if is_yggdrasil_ipv6(v6))
}

fn valid_ygg_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 2048
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return false;
    }
    let mut url = crate::http::Url::default();
    url.parse(value)
        && url.schema == "http"
        && url.ipv6
        && !url.host.is_empty()
        && url
            .host
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(is_yggdrasil_ipv6)
        && (url.path.is_empty() || url.path == "/")
        && !url.has_query
        && url.frag.is_empty()
        && url.user.is_empty()
        && url.pass.is_empty()
}

fn valid_https_url(value: &str) -> bool {
    value.strip_prefix("https://").is_some_and(|rest| {
        !rest.is_empty() && !rest.bytes().any(|byte| byte.is_ascii_whitespace())
    })
}

impl RouterConfig {
    /// Validate one main configuration from a bounded stream. The extra byte
    /// distinguishes an exact fit from a truncated valid prefix. Read failures
    /// expose only an error kind, never the input or its source path.
    pub fn from_reader(
        reader: impl std::io::Read,
        limits: ParseLimits,
    ) -> Result<Self, InputError> {
        use std::io::Read;
        let cap = u64::try_from(limits.bytes)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(InputError::Config(ConfigError::Limit))?;
        let mut bytes = Vec::new();
        reader
            .take(cap)
            .read_to_end(&mut bytes)
            .map_err(|e| InputError::Read(e.kind()))?;
        if bytes.len() > limits.bytes {
            return Err(InputError::Config(ConfigError::Limit));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| InputError::Encoding)?;
        Self::load(text, &[], limits).map_err(InputError::Config)
    }

    /// Defaults < file < CLI. CLI syntax is exact `--key=value` or `--key value`;
    /// bare supported booleans mean true. No positional arguments/abbreviations.
    /// Validation constructs a new snapshot; existing state is never modified.
    pub fn load(file: &str, args: &[&str], limits: ParseLimits) -> Result<Self, ConfigError> {
        if args.len() > limits.entries.saturating_mul(2) {
            return Err(ConfigError::Limit);
        }
        let document = Document::parse(file, limits)?;
        let mut values = document.main_values()?;
        let total = args.iter().try_fold(0usize, |size, arg| {
            size.checked_add(arg.len()).ok_or(ConfigError::Limit)
        })?;
        if total > limits.bytes || args.len() > limits.entries.saturating_mul(2) {
            return Err(ConfigError::Limit);
        }
        let mut cli = Section::new();
        let mut index = 0;
        while index < args.len() {
            let location = index + 1;
            let arg = args[index]
                .strip_prefix("--")
                .ok_or(ConfigError::Syntax { location })?;
            let (key, value) = if let Some(pair) = arg.split_once('=') {
                pair
            } else if index + 1 < args.len() && !args[index + 1].starts_with("--") {
                index += 1;
                (arg, args[index])
            } else if matches!(
                arg,
                "ipv4"
                    | "ipv6"
                    | "reseed.verify"
                    | "reseed.followredirect"
                    | "nettime.enabled"
                    | "nettime.frompeers"
                    | "upnp.enabled"
                    | "addressbook.enabled"
                    | "sam.enabled"
                    | "i2cp.enabled"
                    | "i2pcontrol.enabled"
                    | "httpproxy.enabled"
                    | "httpproxy.addresshelper"
                    | "httpproxy.senduseragent"
                    | "httpproxy.i2cp.newDestOnResume"
                    | "socksproxy.i2cp.newDestOnResume"
                    | "socksproxy.enabled"
                    | "http.enabled"
                    | "http.auth"
                    | "http.strictheaders"
                    | "http.showTotalTCSR"
                    | "logclftime"
                    | "notransit"
                    | "persist.profiles"
                    | "persist.addressbook"
                    | "trust.enabled"
                    | "trust.hidden"
                    | "nat"
                    | "stan"
                    | "daemon"
                    | "ntcp2.enabled"
                    | "ntcp2.published"
                    | "ssu2.enabled"
                    | "ssu2.published"
                    | "ssu2.firewalled4"
                    | "ssu2.firewalled6"
                    | "precomputation.elgamal"
                    | "meshnets.yggdrasil"
                    | "service"
                    | "reservedrange"
                    | "insomnia"
                    | "floodfill"
                    | "unix.handle_sigtstp"
                    | "openbsd.unveil_enabled"
                    | "openbsd.pledge_enabled"
                    | "socksproxy.outproxy.enabled"
            ) {
                (arg, "true")
            } else {
                return Err(ConfigError::Syntax { location });
            };
            if !name_valid(key) || value.chars().any(char::is_control) {
                return Err(ConfigError::Syntax { location });
            }
            if value.len() > limits.value_bytes || cli.len() >= limits.entries {
                return Err(ConfigError::Limit);
            }
            if cli.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(ConfigError::Duplicate { location });
            }
            index += 1;
        }
        values.extend(cli);
        if values.len() > limits.entries {
            return Err(ConfigError::Limit);
        }
        let mut config = Self::default();
        for (key, value) in &values {
            match option_status(key) {
                OptionStatus::Unknown => return Err(ConfigError::UnknownOption),
                OptionStatus::Deferred | OptionStatus::DeprecatedRejected => {
                    return Err(ConfigError::UnsupportedOption);
                }
                OptionStatus::Supported => {}
            }
            match key.as_str() {
                "datadir" => {
                    if value.is_empty() {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.data_dir = PathBuf::from(value);
                }
                "conf" => {
                    config.conf = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "family" => {
                    config.family = if value.is_empty() {
                        String::new()
                    } else {
                        crate::family::normalize_name(value)
                            .map_err(|_| ConfigError::InvalidValue)?
                    };
                }
                "service" => config.service = boolean(value)?,
                "reservedrange" => config.reservedrange = boolean(value)?,
                "insomnia" => config.insomnia = boolean(value)?,
                "close" => {
                    if !matches!(value.as_str(), "ask" | "minimize" | "exit") {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.close_action = value.clone();
                }
                "openbsd.pledge_file" => {
                    config.openbsd_pledge_file = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "openbsd.unveil_file" => {
                    config.openbsd_unveil_file = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "openbsd.unveil_enabled" => config.openbsd_unveil_enabled = boolean(value)?,
                "openbsd.pledge_enabled" => config.openbsd_pledge_enabled = boolean(value)?,
                "unix.handle_sigtstp" => config.unix_handle_sigtstp = boolean(value)?,
                "floodfill" => config.floodfill = boolean(value)?,
                "host" => match parse_public_host(value)? {
                    Some((host, port)) => {
                        config.host = Some(host);
                        config.host_port = port;
                    }
                    None => {
                        config.host = None;
                        config.host_port = None;
                    }
                },
                "address4" => {
                    config.address4 = if value.is_empty() {
                        None
                    } else {
                        Some(
                            value
                                .parse::<std::net::Ipv4Addr>()
                                .map_err(|_| ConfigError::InvalidValue)?,
                        )
                    };
                }
                "address6" => {
                    config.address6 = if value.is_empty() {
                        None
                    } else {
                        Some(
                            value
                                .parse::<std::net::Ipv6Addr>()
                                .map_err(|_| ConfigError::InvalidValue)?,
                        )
                    };
                }
                "nat" => config.nat = boolean(value)?,
                "stan" => config.stan = boolean(value)?,
                "daemon" => config.daemon = boolean(value)?,
                "tunconf" => {
                    config.tun_conf = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "tunnelsdir" => {
                    config.tunnels_dir = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "certsdir" => {
                    config.certs_dir = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "reseed.file" => {
                    if value.is_empty() {
                        config.reseed_file = None;
                    } else if value.starts_with("https://") {
                        if !valid_https_url(value) {
                            return Err(ConfigError::InvalidValue);
                        }
                        config.reseed_file = Some(value.clone());
                    } else {
                        if value.contains("://") {
                            return Err(ConfigError::InvalidValue);
                        }
                        config.reseed_file = Some(value.clone());
                    }
                }
                "reseed.zipfile" => {
                    if value.is_empty() {
                        config.reseed_zipfile = None;
                    } else if value.contains("://") {
                        return Err(ConfigError::InvalidValue);
                    } else {
                        config.reseed_zipfile = Some(PathBuf::from(value));
                    }
                }
                "reseed.proxy" => {
                    if value.is_empty() {
                        config.reseed_proxy = None;
                    } else if !valid_proxy_url(value) {
                        return Err(ConfigError::InvalidValue);
                    } else {
                        config.reseed_proxy = Some(value.clone());
                    }
                }
                "reseed.threshold" => config.reseed_threshold = number(value)?,
                "reseed.urls" => {
                    config.reseed_urls.clear();
                    if !value.is_empty() {
                        for entry in value.split(',') {
                            let entry = entry.trim();
                            if entry.is_empty()
                                || entry.len() > 2048
                                || config.reseed_urls.len() == MAX_RESEED_URLS
                                || !valid_https_url(entry)
                                || config.reseed_urls.iter().any(|existing| existing == entry)
                            {
                                return Err(ConfigError::InvalidValue);
                            }
                            config.reseed_urls.push(entry.to_owned());
                        }
                    }
                }
                "reseed.yggurls" => {
                    config.reseed_ygg_urls.clear();
                    if !value.is_empty() {
                        for entry in value.split(',') {
                            let entry = entry.trim();
                            if entry.is_empty()
                                || config.reseed_ygg_urls.len() == MAX_RESEED_URLS
                                || !valid_ygg_url(entry)
                                || config
                                    .reseed_ygg_urls
                                    .iter()
                                    .any(|existing| existing == entry)
                            {
                                return Err(ConfigError::InvalidValue);
                            }
                            config.reseed_ygg_urls.push(entry.to_owned());
                        }
                    }
                }
                "reseed.followredirect" => {
                    config.reseed_follow_redirects = boolean(value)?;
                }
                "netid" => config.network_id = number(value)?,
                "ipv4" => config.ipv4 = boolean(value)?,
                "ipv6" => config.ipv6 = boolean(value)?,
                "port" => config.port = number(value)?,
                "ifname" | "ifname4" | "ifname6" => {
                    let parsed = if value.is_empty() {
                        None
                    } else if valid_interface_name(value) {
                        Some(value.clone())
                    } else {
                        return Err(ConfigError::InvalidValue);
                    };
                    match key.as_str() {
                        "ifname" => config.ifname = parsed,
                        "ifname4" => config.ifname4 = parsed,
                        _ => config.ifname6 = parsed,
                    }
                }
                "share" => config.share = number(value)?,
                "loglevel" => {
                    config.log_level = match value.as_str() {
                        "debug" => LogLevel::Debug,
                        "info" => LogLevel::Info,
                        "warn" => LogLevel::Warn,
                        "error" => LogLevel::Error,
                        "critical" => LogLevel::Critical,
                        "none" => LogLevel::None,
                        _ => return Err(ConfigError::InvalidValue),
                    }
                }
                "log" => {
                    config.log_destination = match value.as_str() {
                        "" => LogDestination::Default,
                        "stdout" => LogDestination::Stdout,
                        "file" => LogDestination::File,
                        "syslog" => LogDestination::Syslog,
                        _ => return Err(ConfigError::InvalidValue),
                    }
                }
                "logfile" => {
                    config.log_file = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "logclftime" => config.log_clftime = boolean(value)?,
                "pidfile" => {
                    config.pid_file = (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "addressbook.enabled" => config.addressbook_enabled = boolean(value)?,
                "addressbook.defaulturl" => {
                    if value.is_empty() {
                        config.addressbook_default_url = None;
                    } else if !valid_subscription_url(value) {
                        return Err(ConfigError::InvalidValue);
                    } else {
                        config.addressbook_default_url = Some(value.clone());
                    }
                }
                "addressbook.subscriptions" => {
                    config.addressbook_subscriptions.clear();
                    if !value.is_empty() {
                        for entry in value.split(',') {
                            let entry = entry.trim();
                            if entry.is_empty()
                                || config.addressbook_subscriptions.len() == 16
                                || !valid_subscription_url(entry)
                                || config
                                    .addressbook_subscriptions
                                    .iter()
                                    .any(|existing| existing == entry)
                            {
                                return Err(ConfigError::InvalidValue);
                            }
                            config.addressbook_subscriptions.push(entry.to_owned());
                        }
                    }
                }
                "addressbook.hostsfile" => {
                    config.addressbook_hostsfile =
                        (!value.is_empty()).then(|| PathBuf::from(value));
                }
                "sam.enabled" => config.sam_enabled = boolean(value)?,
                "sam.address" => {
                    config.sam_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "sam.port" => config.sam_port = number(value)?,
                "sam.portudp" => config.sam_udp_port = number(value)?,
                "bob.enabled" => config.bob_enabled = boolean(value)?,
                "bob.address" => {
                    config.bob_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "bob.port" => config.bob_port = number(value)?,
                "i2cp.enabled" => config.i2cp_enabled = boolean(value)?,
                "i2cp.address" => {
                    config.i2cp_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "i2cp.port" => config.i2cp_port = number(value)?,
                "sam.singlethread" | "i2cp.singlethread" => {
                    if !boolean(value)? {
                        return Err(ConfigError::UnsupportedOption);
                    }
                }
                "i2cp.inboundlimit" => config.i2cp_inbound_limit = number(value)?,
                "i2cp.outboundlimit" => config.i2cp_outbound_limit = number(value)?,
                "i2pcontrol.enabled" => config.i2pcontrol_enabled = boolean(value)?,
                "i2pcontrol.address" => {
                    config.i2pcontrol_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "i2pcontrol.port" => config.i2pcontrol_port = number(value)?,
                "i2pcontrol.password" => {
                    if value.is_empty()
                        || value.len() > 256
                        || value.trim() != value
                        || value.chars().any(char::is_control)
                    {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.i2pcontrol_password = value.clone();
                }
                "i2pcontrol.cert" => {
                    if value.is_empty() {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.i2pcontrol_cert = PathBuf::from(value);
                }
                "i2pcontrol.key" => {
                    if value.is_empty() {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.i2pcontrol_key = PathBuf::from(value);
                }
                "httpproxy.enabled" => config.httpproxy_enabled = boolean(value)?,
                "httpproxy.address" => {
                    config.httpproxy_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "httpproxy.port" => config.httpproxy_port = number(value)?,
                "socksproxy.enabled" => config.socksproxy_enabled = boolean(value)?,
                "socksproxy.address" => {
                    config.socksproxy_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "socksproxy.port" => config.socksproxy_port = number(value)?,
                "http.enabled" => config.http_enabled = boolean(value)?,
                "http.address" => {
                    config.http_address = value
                        .parse::<IpAddr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "http.port" => config.http_port = number(value)?,
                "http.auth" => config.http_auth = boolean(value)?,
                "http.user" => {
                    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control)
                    {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.http_user = value.clone();
                }
                "http.pass" => {
                    if value.len() > 256 || value.chars().any(char::is_control) {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.http_pass = value.clone();
                }
                "http.strictheaders" => config.http_strict_headers = boolean(value)?,
                "http.hostname" => {
                    if value.is_empty()
                        || value.len() > 253
                        || value
                            .bytes()
                            .any(|byte| !byte.is_ascii_graphic() || byte == b'/' || byte == b'@')
                    {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.http_hostname = value.clone();
                }
                "httpproxy.signaturetype" | "socksproxy.signaturetype" => {
                    let value = number::<u16>(value)?;
                    if value != 7 {
                        return Err(ConfigError::UnsupportedOption);
                    }
                    if key.starts_with("httpproxy") {
                        config.httpproxy_signaturetype = value;
                    } else {
                        config.socksproxy_signaturetype = value;
                    }
                }
                "httpproxy.i2cp.leaseSetType" | "socksproxy.i2cp.leaseSetType" => {
                    let value = number::<u8>(value)?;
                    if !matches!(value, 3 | 5) {
                        return Err(ConfigError::UnsupportedOption);
                    }
                    if key.starts_with("httpproxy") {
                        config.httpproxy_lease_set_type = value;
                        config.httpproxy_destination.lease_set_type = value;
                    } else {
                        config.socksproxy_lease_set_type = value;
                        config.socksproxy_destination.lease_set_type = value;
                    }
                }
                "httpproxy.i2cp.leaseSetEncType" | "socksproxy.i2cp.leaseSetEncType" => {
                    if !valid_lease_set_enc_type(value) {
                        return Err(ConfigError::UnsupportedOption);
                    }
                    if key.starts_with("httpproxy") {
                        config.httpproxy_lease_set_enc_type = value.clone();
                    } else {
                        config.socksproxy_lease_set_enc_type = value.clone();
                    }
                }
                "httpproxy.keys" => {
                    if value.len() > 4096 || value.chars().any(char::is_control) {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.httpproxy_keys = value.clone();
                }
                "socksproxy.keys" => {
                    if value.len() > 4096 || value.chars().any(char::is_control) {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.socksproxy_keys = value.clone();
                }
                "socksproxy.outproxy.enabled" => {
                    config.socksproxy_outproxy_enabled = boolean(value)?;
                }
                "socksproxy.outproxy" => {
                    if !valid_outproxy_host(value) {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.socksproxy_outproxy = value.clone();
                }
                "socksproxy.outproxyport" => {
                    config.socksproxy_outproxy_port = number(value)?;
                }
                "httpproxy.outproxy" => {
                    if value.is_empty() {
                        config.httpproxy_outproxy = None;
                    } else if value.len() > 2048
                        || value
                            .bytes()
                            .any(|byte| byte.is_ascii_control() || byte == b' ')
                    {
                        return Err(ConfigError::InvalidValue);
                    } else {
                        let mut url = crate::http::Url::default();
                        if !url.parse(value)
                            || url.schema != "http"
                            || !url.host.ends_with(".i2p")
                            || url.host.len() > 255
                            || !url.user.is_empty()
                            || !url.pass.is_empty()
                            || (!url.path.is_empty() && url.path != "/")
                            || url.has_query
                            || !url.frag.is_empty()
                        {
                            return Err(ConfigError::InvalidValue);
                        }
                        config.httpproxy_outproxy = Some(value.clone());
                    }
                }
                "httpproxy.inbound.length"
                | "httpproxy.outbound.length"
                | "httpproxy.inbound.quantity"
                | "httpproxy.outbound.quantity"
                | "httpproxy.inbound.lengthVariance"
                | "httpproxy.outbound.lengthVariance"
                | "httpproxy.latency.min"
                | "httpproxy.latency.max"
                | "httpproxy.i2p.streaming.maxOutboundSpeed"
                | "httpproxy.i2p.streaming.maxInboundSpeed"
                | "httpproxy.i2p.streaming.profile"
                | "httpproxy.i2p.streaming.maxWindowSize" => {
                    config.httpproxy_destination.apply(
                        key.strip_prefix("httpproxy.")
                            .ok_or(ConfigError::InvalidValue)?,
                        value,
                    )?;
                }
                "httpproxy.i2cp.closeIdleTime" => config.httpproxy_close_idle_ms = number(value)?,
                "httpproxy.i2cp.newDestOnResume" => {
                    config.httpproxy_new_dest_on_resume = boolean(value)?
                }
                "httpproxy.addresshelper" => config.httpproxy_addresshelper = boolean(value)?,
                "httpproxy.senduseragent" => config.httpproxy_senduseragent = boolean(value)?,
                "socksproxy.inbound.length"
                | "socksproxy.outbound.length"
                | "socksproxy.inbound.quantity"
                | "socksproxy.outbound.quantity"
                | "socksproxy.inbound.lengthVariance"
                | "socksproxy.outbound.lengthVariance"
                | "socksproxy.latency.min"
                | "socksproxy.latency.max"
                | "socksproxy.i2p.streaming.maxOutboundSpeed"
                | "socksproxy.i2p.streaming.maxInboundSpeed"
                | "socksproxy.i2p.streaming.profile"
                | "socksproxy.i2p.streaming.maxWindowSize" => {
                    config.socksproxy_destination.apply(
                        key.strip_prefix("socksproxy.")
                            .ok_or(ConfigError::InvalidValue)?,
                        value,
                    )?;
                }
                "socksproxy.i2cp.closeIdleTime" => config.socksproxy_close_idle_ms = number(value)?,
                "socksproxy.i2cp.newDestOnResume" => {
                    config.socksproxy_new_dest_on_resume = boolean(value)?
                }
                "shareddest.inbound.length"
                | "shareddest.outbound.length"
                | "shareddest.inbound.quantity"
                | "shareddest.outbound.quantity"
                | "shareddest.i2p.streaming.profile" => {
                    config.shareddest_destination.apply(
                        key.strip_prefix("shareddest.")
                            .ok_or(ConfigError::InvalidValue)?,
                        value,
                    )?;
                }
                "shareddest.i2cp.leaseSetType" => {
                    let value = number::<u8>(value)?;
                    if !matches!(value, 3 | 5) {
                        return Err(ConfigError::UnsupportedOption);
                    }
                    config.shareddest_lease_set_type = value;
                    config.shareddest_destination.lease_set_type = value;
                }
                "shareddest.i2cp.leaseSetEncType" => {
                    if !valid_lease_set_enc_type(value) {
                        return Err(ConfigError::UnsupportedOption);
                    }
                    config.shareddest_lease_set_enc_type = value.clone();
                }
                "httpproxy.i2cp.leaseSetPrivKey" | "socksproxy.i2cp.leaseSetPrivKey" => {
                    if !valid_lease_set_priv_key(value) {
                        return Err(ConfigError::InvalidValue);
                    }
                    let decoded = if value.is_empty() {
                        None
                    } else {
                        Some(
                            destination::decode_fixed32(value)
                                .map_err(|_| ConfigError::InvalidValue)?,
                        )
                    };
                    if key.starts_with("httpproxy") {
                        config.httpproxy_lease_set_priv_key = value.clone();
                        config.httpproxy_destination.lease_set_priv_key = decoded;
                    } else {
                        config.socksproxy_lease_set_priv_key = value.clone();
                        config.socksproxy_destination.lease_set_priv_key = decoded;
                    }
                }
                "http.lang" => {
                    if !crate::i18n::is_supported_language(value) {
                        return Err(ConfigError::UnsupportedOption);
                    }
                    config.http_lang = value.clone();
                }
                "http.showTotalTCSR" => config.http_show_total_tcsr = boolean(value)?,
                "http.theme" => {
                    if !matches!(value.as_str(), "light" | "dark") {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.http_theme = value.clone();
                }
                "http.webroot" => {
                    if value.is_empty()
                        || value.len() > 128
                        || !value.starts_with('/')
                        || value
                            .bytes()
                            .any(|byte| byte.is_ascii_control() || byte == b' ')
                        || value.split('/').any(|part| part == "..")
                    {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.http_webroot = value.clone();
                }
                "ntcp2.enabled" => config.ntcp2_enabled = boolean(value)?,
                "ntcp2.published" => config.ntcp2_published = boolean(value)?,
                "ntcp2.port" => config.ntcp2_port = number(value)?,
                "ntcp2.addressv6" => {
                    config.ntcp2_addressv6 = value
                        .parse::<std::net::Ipv6Addr>()
                        .map_err(|_| ConfigError::InvalidValue)?
                }
                "ntcp2.proxy" => {
                    if value.is_empty() {
                        config.ntcp2_proxy = None;
                    } else if !valid_proxy_url(value) {
                        return Err(ConfigError::InvalidValue);
                    } else {
                        config.ntcp2_proxy = Some(value.clone());
                    }
                }
                "ntcp2.version" => {
                    let version = number::<u8>(value)?;
                    if !(2..=5).contains(&version) {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.ntcp2_version = version;
                }
                "ssu2.enabled" => config.ssu2_enabled = boolean(value)?,
                "ssu2.published" => config.ssu2_published = boolean(value)?,
                "ssu2.port" => config.ssu2_port = number(value)?,
                "ssu2.mtu4" => config.ssu2_mtu4 = number(value)?,
                "ssu2.mtu6" => config.ssu2_mtu6 = number(value)?,
                "ssu2.firewalled4" => config.ssu2_firewalled4 = boolean(value)?,
                "ssu2.firewalled6" => config.ssu2_firewalled6 = boolean(value)?,
                "ssu2.version" => {
                    let version = number::<u8>(value)?;
                    if !(2..=4).contains(&version) {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.ssu2_version = version;
                }
                "ssu2.proxy" => {
                    if value.is_empty() {
                        config.ssu2_proxy = None;
                    } else if !valid_proxy_url(value)
                        || !(value.starts_with("socks://") || value.starts_with("socks5://"))
                    {
                        return Err(ConfigError::InvalidValue);
                    } else {
                        config.ssu2_proxy = Some(value.clone());
                    }
                }
                "upnp.enabled" => config.upnp_enabled = boolean(value)?,
                "upnp.name" => {
                    if value.is_empty()
                        || value.len() > 64
                        || !value
                            .bytes()
                            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
                    {
                        return Err(ConfigError::InvalidValue);
                    }
                    config.upnp_name = value.clone();
                }
                "bandwidth" => {
                    config.bandwidth = match value.as_str() {
                        "L" => Bandwidth::Limited(32),
                        "O" => Bandwidth::Limited(256),
                        "P" => Bandwidth::Limited(2048),
                        "X" => Bandwidth::Unlimited,
                        _ => {
                            let value = number::<u32>(value)?;
                            if value == 0 {
                                return Err(ConfigError::InvalidValue);
                            }
                            Bandwidth::Limited(value)
                        }
                    }
                }
                "reseed.verify" => {
                    if !boolean(value)? {
                        return Err(ConfigError::UnsafeSetting);
                    }
                }
                "nettime.enabled" => config.ntp_enabled = boolean(value)?,
                "nettime.frompeers" => config.ntp_from_peers = boolean(value)?,
                "persist.profiles" => config.persist_profiles = boolean(value)?,
                "persist.addressbook" => config.persist_addressbook = boolean(value)?,
                "persist.netdbinterval" => config.persist_netdb_interval_seconds = number(value)?,
                "trust.enabled" => config.trust_enabled = boolean(value)?,
                "trust.hidden" => config.trust_hidden = boolean(value)?,
                "trust.family" => {
                    config.trust_family = if value.is_empty() {
                        String::new()
                    } else {
                        crate::family::canonical_list(value)
                            .map_err(|_| ConfigError::InvalidValue)?
                    };
                }
                "notransit" => config.notransit = boolean(value)?,
                "limits.coresize" => config.limits_coresize = number(value)?,
                "limits.openfiles" => config.limits_openfiles = number(value)?,
                "limits.zombies" => config.limits_zombies_micros = parse_percent_micros(value)?,
                "limits.transittunnels" => config.max_transit_tunnels = number(value)?,
                "trust.routers" => {
                    config.trust_routers.clear();
                    if !value.is_empty() {
                        for entry in value.split(',') {
                            let entry = entry.trim();
                            if entry.is_empty() || config.trust_routers.len() == 64 {
                                return Err(ConfigError::InvalidValue);
                            }
                            let mut bytes = [0u8; 32];
                            let size = base64_decode(
                                entry.as_bytes(),
                                &mut bytes,
                                Limits {
                                    input: 44,
                                    output: 32,
                                },
                            )
                            .map_err(|_| ConfigError::InvalidValue)?;
                            if size != 32 || bytes.iter().all(|byte| *byte == 0) {
                                return Err(ConfigError::InvalidValue);
                            }
                            let hash = RouterHash::from_bytes(bytes);
                            if config.trust_routers.contains(&hash) {
                                return Err(ConfigError::InvalidValue);
                            }
                            config.trust_routers.push(hash);
                        }
                    }
                }
                "precomputation.elgamal" => {
                    config.precomputation_elgamal = boolean(value)?;
                }
                "meshnets.yggdrasil" => {
                    config.meshnets_yggdrasil = boolean(value)?;
                }
                "meshnets.yggaddress" => {
                    config.meshnets_yggaddress = if value.is_empty() {
                        None
                    } else {
                        let address = value
                            .parse::<std::net::Ipv6Addr>()
                            .map_err(|_| ConfigError::InvalidValue)?;
                        if !is_yggdrasil_ipv6(address) {
                            return Err(ConfigError::InvalidValue);
                        }
                        Some(address)
                    };
                }
                "exploratory.outbound.length" => config.outbound_length = number(value)?,
                "exploratory.inbound.length" => config.inbound_length = number(value)?,
                "exploratory.outbound.quantity" => config.outbound_quantity = number(value)?,
                "exploratory.inbound.quantity" => config.inbound_quantity = number(value)?,
                "nettime.ntpsyncinterval" => config.ntp_interval_hours = number(value)?,
                "nettime.ntpservers" => {
                    config.ntp_servers.clear();
                    if value.is_empty() {
                        continue;
                    }
                    for server in value.split(',') {
                        let server = server.trim();
                        if server.is_empty()
                            || server.len() > 253
                            || !server.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || b".:-[]".contains(&byte)
                            })
                            || config.ntp_servers.len() == 16
                        {
                            return Err(ConfigError::InvalidValue);
                        }
                        config.ntp_servers.push(server.to_owned());
                    }
                }
                _ => return Err(ConfigError::UnsupportedOption),
            }
        }
        config.httpproxy_destination.validate()?;
        config.socksproxy_destination.validate()?;
        config.shareddest_destination.validate()?;
        if config.network_id == 0
            || (!config.ipv4 && !config.ipv6)
            || config.share > 100
            || config.ntp_interval_hours == 0
            || config.ntp_interval_hours > 8760
            || (config.ntp_enabled && config.ntp_servers.len() < 3)
            || !(15..=1800).contains(&config.persist_netdb_interval_seconds)
            || (config.log_destination == LogDestination::File && config.log_file.is_none())
            || (matches!(
                config.log_destination,
                LogDestination::Stdout | LogDestination::Syslog
            ) && config.log_file.is_some())
            || (config.trust_enabled
                && config.trust_routers.is_empty()
                && config.trust_family.is_empty())
            || (config.trust_hidden && !config.trust_enabled)
            || !(2..=25_000).contains(&config.max_transit_tunnels)
            || !(1..=8).contains(&config.outbound_length)
            || !(1..=8).contains(&config.inbound_length)
            || config.outbound_quantity > 16
            || config.inbound_quantity > 16
            || (config.ssu2_mtu4 != 0 && !(1280..=1500).contains(&config.ssu2_mtu4))
            || (config.ssu2_mtu6 != 0 && !(1280..=1500).contains(&config.ssu2_mtu6))
            || config.socksproxy_outproxy_port == 0
            || config.httpproxy_close_idle_ms > 86_400_000
            || (config.httpproxy_new_dest_on_resume && config.httpproxy_close_idle_ms == 0)
            || config.socksproxy_close_idle_ms > 86_400_000
            || (config.socksproxy_new_dest_on_resume && config.socksproxy_close_idle_ms == 0)
            || (config.http_auth && config.http_pass.is_empty())
            || (config.address4.is_some() && !config.ipv4)
            || (config.address6.is_some() && (config.ipv4 || !config.ipv6))
            || config.host.is_some_and(|host| match host {
                IpAddr::V4(_) => !config.ipv4,
                IpAddr::V6(_) => !config.ipv6,
            })
        {
            return Err(ConfigError::InvalidValue);
        }
        Ok(config)
    }

    /// Log level, bandwidth, transit share and SNTP configuration can be
    /// applied live by the live runtime; identity/network, listen port and
    /// unsupported peer-derived time still require a restart.
    pub fn reload_requires_restart(&self, replacement: &Self) -> bool {
        self.data_dir != replacement.data_dir
            || self.conf != replacement.conf
            || self.family != replacement.family
            || self.service != replacement.service
            || self.reservedrange != replacement.reservedrange
            || self.insomnia != replacement.insomnia
            || self.close_action != replacement.close_action
            || self.openbsd_pledge_file != replacement.openbsd_pledge_file
            || self.openbsd_unveil_file != replacement.openbsd_unveil_file
            || self.openbsd_unveil_enabled != replacement.openbsd_unveil_enabled
            || self.openbsd_pledge_enabled != replacement.openbsd_pledge_enabled
            || self.unix_handle_sigtstp != replacement.unix_handle_sigtstp
            || self.floodfill != replacement.floodfill
            || self.host != replacement.host
            || self.host_port != replacement.host_port
            || self.address4 != replacement.address4
            || self.address6 != replacement.address6
            || self.nat != replacement.nat
            || self.stan != replacement.stan
            || self.daemon != replacement.daemon
            || self.tun_conf != replacement.tun_conf
            || self.tunnels_dir != replacement.tunnels_dir
            || self.certs_dir != replacement.certs_dir
            || self.reseed_file != replacement.reseed_file
            || self.reseed_zipfile != replacement.reseed_zipfile
            || self.reseed_proxy != replacement.reseed_proxy
            || self.reseed_threshold != replacement.reseed_threshold
            || self.reseed_urls != replacement.reseed_urls
            || self.reseed_ygg_urls != replacement.reseed_ygg_urls
            || self.reseed_follow_redirects != replacement.reseed_follow_redirects
            || self.log_destination != replacement.log_destination
            || self.log_file != replacement.log_file
            || self.log_clftime != replacement.log_clftime
            || self.pid_file != replacement.pid_file
            || self.upnp_enabled != replacement.upnp_enabled
            || self.upnp_name != replacement.upnp_name
            || self.addressbook_enabled != replacement.addressbook_enabled
            || self.addressbook_default_url != replacement.addressbook_default_url
            || self.addressbook_subscriptions != replacement.addressbook_subscriptions
            || self.addressbook_hostsfile != replacement.addressbook_hostsfile
            || self.sam_enabled != replacement.sam_enabled
            || self.sam_address != replacement.sam_address
            || self.sam_port != replacement.sam_port
            || self.sam_udp_port != replacement.sam_udp_port
            || self.bob_enabled != replacement.bob_enabled
            || self.bob_address != replacement.bob_address
            || self.bob_port != replacement.bob_port
            || self.i2cp_enabled != replacement.i2cp_enabled
            || self.i2cp_address != replacement.i2cp_address
            || self.i2cp_port != replacement.i2cp_port
            || self.sam_singlethread != replacement.sam_singlethread
            || self.i2cp_singlethread != replacement.i2cp_singlethread
            || self.i2cp_inbound_limit != replacement.i2cp_inbound_limit
            || self.i2cp_outbound_limit != replacement.i2cp_outbound_limit
            || self.i2pcontrol_enabled != replacement.i2pcontrol_enabled
            || self.i2pcontrol_address != replacement.i2pcontrol_address
            || self.i2pcontrol_port != replacement.i2pcontrol_port
            || self.i2pcontrol_password != replacement.i2pcontrol_password
            || self.i2pcontrol_cert != replacement.i2pcontrol_cert
            || self.i2pcontrol_key != replacement.i2pcontrol_key
            || self.httpproxy_enabled != replacement.httpproxy_enabled
            || self.httpproxy_address != replacement.httpproxy_address
            || self.httpproxy_port != replacement.httpproxy_port
            || self.socksproxy_enabled != replacement.socksproxy_enabled
            || self.socksproxy_address != replacement.socksproxy_address
            || self.socksproxy_port != replacement.socksproxy_port
            || self.http_enabled != replacement.http_enabled
            || self.http_address != replacement.http_address
            || self.http_port != replacement.http_port
            || self.http_auth != replacement.http_auth
            || self.http_user != replacement.http_user
            || self.http_pass != replacement.http_pass
            || self.http_strict_headers != replacement.http_strict_headers
            || self.http_hostname != replacement.http_hostname
            || self.http_webroot != replacement.http_webroot
            || self.http_lang != replacement.http_lang
            || self.http_show_total_tcsr != replacement.http_show_total_tcsr
            || self.http_theme != replacement.http_theme
            || self.httpproxy_signaturetype != replacement.httpproxy_signaturetype
            || self.httpproxy_lease_set_type != replacement.httpproxy_lease_set_type
            || self.httpproxy_lease_set_enc_type != replacement.httpproxy_lease_set_enc_type
            || self.httpproxy_lease_set_priv_key != replacement.httpproxy_lease_set_priv_key
            || self.httpproxy_keys != replacement.httpproxy_keys
            || self.httpproxy_outproxy != replacement.httpproxy_outproxy
            || self.httpproxy_destination != replacement.httpproxy_destination
            || self.httpproxy_close_idle_ms != replacement.httpproxy_close_idle_ms
            || self.httpproxy_new_dest_on_resume != replacement.httpproxy_new_dest_on_resume
            || self.socksproxy_keys != replacement.socksproxy_keys
            || self.socksproxy_outproxy_enabled != replacement.socksproxy_outproxy_enabled
            || self.socksproxy_outproxy != replacement.socksproxy_outproxy
            || self.socksproxy_outproxy_port != replacement.socksproxy_outproxy_port
            || self.httpproxy_addresshelper != replacement.httpproxy_addresshelper
            || self.httpproxy_senduseragent != replacement.httpproxy_senduseragent
            || self.socksproxy_signaturetype != replacement.socksproxy_signaturetype
            || self.socksproxy_lease_set_type != replacement.socksproxy_lease_set_type
            || self.socksproxy_lease_set_enc_type != replacement.socksproxy_lease_set_enc_type
            || self.socksproxy_lease_set_priv_key != replacement.socksproxy_lease_set_priv_key
            || self.socksproxy_destination != replacement.socksproxy_destination
            || self.socksproxy_close_idle_ms != replacement.socksproxy_close_idle_ms
            || self.socksproxy_new_dest_on_resume != replacement.socksproxy_new_dest_on_resume
            || self.shareddest_destination != replacement.shareddest_destination
            || self.shareddest_lease_set_type != replacement.shareddest_lease_set_type
            || self.shareddest_lease_set_enc_type != replacement.shareddest_lease_set_enc_type
            || self.ntcp2_enabled != replacement.ntcp2_enabled
            || self.ntcp2_published != replacement.ntcp2_published
            || self.ntcp2_port != replacement.ntcp2_port
            || self.ntcp2_addressv6 != replacement.ntcp2_addressv6
            || self.ntcp2_proxy != replacement.ntcp2_proxy
            || self.ntcp2_version != replacement.ntcp2_version
            || self.ssu2_enabled != replacement.ssu2_enabled
            || self.ssu2_published != replacement.ssu2_published
            || self.ssu2_port != replacement.ssu2_port
            || self.ssu2_mtu4 != replacement.ssu2_mtu4
            || self.ssu2_mtu6 != replacement.ssu2_mtu6
            || self.ssu2_firewalled4 != replacement.ssu2_firewalled4
            || self.ssu2_firewalled6 != replacement.ssu2_firewalled6
            || self.ssu2_proxy != replacement.ssu2_proxy
            || self.ssu2_version != replacement.ssu2_version
            || self.network_id != replacement.network_id
            || self.ipv4 != replacement.ipv4
            || self.ipv6 != replacement.ipv6
            || self.port != replacement.port
            || self.ifname != replacement.ifname
            || self.ifname4 != replacement.ifname4
            || self.ifname6 != replacement.ifname6
            || self.ntp_from_peers != replacement.ntp_from_peers
            || self.outbound_length != replacement.outbound_length
            || self.outbound_quantity != replacement.outbound_quantity
            || self.inbound_length != replacement.inbound_length
            || self.inbound_quantity != replacement.inbound_quantity
            || self.precomputation_elgamal != replacement.precomputation_elgamal
            || self.meshnets_yggdrasil != replacement.meshnets_yggdrasil
            || self.meshnets_yggaddress != replacement.meshnets_yggaddress
            || self.trust_enabled != replacement.trust_enabled
            || self.trust_hidden != replacement.trust_hidden
            || self.trust_family != replacement.trust_family
            || self.trust_routers != replacement.trust_routers
            || self.limits_coresize != replacement.limits_coresize
            || self.limits_openfiles != replacement.limits_openfiles
            || self.limits_zombies_micros != replacement.limits_zombies_micros
    }
}
