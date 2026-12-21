//! Bounded I2PControl JSON-RPC offline engine (Linux HTTP loopback scope).
//! Supports Authenticate, Echo, RouterInfo, I2PControl password change and
//! RouterManager Shutdown with OS-random expiring tokens; unknown methods fail.
use ghosts_i2p_core::{
    encoding::{Limits, base64_decode},
    family,
    time::Timestamp,
};
use ghosts_i2p_crypto::modern::rng::random_array;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{File, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub const MAX_REQUEST: usize = 64 * 1024;
pub const TOKEN_LIFETIME: u64 = 600;
pub const MAX_TOKENS: usize = 64;
pub const MAX_SNAPSHOT_PEERS: usize = 128;
pub const MAX_SNAPSHOT_SERVICES: usize = 64;
pub const MAX_SNAPSHOT_DESTINATIONS: usize = 64;
pub const MAX_SNAPSHOT_STREAMS: usize = 64;
pub const MAX_SNAPSHOT_NETDB_PAGE: usize = 200;
pub const MAX_LOG_ENTRIES: usize = 256;
pub const MAX_LOG_MESSAGE: usize = 256;

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}
struct Parser<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.p < self.b.len() && self.b[self.p].is_ascii_whitespace() {
            self.p += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value, ()> {
        if depth > 16 {
            return Err(());
        }
        self.ws();
        let byte = *self.b.get(self.p).ok_or(())?;
        match byte {
            b'"' => self.string().map(Value::String),
            b'{' => {
                self.p += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.b.get(self.p) == Some(&b'}') {
                    self.p += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.ws();
                    if self.b.get(self.p) != Some(&b'"') {
                        return Err(());
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.b.get(self.p) != Some(&b':') {
                        return Err(());
                    }
                    self.p += 1;
                    let value = self.value(depth + 1)?;
                    if map.insert(key, value).is_some() {
                        return Err(());
                    }
                    self.ws();
                    match self.b.get(self.p) {
                        Some(b',') => self.p += 1,
                        Some(b'}') => {
                            self.p += 1;
                            return Ok(Value::Object(map));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                self.p += 1;
                let mut list = Vec::new();
                self.ws();
                if self.b.get(self.p) == Some(&b']') {
                    self.p += 1;
                    return Ok(Value::Array(list));
                }
                loop {
                    list.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.p) {
                        Some(b',') => self.p += 1,
                        Some(b']') => {
                            self.p += 1;
                            return Ok(Value::Array(list));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b't' if self.b[self.p..].starts_with(b"true") => {
                self.p += 4;
                Ok(Value::Bool(true))
            }
            b'f' if self.b[self.p..].starts_with(b"false") => {
                self.p += 5;
                Ok(Value::Bool(false))
            }
            b'n' if self.b[self.p..].starts_with(b"null") => {
                self.p += 4;
                Ok(Value::Null)
            }
            b'-' | b'0'..=b'9' => {
                let start = self.p;
                if byte == b'-' {
                    self.p += 1;
                }
                while self.p < self.b.len() && self.b[self.p].is_ascii_digit() {
                    self.p += 1;
                }
                let text = std::str::from_utf8(&self.b[start..self.p]).map_err(|_| ())?;
                text.parse().map(Value::Number).map_err(|_| ())
            }
            _ => Err(()),
        }
    }
    fn string(&mut self) -> Result<String, ()> {
        if self.b.get(self.p) != Some(&b'"') {
            return Err(());
        }
        self.p += 1;
        let mut out = String::new();
        loop {
            let byte = *self.b.get(self.p).ok_or(())?;
            self.p += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.b.get(self.p).ok_or(())?;
                    self.p += 1;
                    match esc {
                        b'"' | b'\\' | b'/' => out.push(esc as char),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err(()),
                    }
                }
                0..=0x1f => return Err(()),
                b if b < 0x80 => out.push(b as char),
                _ => return Err(()),
            }
        }
    }
    fn parse(input: &'a [u8]) -> Result<Value, ()> {
        let mut p = Parser { b: input, p: 0 };
        let value = p.value(0)?;
        p.ws();
        if p.p != input.len() {
            return Err(());
        }
        Ok(value)
    }
}
fn string_json(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) >= 0x20 => out.push(c),
            _ => {}
        }
    }
    out.push('"');
    out
}
fn error_response(id: Value, code: i64, message: &str) -> String {
    let id = match id {
        Value::String(s) => string_json(&s),
        Value::Number(n) => n.to_string(),
        _ => "null".into(),
    };
    format!(
        "{{\"id\":{id},\"result\":null,\"error\":{{\"code\":{code},\"message\":{}}}}}",
        string_json(message)
    )
}
fn result_response(id: Value, result: &str) -> String {
    let id = match id {
        Value::String(s) => string_json(&s),
        Value::Number(n) => n.to_string(),
        _ => "null".into(),
    };
    format!("{{\"id\":{id},\"result\":{result},\"error\":null}}")
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    pub peers: usize,
    pub ntcp_connections: usize,
    pub outbound_tunnels: usize,
    pub outbound_tunnel_pending: usize,
    pub inbound_tunnels: usize,
    pub inbound_tunnel_pending: usize,
    pub transit_tunnels: usize,
    pub netdb_routers: usize,
    pub streams: usize,
    pub client_connections: usize,
    pub client_listeners: usize,
    pub descriptor_bytes: usize,
    pub network: u8,
    pub socks: bool,
    pub http_proxy: bool,
    pub sam: bool,
    pub i2cp: bool,
    pub tcp_client_forwards: usize,
    pub tcp_server_forwards: usize,
    pub udp_forwarders: usize,
    pub address_book_entries: usize,
    pub ssu2_enabled: bool,
    pub floodfill: bool,
    pub netdb_floodfills: usize,
    pub netdb_leasesets: usize,
    pub floodfill_records: usize,
    pub floodfill_forwarded: u64,
    pub floodfill_lookups: u64,
    pub floodfill_rate_limited: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LeaseSetStatus {
    pub address: String,
    pub store_type: u8,
    pub enc_type: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StreamStatus {
    pub id: u32,
    pub destination: String,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalDestinationStatus {
    pub address: String,
    pub aliases: Vec<String>,
    pub transient: bool,
    pub leasesets: Vec<LeaseSetStatus>,
    pub streams: Vec<StreamStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerStatus {
    pub router: String,
    pub transport: String,
    pub endpoint: String,
    pub country: String,
    pub country_name: String,
    pub caps: String,
    pub version: String,
    pub addresses: u64,
}

/// Cached public metadata for one known NetDb router. Kept separate from the
/// smaller StateSnapshot PeerList so the UI can page through thousands of
/// routers through the dedicated NetDbRouters RPC without bloating every poll.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetDbRouterStatus {
    pub router: String,
    pub country: String,
    pub country_name: String,
    pub caps: String,
    pub version: String,
    pub endpoint: String,
    pub addresses: u64,
    pub age_seconds: u64,
    pub floodfill: bool,
    pub connected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAction {
    Disconnect { router: String },
    Connect { router: String },
    Reconnect { router: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupAction {
    Router { key: String },
    LeaseSet { key: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReseedAction {
    Import { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoIpAction {
    Load { path: String },
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAction {
    Add {
        kind: String,
        name: String,
        listen: String,
        target: String,
        target_port: u16,
        max_connections: u16,
        allowed_peers: Option<Vec<String>>,
        local_destination: Option<String>,
    },
    Remove {
        kind: String,
        name: String,
    },
    Stop {
        kind: String,
        name: String,
    },
    Start {
        kind: String,
        name: String,
    },
    Update {
        kind: String,
        name: String,
        listen: String,
        target: String,
        target_port: u16,
        max_connections: u16,
        allowed_peers: Option<Vec<String>>,
        local_destination: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TorrentStatus {
    pub tunnel: String,
    pub id: u32,
    pub info_hash: String,
    pub name: String,
    pub status: i64,
    pub pending: bool,
    pub downloaded: u64,
    pub total: u64,
    pub uploaded: u64,
    pub peers: usize,
    pub trackers: usize,
    pub dht: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorrentAction {
    Start { tunnel: String, id: u32 },
    Stop { tunnel: String, id: u32 },
    Verify { tunnel: String, id: u32 },
    Reannounce { tunnel: String, id: u32 },
    Remove { tunnel: String, id: u32 },
    AddMagnet { tunnel: String, magnet: String },
    AddTracker { tunnel: String, tracker: String },
    SetDht { tunnel: String, enabled: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelAction {
    Rebuild,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelDetail {
    pub direction: String,
    pub state: String,
    pub first_hop: String,
    pub hops: u32,
    pub age_seconds: u64,
    pub tunnel_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationAction {
    Create,
    Import { path: String },
    Publish { destination: String },
    Withdraw { destination: String },
    Remove { destination: String },
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConfigProposal {
    pub bandwidth_kbps: u64,
    pub log_level: String,
    pub share: u8,
    pub ntp_enabled: bool,
    pub ntp_interval_hours: u32,
    pub ntp_servers: Vec<String>,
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
    pub i2pcontrol_enabled: bool,
    pub i2pcontrol_address: String,
    pub i2pcontrol_port: u16,
    pub i2pcontrol_cert: String,
    pub i2pcontrol_key: String,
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
    pub i2pcontrol_password: String,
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

impl std::fmt::Debug for ConfigProposal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfigProposal { values: <redacted> }")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeoIpView {
    pub configured: bool,
    pub loaded: bool,
    pub prefixes: usize,
    pub countries: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceStatus {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub listen: String,
    pub local_destination: String,
    pub target: String,
    pub acl: String,
    pub max_connections: usize,
    pub allowed_peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSectionInput {
    pub name: String,
    pub kind: String,
    pub address: String,
    pub listen_port: u16,
    pub endpoint: String,
    pub endpoint_port: u16,
    pub keys: String,
    pub accesslist: Vec<String>,
    pub inbound_length: u8,
    pub outbound_length: u8,
    pub inbound_quantity: u8,
    pub outbound_quantity: u8,
    pub profile: u8,
    pub max_window: u16,
    pub close_idle_ms: u64,
    pub new_dest_on_resume: bool,
    pub extra: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelConfigAction {
    Add(TunnelSectionInput),
    Update(TunnelSectionInput),
    Remove { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelConfigSectionStatus {
    pub name: String,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelConfigView {
    pub configured: bool,
    pub sections: Vec<TunnelConfigSectionStatus>,
    pub last_ok: Option<bool>,
    pub last_message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TunnelStatus {
    pub outbound: usize,
    pub outbound_pending: usize,
    pub inbound: usize,
    pub inbound_pending: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogEntry {
    pub time: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigView {
    pub bandwidth_kbps: u64,
    pub log_level: String,
    pub share: u8,
    pub ntp_enabled: bool,
    pub ntp_interval_hours: u32,
    pub ntp_servers: Vec<String>,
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
    pub config_path_configured: bool,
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
    pub ntp_from_peers: bool,
    pub addressbook_enabled: bool,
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
    pub http_password_set: bool,
    pub i2pcontrol_password_set: bool,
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
    pub i2pcontrol_enabled: bool,
    pub i2pcontrol_address: String,
    pub i2pcontrol_port: u16,
    pub i2pcontrol_cert: String,
    pub i2pcontrol_key: String,
    pub certs_dir: String,
    pub precomputation_elgamal: bool,
    pub floodfill: bool,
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

enum LogSinkKind {
    File(File),
    Stdout,
    Syslog(std::os::unix::net::UnixDatagram),
}

struct LogSink {
    kind: LogSinkKind,
    clftime: bool,
}

fn syslog_line(time: u64, level: &str, source: &str, message: &str) -> String {
    let severity = match level {
        "debug" => 7,
        "info" => 6,
        "warn" => 4,
        "error" | "critical" => 3,
        _ => 6,
    };
    format!(
        "<{}>ghosts-i2p[{}]: {} {} {}",
        (1 << 3) + severity,
        std::process::id(),
        log_timestamp(time, false),
        source.replace(['\n', '\r'], " "),
        message.replace(['\n', '\r'], " ")
    )
}

fn log_timestamp(time: u64, clftime: bool) -> String {
    let seconds = time % 86_400;
    let hms = format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    );
    if !clftime {
        return hms;
    }
    let date = Timestamp::from_seconds(time)
        .and_then(|stamp| stamp.date())
        .unwrap_or_else(|_| "00000000".to_owned());
    if date.len() != 8 {
        return format!("[{hms} +0000]");
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = date[4..6].parse::<usize>().unwrap_or(1).clamp(1, 12);
    format!(
        "[{}/{}/{}:{hms} +0000]",
        &date[6..8],
        MONTHS[month - 1],
        &date[..4]
    )
}

pub struct Control {
    password: String,
    tokens: BTreeMap<String, u64>,
    token_lifetime: u64,
    shutdown_requested: bool,
    restart_requested: bool,
    require_auth: bool,
    version: String,
    status: String,
    uptime_seconds: u64,
    stats: RuntimeStats,
    bandwidth_kbps: u64,
    pending_bandwidth: Option<u64>,
    revision: u64,
    destinations: Vec<LocalDestinationStatus>,
    peers: Vec<PeerStatus>,
    netdb_routers: Vec<NetDbRouterStatus>,
    services: Vec<ServiceStatus>,
    torrents: Vec<TorrentStatus>,
    tunnels: TunnelStatus,
    geoip: GeoIpView,
    service_actions: VecDeque<ServiceAction>,
    torrent_actions: VecDeque<TorrentAction>,
    destination_actions: VecDeque<DestinationAction>,
    tunnel_details: Vec<TunnelDetail>,
    tunnel_actions: VecDeque<TunnelAction>,
    tunnel_config: TunnelConfigView,
    tunnel_config_actions: VecDeque<TunnelConfigAction>,
    peer_actions: VecDeque<PeerAction>,
    lookup_actions: VecDeque<LookupAction>,
    reseed_actions: VecDeque<ReseedAction>,
    geoip_actions: VecDeque<GeoIpAction>,
    logs: VecDeque<LogEntry>,
    logs_dropped: u64,
    config_snapshot: ConfigView,
    reload_requested: bool,
    reload_result: Option<(bool, String)>,
    config_proposal: Option<ConfigProposal>,
    apply_result: Option<(bool, String)>,
    log_sink: Option<LogSink>,
}
impl Control {
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: password.into(),
            tokens: BTreeMap::new(),
            token_lifetime: TOKEN_LIFETIME,
            shutdown_requested: false,
            restart_requested: false,
            require_auth: true,
            version: "0.1.0-dev".into(),
            status: "OK".into(),
            uptime_seconds: 0,
            stats: RuntimeStats::default(),
            bandwidth_kbps: 0,
            pending_bandwidth: None,
            revision: 0,
            destinations: Vec::new(),
            peers: Vec::new(),
            netdb_routers: Vec::new(),
            services: Vec::new(),
            torrents: Vec::new(),
            tunnels: TunnelStatus::default(),
            geoip: GeoIpView::default(),
            service_actions: VecDeque::new(),
            torrent_actions: VecDeque::new(),
            destination_actions: VecDeque::new(),
            tunnel_details: Vec::new(),
            tunnel_actions: VecDeque::new(),
            tunnel_config: TunnelConfigView::default(),
            tunnel_config_actions: VecDeque::new(),
            peer_actions: VecDeque::new(),
            lookup_actions: VecDeque::new(),
            reseed_actions: VecDeque::new(),
            geoip_actions: VecDeque::new(),
            logs: VecDeque::new(),
            logs_dropped: 0,
            config_snapshot: ConfigView::default(),
            reload_requested: false,
            reload_result: None,
            config_proposal: None,
            apply_result: None,
            log_sink: None,
        }
    }
    /// Same-user local transport mode: the caller has already enforced
    /// 0600 socket permissions, so methods skip token authentication while
    /// Authenticate still works for clients that send it.
    pub fn local() -> Self {
        let mut control = Self::new(String::new());
        control.require_auth = false;
        control
    }
    /// Handle one request arriving over the private same-user Unix socket.
    /// The 0600 socket is the authentication boundary, so local requests skip
    /// token checks even when an I2PControl network password is configured.
    pub fn handle_local(&mut self, input: &[u8], now: u64) -> Vec<u8> {
        let require_auth = self.require_auth;
        self.require_auth = false;
        let response = self.handle(input, now);
        self.require_auth = require_auth;
        response
    }
    /// Append redacted daemon logs to a private regular file. The file is
    /// created mode 0600 and symlinks/non-regular targets are rejected.
    pub fn set_log_file(&mut self, path: &Path, clftime: bool) -> Result<(), &'static str> {
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err("invalid logfile path");
        }
        if let Ok(metadata) = std::fs::symlink_metadata(path)
            && !metadata.file_type().is_file()
        {
            return Err("invalid logfile path");
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(path)
            .map_err(|_| "cannot open logfile")?;
        let metadata = file.metadata().map_err(|_| "cannot open logfile")?;
        if !metadata.is_file() {
            return Err("invalid logfile path");
        }
        let _ = std::fs::set_permissions(path, Permissions::from_mode(0o600));
        self.log_sink = Some(LogSink {
            kind: LogSinkKind::File(file),
            clftime,
        });
        Ok(())
    }
    /// Select stdout for redacted daemon log lines (`log=stdout`).
    pub fn set_log_stdout(&mut self, clftime: bool) {
        self.log_sink = Some(LogSink {
            kind: LogSinkKind::Stdout,
            clftime,
        });
    }
    /// Send redacted daemon logs to the local Linux syslog datagram socket.
    pub fn set_log_syslog(&mut self, clftime: bool) -> Result<(), &'static str> {
        let socket = std::os::unix::net::UnixDatagram::unbound()
            .map_err(|_| "cannot create syslog socket")?;
        socket
            .connect("/dev/log")
            .map_err(|_| "cannot connect syslog socket")?;
        self.log_sink = Some(LogSink {
            kind: LogSinkKind::Syslog(socket),
            clftime,
        });
        Ok(())
    }
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }
    pub fn restart_requested(&self) -> bool {
        self.restart_requested
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    fn touch(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }
    pub fn set_router_info(&mut self, version: &str, status: &str, uptime_seconds: u64) {
        if self.version != version || self.status != status || self.uptime_seconds != uptime_seconds
        {
            self.version = version.into();
            self.status = status.into();
            self.uptime_seconds = uptime_seconds;
            self.touch();
        }
    }
    pub fn set_runtime_stats(&mut self, stats: RuntimeStats) {
        if self.stats != stats {
            self.stats = stats;
            self.touch();
        }
    }
    pub fn set_bandwidth_kbps(&mut self, kbps: u64) {
        if self.bandwidth_kbps != kbps {
            self.bandwidth_kbps = kbps;
            self.touch();
        }
    }
    pub fn bandwidth_kbps(&self) -> u64 {
        self.bandwidth_kbps
    }
    pub fn take_bandwidth_update(&mut self) -> Option<u64> {
        self.pending_bandwidth.take()
    }
    pub fn set_local_destinations(&mut self, mut destinations: Vec<LocalDestinationStatus>) {
        if destinations.len() > MAX_SNAPSHOT_DESTINATIONS {
            destinations.truncate(MAX_SNAPSHOT_DESTINATIONS);
        }
        if self.destinations != destinations {
            self.destinations = destinations;
            self.touch();
        }
    }
    pub fn set_peer_statuses(&mut self, mut peers: Vec<PeerStatus>) {
        peers.sort_by(|a, b| {
            (&a.transport, &a.router, &a.endpoint).cmp(&(&b.transport, &b.router, &b.endpoint))
        });
        if peers.len() > MAX_SNAPSHOT_PEERS {
            peers.truncate(MAX_SNAPSHOT_PEERS);
        }
        if self.peers != peers {
            self.peers = peers;
            self.touch();
        }
    }
    /// Cache all known routers for the dedicated NetDb page. This deliberately
    /// does not bump the StateSnapshot revision so the UI can page the list
    /// independently without making every snapshot consumer re-fetch.
    pub fn set_netdb_router_statuses(&mut self, mut routers: Vec<NetDbRouterStatus>) {
        routers.sort_by(|a, b| {
            let a_unknown = a.country.is_empty() || a.country == "Unknown";
            let b_unknown = b.country.is_empty() || b.country == "Unknown";
            (a_unknown, a.country.as_str(), a.router.as_str()).cmp(&(
                b_unknown,
                b.country.as_str(),
                b.router.as_str(),
            ))
        });
        if self.netdb_routers != routers {
            self.netdb_routers = routers;
        }
    }
    pub fn set_service_statuses(&mut self, mut services: Vec<ServiceStatus>) {
        services.sort_by(|a, b| (&a.kind, &a.name, &a.listen).cmp(&(&b.kind, &b.name, &b.listen)));
        if services.len() > MAX_SNAPSHOT_SERVICES {
            services.truncate(MAX_SNAPSHOT_SERVICES);
        }
        if self.services != services {
            self.services = services;
            self.touch();
        }
    }
    pub fn set_tunnel_status(&mut self, tunnels: TunnelStatus) {
        if self.tunnels != tunnels {
            self.tunnels = tunnels;
            self.touch();
        }
    }
    pub fn set_torrent_statuses(&mut self, mut torrents: Vec<TorrentStatus>) {
        torrents.sort_by(|a, b| (&a.tunnel, a.id).cmp(&(&b.tunnel, b.id)));
        if torrents.len() > MAX_SNAPSHOT_SERVICES {
            torrents.truncate(MAX_SNAPSHOT_SERVICES);
        }
        if self.torrents != torrents {
            self.torrents = torrents;
            self.touch();
        }
    }
    pub fn take_service_actions(&mut self) -> Vec<ServiceAction> {
        self.service_actions.drain(..).collect()
    }
    pub fn take_torrent_actions(&mut self) -> Vec<TorrentAction> {
        self.torrent_actions.drain(..).collect()
    }
    pub fn take_destination_actions(&mut self) -> Vec<DestinationAction> {
        self.destination_actions.drain(..).collect()
    }
    pub fn take_tunnel_actions(&mut self) -> Vec<TunnelAction> {
        self.tunnel_actions.drain(..).collect()
    }
    pub fn set_tunnel_config(&mut self, mut config: TunnelConfigView) {
        if config.sections.len() > 64 {
            config.sections.truncate(64);
        }
        if self.tunnel_config.configured != config.configured
            || self.tunnel_config.sections != config.sections
        {
            self.tunnel_config.configured = config.configured;
            self.tunnel_config.sections = config.sections;
            self.touch();
        }
    }
    pub fn take_tunnel_config_actions(&mut self) -> Vec<TunnelConfigAction> {
        self.tunnel_config_actions.drain(..).collect()
    }
    pub fn set_tunnel_config_result_at(
        &mut self,
        result: Result<(TunnelConfigView, String), String>,
        now: u64,
    ) {
        match result {
            Ok((view, message)) => {
                self.tunnel_config.configured = view.configured;
                self.tunnel_config.sections = view.sections;
                self.tunnel_config.last_ok = Some(true);
                self.tunnel_config.last_message = message.clone();
                self.touch();
                self.push_log(now, "info", "tunnels", message);
            }
            Err(message) => {
                self.tunnel_config.last_ok = Some(false);
                self.tunnel_config.last_message = message.clone();
                self.touch();
                self.push_log(now, "warn", "tunnels", message);
            }
        }
    }
    fn tunnel_config_json(&self) -> String {
        let mut sections = String::from("[");
        for (index, section) in self.tunnel_config.sections.iter().enumerate() {
            if index > 0 {
                sections.push(',');
            }
            sections.push_str(&format!(
                "{{\"name\":{},\"kind\":{},\"summary\":{}}}",
                string_json(&section.name),
                string_json(&section.kind),
                string_json(&section.summary)
            ));
        }
        sections.push(']');
        let last_ok = match self.tunnel_config.last_ok {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        format!(
            "{{\"Configured\":{},\"Sections\":{sections},\"LastOk\":{last_ok},\"LastMessage\":{}}}",
            self.tunnel_config.configured,
            string_json(&self.tunnel_config.last_message)
        )
    }
    pub fn take_peer_actions(&mut self) -> Vec<PeerAction> {
        self.peer_actions.drain(..).collect()
    }
    pub fn take_lookup_actions(&mut self) -> Vec<LookupAction> {
        self.lookup_actions.drain(..).collect()
    }
    pub fn take_reseed_actions(&mut self) -> Vec<ReseedAction> {
        self.reseed_actions.drain(..).collect()
    }
    pub fn take_geoip_actions(&mut self) -> Vec<GeoIpAction> {
        self.geoip_actions.drain(..).collect()
    }
    pub fn set_tunnel_details(&mut self, mut details: Vec<TunnelDetail>) {
        if details.len() > 64 {
            details.truncate(64);
        }
        if self.tunnel_details != details {
            self.tunnel_details = details;
            self.touch();
        }
    }
    fn tunnels_json(&self) -> String {
        let mut out = String::from("[");
        for (index, tunnel) in self.tunnel_details.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"direction\":{},\"state\":{},\"firstHop\":{},\"hops\":{},\"ageSeconds\":{},\"tunnelId\":{}}}",
                string_json(&tunnel.direction),
                string_json(&tunnel.state),
                string_json(&tunnel.first_hop),
                tunnel.hops,
                tunnel.age_seconds,
                tunnel.tunnel_id
            ));
        }
        out.push(']');
        out
    }
    pub fn set_geoip_status(&mut self, geoip: GeoIpView) {
        if self.geoip != geoip {
            self.geoip = geoip;
            self.touch();
        }
    }
    fn geoip_json(&self) -> String {
        format!(
            "{{\"Configured\":{},\"Loaded\":{},\"Prefixes\":{},\"Countries\":{},\"Message\":{}}}",
            self.geoip.configured,
            self.geoip.loaded,
            self.geoip.prefixes,
            self.geoip.countries,
            string_json(&self.geoip.message)
        )
    }
    /// Bounded newest-first slice of the in-memory redacted log ring.
    pub fn log_snapshot(&self, limit: usize, level: Option<&str>) -> Vec<LogEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let limit = limit.min(MAX_LOG_ENTRIES);
        let matching: Vec<&LogEntry> = self
            .logs
            .iter()
            .filter(|entry| level.is_none_or(|level| entry.level == level))
            .collect();
        let start = matching.len().saturating_sub(limit);
        matching[start..]
            .iter()
            .map(|entry| (*entry).clone())
            .collect()
    }

    pub fn logs_dropped_count(&self) -> u64 {
        self.logs_dropped
    }

    pub fn push_log(&mut self, time: u64, level: &str, source: &str, message: impl Into<String>) {
        let level = match level {
            "debug" | "info" | "warn" | "error" => level,
            _ => "info",
        };
        let mut message = message.into();
        if message.len() > MAX_LOG_MESSAGE {
            let mut end = MAX_LOG_MESSAGE;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
        }
        let rank = |value: &str| match value {
            "debug" => 0,
            "info" => 1,
            "warn" => 2,
            "error" => 3,
            "critical" => 4,
            "none" => 5,
            _ => 0,
        };
        if matches!(
            self.config_snapshot.log_level.as_str(),
            "debug" | "info" | "warn" | "error" | "critical" | "none"
        ) && rank(level) < rank(&self.config_snapshot.log_level)
        {
            return;
        }
        let mut source = source.to_owned();
        if source.len() > 32 {
            let mut end = 32;
            while !source.is_char_boundary(end) {
                end -= 1;
            }
            source.truncate(end);
        }
        let mut sink_failed = false;
        if let Some(sink) = self.log_sink.as_mut() {
            let write_result = match &mut sink.kind {
                LogSinkKind::File(file) => {
                    let line = format!(
                        "{} {} {} {}\n",
                        log_timestamp(time, sink.clftime),
                        level,
                        source.replace(['\n', '\r'], " "),
                        message.replace(['\n', '\r'], " ")
                    );
                    file.write_all(line.as_bytes())
                }
                LogSinkKind::Stdout => {
                    let line = format!(
                        "{} {} {} {}\n",
                        log_timestamp(time, sink.clftime),
                        level,
                        source.replace(['\n', '\r'], " "),
                        message.replace(['\n', '\r'], " ")
                    );
                    std::io::stdout().lock().write_all(line.as_bytes())
                }
                LogSinkKind::Syslog(socket) => {
                    let line = syslog_line(time, level, &source, &message);
                    socket.send(line.as_bytes()).map(|_| ())
                }
            };
            if write_result.is_err() {
                sink_failed = true;
            }
        }
        if sink_failed {
            self.log_sink = None;
        }
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
            self.logs_dropped = self.logs_dropped.saturating_add(1);
        }
        self.logs.push_back(LogEntry {
            time,
            level: level.to_owned(),
            source,
            message,
        });
        self.touch();
    }
    pub fn set_config_snapshot(&mut self, config: ConfigView) {
        if self.config_snapshot != config || self.bandwidth_kbps != config.bandwidth_kbps {
            self.bandwidth_kbps = config.bandwidth_kbps;
            self.config_snapshot = config;
            self.touch();
        }
    }
    pub fn take_config_proposal(&mut self) -> Option<ConfigProposal> {
        self.config_proposal.take()
    }
    pub fn set_apply_result_at(&mut self, result: Result<String, String>, now: u64) {
        let (ok, message) = match result {
            Ok(message) => (true, message),
            Err(message) => (false, message),
        };
        self.apply_result = Some((ok, message.clone()));
        self.touch();
        self.push_log(
            now,
            if ok { "info" } else { "warn" },
            "config",
            message.clone(),
        );
    }
    fn parse_service_kind(params: &BTreeMap<String, Value>) -> Result<String, String> {
        let kind = match params.get("Kind") {
            Some(Value::String(value)) => value.to_ascii_lowercase(),
            _ => return Err("Kind is required".to_owned()),
        };
        if !matches!(
            kind.as_str(),
            "socks" | "http" | "sam" | "i2cp" | "sam-udp" | "tcp-client" | "tcp-server" | "udp"
        ) {
            return Err("Unsupported service kind".to_owned());
        }
        Ok(kind)
    }
    fn parse_service_name(params: &BTreeMap<String, Value>) -> Result<String, String> {
        match params.get("Name") {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(value))
                if value.len() <= 64
                    && value.is_ascii()
                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
            {
                Ok(value.clone())
            }
            _ => Err("Invalid Name".to_owned()),
        }
    }
    fn parse_service_listen(params: &BTreeMap<String, Value>) -> Result<String, String> {
        match params.get("Listen") {
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 64
                    && value.parse::<std::net::SocketAddr>().is_ok() =>
            {
                Ok(value.clone())
            }
            _ => Err("Invalid Listen address".to_owned()),
        }
    }
    fn parse_service_target(params: &BTreeMap<String, Value>) -> Result<(String, u16), String> {
        let target = match params.get("Target") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(value))
                if value.len() <= 1024
                    && !value.is_empty()
                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
            {
                value.clone()
            }
            _ => return Err("Invalid Target".to_owned()),
        };
        let target_port = match params.get("TargetPort") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(value)) if (0..=65535).contains(value) => *value as u16,
            _ => return Err("Invalid TargetPort".to_owned()),
        };
        Ok((target, target_port))
    }
    fn parse_service_max_connections(params: &BTreeMap<String, Value>) -> Result<u16, String> {
        match params.get("MaxConnections") {
            None | Some(Value::Null) => Ok(0),
            Some(Value::Number(value)) if (0..=64).contains(value) => Ok(*value as u16),
            _ => Err("MaxConnections must be 0..64".to_owned()),
        }
    }
    fn parse_service_allowed_peers(
        params: &BTreeMap<String, Value>,
    ) -> Result<Option<Vec<String>>, String> {
        match params.get("AllowedPeers") {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Array(values)) => {
                if values.len() > 64 {
                    return Err("Too many AllowedPeers".to_owned());
                }
                let mut peers = Vec::with_capacity(values.len());
                for value in values {
                    let Value::String(text) = value else {
                        return Err("Invalid AllowedPeers".to_owned());
                    };
                    if text.len() != 44 || peers.contains(text) {
                        return Err("Invalid AllowedPeers".to_owned());
                    }
                    let mut bytes = [0u8; 32];
                    let size = base64_decode(
                        text.as_bytes(),
                        &mut bytes,
                        Limits {
                            input: 44,
                            output: 32,
                        },
                    )
                    .map_err(|_| "Invalid AllowedPeers".to_owned())?;
                    if size != 32 || bytes.iter().all(|byte| *byte == 0) {
                        return Err("Invalid AllowedPeers".to_owned());
                    }
                    peers.push(text.clone());
                }
                Ok(Some(peers))
            }
            _ => Err("Invalid AllowedPeers".to_owned()),
        }
    }
    fn parse_tunnel_section_name(params: &BTreeMap<String, Value>) -> Result<String, String> {
        match params.get("Name") {
            Some(Value::String(name))
                if !name.is_empty()
                    && name.len() <= 128
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)) =>
            {
                Ok(name.clone())
            }
            _ => Err("Invalid tunnel section name".to_owned()),
        }
    }
    fn parse_tunnel_optional_u8(
        params: &BTreeMap<String, Value>,
        key: &str,
        default: u8,
        min: u8,
        max: u8,
    ) -> Result<u8, String> {
        match params.get(key) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Number(value)) if (i64::from(min)..=i64::from(max)).contains(value) => {
                Ok(*value as u8)
            }
            _ => Err(format!("Invalid {key}")),
        }
    }
    fn parse_tunnel_optional_u16(
        params: &BTreeMap<String, Value>,
        key: &str,
        default: u16,
        min: u16,
        max: u16,
    ) -> Result<u16, String> {
        match params.get(key) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Number(value)) if (i64::from(min)..=i64::from(max)).contains(value) => {
                Ok(*value as u16)
            }
            _ => Err(format!("Invalid {key}")),
        }
    }
    fn parse_tunnel_optional_u64(
        params: &BTreeMap<String, Value>,
        key: &str,
        default: u64,
        max: u64,
    ) -> Result<u64, String> {
        match params.get(key) {
            None | Some(Value::Null) => Ok(default),
            Some(Value::Number(value)) if *value >= 0 && (*value as u64) <= max => {
                Ok(*value as u64)
            }
            _ => Err(format!("Invalid {key}")),
        }
    }
    fn parse_tunnel_section_input(
        params: &BTreeMap<String, Value>,
        add: bool,
    ) -> Result<TunnelSectionInput, String> {
        let name = Self::parse_tunnel_section_name(params)?;
        let kind = match params.get("Kind") {
            Some(Value::String(value)) if matches!(value.as_str(), "client" | "server") => {
                value.clone()
            }
            _ => return Err("Invalid tunnel section kind".to_owned()),
        };
        let address = match params.get("Address") {
            None | Some(Value::Null) => "127.0.0.1".to_owned(),
            Some(Value::String(value)) => {
                value
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| "Invalid tunnel listen address".to_owned())?;
                value.clone()
            }
            _ => return Err("Invalid tunnel listen address".to_owned()),
        };
        let listen_port = Self::parse_tunnel_optional_u16(params, "ListenPort", 0, 1, 65_535)?;
        let endpoint = match params.get("Endpoint") {
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 1024
                    && !value
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace()) =>
            {
                value.clone()
            }
            _ => return Err("Invalid tunnel endpoint".to_owned()),
        };
        let endpoint_port = Self::parse_tunnel_optional_u16(params, "EndpointPort", 0, 1, 65_535)?;
        let keys = match params.get("Keys") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(value))
                if value.len() <= 4096
                    && !value
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace()) =>
            {
                value.clone()
            }
            _ => return Err("Invalid tunnel keys".to_owned()),
        };
        let accesslist = match params.get("AccessList") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(values)) => {
                if values.len() > 64 {
                    return Err("Too many AccessList entries".to_owned());
                }
                let mut peers = Vec::with_capacity(values.len());
                for value in values {
                    let Value::String(text) = value else {
                        return Err("Invalid AccessList".to_owned());
                    };
                    if text.len() != 44 || peers.contains(text) {
                        return Err("Invalid AccessList".to_owned());
                    }
                    let mut bytes = [0u8; 32];
                    let size = base64_decode(
                        text.as_bytes(),
                        &mut bytes,
                        Limits {
                            input: 44,
                            output: 32,
                        },
                    )
                    .map_err(|_| "Invalid AccessList".to_owned())?;
                    if size != 32 || bytes.iter().all(|byte| *byte == 0) {
                        return Err("Invalid AccessList".to_owned());
                    }
                    peers.push(text.clone());
                }
                peers
            }
            _ => return Err("Invalid AccessList".to_owned()),
        };
        if kind != "server" && !accesslist.is_empty() {
            return Err("AccessList requires a server section".to_owned());
        }
        let inbound_length = Self::parse_tunnel_optional_u8(params, "InboundLength", 3, 1, 7)?;
        let outbound_length = Self::parse_tunnel_optional_u8(params, "OutboundLength", 3, 1, 7)?;
        let inbound_quantity = Self::parse_tunnel_optional_u8(params, "InboundQuantity", 5, 1, 16)?;
        let outbound_quantity =
            Self::parse_tunnel_optional_u8(params, "OutboundQuantity", 5, 1, 16)?;
        let profile = Self::parse_tunnel_optional_u8(params, "Profile", 1, 1, 2)?;
        let max_window = Self::parse_tunnel_optional_u16(params, "MaxWindow", 512, 1, 512)?;
        let close_idle_ms = Self::parse_tunnel_optional_u64(params, "CloseIdleMs", 0, 86_400_000)?;
        let new_dest_on_resume = match params.get("NewDestOnResume") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid NewDestOnResume flag".to_owned()),
        };
        if kind == "server" && new_dest_on_resume {
            return Err("NewDestOnResume requires a client section".to_owned());
        }
        if new_dest_on_resume && close_idle_ms == 0 {
            return Err("NewDestOnResume requires nonzero CloseIdleMs".to_owned());
        }
        let extra = match params.get("Extra") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(value))
                if value.len() <= 4096
                    && value
                        .bytes()
                        .all(|byte| byte == b'\n' || (0x20..=0x7e).contains(&byte)) =>
            {
                for line in value.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    let Some((key, _)) = line.split_once('=') else {
                        return Err("Invalid Extra tunnel option line".to_owned());
                    };
                    let key = key.trim();
                    if key.is_empty()
                        || key.len() > 128
                        || !key
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                    {
                        return Err("Invalid Extra tunnel option line".to_owned());
                    }
                }
                value.clone()
            }
            _ => return Err("Invalid Extra tunnel options".to_owned()),
        };
        if add && kind == "server" && keys.is_empty() {
            return Err("Keys is required for a server section".to_owned());
        }
        Ok(TunnelSectionInput {
            name,
            kind,
            address,
            listen_port,
            endpoint,
            endpoint_port,
            keys,
            accesslist,
            inbound_length,
            outbound_length,
            inbound_quantity,
            outbound_quantity,
            profile,
            max_window,
            close_idle_ms,
            new_dest_on_resume,
            extra,
        })
    }
    fn parse_service_local_destination(
        params: &BTreeMap<String, Value>,
    ) -> Result<Option<String>, String> {
        match params.get("LocalDestination") {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) if value.is_empty() => Ok(None),
            Some(Value::String(value))
                if value.len() <= 128
                    && value.is_ascii()
                    && !value
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace()) =>
            {
                Ok(Some(value.clone()))
            }
            _ => Err("Invalid LocalDestination".to_owned()),
        }
    }
    fn validate_config_proposal(
        &self,
        params: &BTreeMap<String, Value>,
    ) -> Result<ConfigProposal, String> {
        let bandwidth_kbps = match params.get("BandwidthKbps") {
            Some(Value::Number(value)) if (1..=1_000_000).contains(value) => *value as u64,
            _ => return Err("Invalid bandwidth limit".to_owned()),
        };
        let log_level = match params.get("LogLevel") {
            Some(Value::String(value))
                if matches!(
                    value.as_str(),
                    "debug" | "info" | "warn" | "error" | "critical" | "none"
                ) =>
            {
                value.clone()
            }
            _ => return Err("Invalid log level".to_owned()),
        };
        let share = match params.get("Share") {
            Some(Value::Number(value)) if (0..=100).contains(value) => *value as u8,
            _ => return Err("Invalid transit share".to_owned()),
        };
        let ntp_enabled = match params.get("NtpEnabled") {
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid NTP enabled flag".to_owned()),
        };
        let ntp_interval_hours = match params.get("NtpIntervalHours") {
            Some(Value::Number(value)) if (1..=8760).contains(value) => *value as u32,
            _ => return Err("Invalid NTP interval".to_owned()),
        };
        let mut ntp_servers = Vec::new();
        if let Some(Value::Array(values)) = params.get("NtpServers") {
            if values.len() > 16 {
                return Err("Too many NTP servers".to_owned());
            }
            for value in values {
                let Value::String(server) = value else {
                    return Err("Invalid NTP server".to_owned());
                };
                let server = server.trim();
                if server.is_empty()
                    || server.len() > 253
                    || !server
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".:-[]".contains(&byte))
                {
                    return Err("Invalid NTP server".to_owned());
                }
                ntp_servers.push(server.to_owned());
            }
        } else if !matches!(params.get("NtpServers"), None | Some(Value::Null)) {
            return Err("Invalid NTP server list".to_owned());
        }
        if ntp_enabled && ntp_servers.len() < 3 {
            return Err("NTP requires at least three servers".to_owned());
        }
        let persist_profiles = match params.get("PersistProfiles") {
            None | Some(Value::Null) => self.config_snapshot.persist_profiles,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid persist profiles flag".to_owned()),
        };
        let persist_addressbook = match params.get("PersistAddressbook") {
            None | Some(Value::Null) => self.config_snapshot.persist_addressbook,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid persist addressbook flag".to_owned()),
        };
        let persist_netdb_interval_seconds = match params.get("PersistNetdbIntervalSeconds") {
            None | Some(Value::Null) => self.config_snapshot.persist_netdb_interval_seconds,
            Some(Value::Number(value)) if (15..=1800).contains(value) => *value as u32,
            _ => return Err("Invalid NetDb persist interval".to_owned()),
        };
        let family = match params.get("Family") {
            None | Some(Value::Null) => self.config_snapshot.family.clone(),
            Some(Value::String(value)) => {
                if value.is_empty() {
                    String::new()
                } else {
                    family::normalize_name(value).map_err(|_| "Invalid family name".to_owned())?
                }
            }
            _ => return Err("Invalid family name".to_owned()),
        };
        let trust_family = match params.get("TrustFamily") {
            None | Some(Value::Null) => self.config_snapshot.trust_family.clone(),
            Some(Value::String(value)) => {
                if value.is_empty() {
                    String::new()
                } else {
                    family::canonical_list(value)
                        .map_err(|_| "Invalid trusted family list".to_owned())?
                }
            }
            _ => return Err("Invalid trusted family list".to_owned()),
        };
        let trust_enabled = match params.get("TrustEnabled") {
            None | Some(Value::Null) => self.config_snapshot.trust_enabled,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid trust enabled flag".to_owned()),
        };
        let trust_routers = match params.get("TrustRouters") {
            None | Some(Value::Null) => self.config_snapshot.trust_routers.clone(),
            Some(Value::Array(values)) => {
                if values.len() > 64 {
                    return Err("Too many trusted routers".to_owned());
                }
                let mut routers = Vec::with_capacity(values.len());
                for value in values {
                    let Value::String(router) = value else {
                        return Err("Invalid trusted router".to_owned());
                    };
                    if router.len() != 44 || routers.contains(router) {
                        return Err("Invalid trusted router".to_owned());
                    }
                    let mut bytes = [0u8; 32];
                    let size = base64_decode(
                        router.as_bytes(),
                        &mut bytes,
                        Limits {
                            input: 44,
                            output: 32,
                        },
                    )
                    .map_err(|_| "Invalid trusted router".to_owned())?;
                    if size != 32 || bytes.iter().all(|byte| *byte == 0) {
                        return Err("Invalid trusted router".to_owned());
                    }
                    routers.push(router.clone());
                }
                routers
            }
            _ => return Err("Invalid trusted router list".to_owned()),
        };
        let trust_hidden = match params.get("TrustHidden") {
            None | Some(Value::Null) => self.config_snapshot.trust_hidden,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid hidden mode flag".to_owned()),
        };
        if trust_hidden && !trust_enabled {
            return Err("Hidden mode requires trust".to_owned());
        }
        if trust_enabled && trust_routers.is_empty() && trust_family.is_empty() {
            return Err("Trust requires at least one trusted router or family".to_owned());
        }
        let notransit = match params.get("Notransit") {
            None | Some(Value::Null) => self.config_snapshot.notransit,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid notransit flag".to_owned()),
        };
        let max_transit_tunnels = match params.get("MaxTransitTunnels") {
            None | Some(Value::Null) => self.config_snapshot.max_transit_tunnels,
            Some(Value::Number(value)) if (2..=25_000).contains(value) => *value as u32,
            _ => return Err("Invalid transit tunnel limit".to_owned()),
        };
        let exploratory_outbound_length = match params.get("ExploratoryOutboundLength") {
            None | Some(Value::Null) => self.config_snapshot.exploratory_outbound_length,
            Some(Value::Number(value)) if (1..=8).contains(value) => *value as u8,
            _ => return Err("Invalid exploratory_outbound_length".to_owned()),
        };
        let exploratory_outbound_quantity = match params.get("ExploratoryOutboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.exploratory_outbound_quantity,
            Some(Value::Number(value)) if (0..=16).contains(value) => *value as u8,
            _ => return Err("Invalid exploratory_outbound_quantity".to_owned()),
        };
        let exploratory_inbound_length = match params.get("ExploratoryInboundLength") {
            None | Some(Value::Null) => self.config_snapshot.exploratory_inbound_length,
            Some(Value::Number(value)) if (1..=8).contains(value) => *value as u8,
            _ => return Err("Invalid exploratory_inbound_length".to_owned()),
        };
        let exploratory_inbound_quantity = match params.get("ExploratoryInboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.exploratory_inbound_quantity,
            Some(Value::Number(value)) if (0..=16).contains(value) => *value as u8,
            _ => return Err("Invalid exploratory_inbound_quantity".to_owned()),
        };
        let httpproxy_inbound_length = match params.get("HttpProxyInboundLength") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_inbound_length,
            Some(Value::Number(value)) if (1..=7).contains(value) => *value as u8,
            _ => return Err("Invalid httpproxy_inbound_length".to_owned()),
        };
        let httpproxy_outbound_length = match params.get("HttpProxyOutboundLength") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_outbound_length,
            Some(Value::Number(value)) if (1..=7).contains(value) => *value as u8,
            _ => return Err("Invalid httpproxy_outbound_length".to_owned()),
        };
        let httpproxy_inbound_quantity = match params.get("HttpProxyInboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_inbound_quantity,
            Some(Value::Number(value)) if (1..=16).contains(value) => *value as u8,
            _ => return Err("Invalid httpproxy_inbound_quantity".to_owned()),
        };
        let httpproxy_outbound_quantity = match params.get("HttpProxyOutboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_outbound_quantity,
            Some(Value::Number(value)) if (1..=16).contains(value) => *value as u8,
            _ => return Err("Invalid httpproxy_outbound_quantity".to_owned()),
        };
        let httpproxy_profile = match params.get("HttpProxyProfile") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_profile,
            Some(Value::Number(value)) if (1..=2).contains(value) => *value as u8,
            _ => return Err("Invalid httpproxy_profile".to_owned()),
        };
        let httpproxy_max_window = match params.get("HttpProxyMaxWindow") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_max_window,
            Some(Value::Number(value)) if (1..=512).contains(value) => *value as u16,
            _ => return Err("Invalid httpproxy_max_window".to_owned()),
        };
        let httpproxy_close_idle_ms = match params.get("HttpProxyCloseIdleMs") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_close_idle_ms,
            Some(Value::Number(value)) if (0..=86400000).contains(value) => *value as u64,
            _ => return Err("Invalid httpproxy_close_idle_ms".to_owned()),
        };
        let httpproxy_new_dest_on_resume = match params.get("HttpProxyNewDestOnResume") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_new_dest_on_resume,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid httpproxy_new_dest_on_resume flag".to_owned()),
        };
        let socksproxy_inbound_length = match params.get("SocksProxyInboundLength") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_inbound_length,
            Some(Value::Number(value)) if (1..=7).contains(value) => *value as u8,
            _ => return Err("Invalid socksproxy_inbound_length".to_owned()),
        };
        let socksproxy_outbound_length = match params.get("SocksProxyOutboundLength") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_outbound_length,
            Some(Value::Number(value)) if (1..=7).contains(value) => *value as u8,
            _ => return Err("Invalid socksproxy_outbound_length".to_owned()),
        };
        let socksproxy_inbound_quantity = match params.get("SocksProxyInboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_inbound_quantity,
            Some(Value::Number(value)) if (1..=16).contains(value) => *value as u8,
            _ => return Err("Invalid socksproxy_inbound_quantity".to_owned()),
        };
        let socksproxy_outbound_quantity = match params.get("SocksProxyOutboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_outbound_quantity,
            Some(Value::Number(value)) if (1..=16).contains(value) => *value as u8,
            _ => return Err("Invalid socksproxy_outbound_quantity".to_owned()),
        };
        let socksproxy_profile = match params.get("SocksProxyProfile") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_profile,
            Some(Value::Number(value)) if (1..=2).contains(value) => *value as u8,
            _ => return Err("Invalid socksproxy_profile".to_owned()),
        };
        let socksproxy_max_window = match params.get("SocksProxyMaxWindow") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_max_window,
            Some(Value::Number(value)) if (1..=512).contains(value) => *value as u16,
            _ => return Err("Invalid socksproxy_max_window".to_owned()),
        };
        let socksproxy_close_idle_ms = match params.get("SocksProxyCloseIdleMs") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_close_idle_ms,
            Some(Value::Number(value)) if (0..=86400000).contains(value) => *value as u64,
            _ => return Err("Invalid socksproxy_close_idle_ms".to_owned()),
        };
        let socksproxy_new_dest_on_resume = match params.get("SocksProxyNewDestOnResume") {
            None | Some(Value::Null) => self.config_snapshot.socksproxy_new_dest_on_resume,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid socksproxy_new_dest_on_resume flag".to_owned()),
        };
        let shareddest_inbound_length = match params.get("SharedDestInboundLength") {
            None | Some(Value::Null) => self.config_snapshot.shareddest_inbound_length,
            Some(Value::Number(value)) if (1..=7).contains(value) => *value as u8,
            _ => return Err("Invalid shareddest_inbound_length".to_owned()),
        };
        let shareddest_outbound_length = match params.get("SharedDestOutboundLength") {
            None | Some(Value::Null) => self.config_snapshot.shareddest_outbound_length,
            Some(Value::Number(value)) if (1..=7).contains(value) => *value as u8,
            _ => return Err("Invalid shareddest_outbound_length".to_owned()),
        };
        let shareddest_inbound_quantity = match params.get("SharedDestInboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.shareddest_inbound_quantity,
            Some(Value::Number(value)) if (1..=16).contains(value) => *value as u8,
            _ => return Err("Invalid shareddest_inbound_quantity".to_owned()),
        };
        let shareddest_outbound_quantity = match params.get("SharedDestOutboundQuantity") {
            None | Some(Value::Null) => self.config_snapshot.shareddest_outbound_quantity,
            Some(Value::Number(value)) if (1..=16).contains(value) => *value as u8,
            _ => return Err("Invalid shareddest_outbound_quantity".to_owned()),
        };
        let shareddest_profile = match params.get("SharedDestProfile") {
            None | Some(Value::Null) => self.config_snapshot.shareddest_profile,
            Some(Value::Number(value)) if (1..=2).contains(value) => *value as u8,
            _ => return Err("Invalid shareddest_profile".to_owned()),
        };
        if httpproxy_new_dest_on_resume && httpproxy_close_idle_ms == 0 {
            return Err("HTTP proxy newDestOnResume requires nonzero closeIdleTime".to_owned());
        }
        if socksproxy_new_dest_on_resume && socksproxy_close_idle_ms == 0 {
            return Err("SOCKS proxy newDestOnResume requires nonzero closeIdleTime".to_owned());
        }
        let i2pcontrol_enabled = match params.get("I2pControlEnabled") {
            None | Some(Value::Null) => self.config_snapshot.i2pcontrol_enabled,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid I2pControlEnabled flag".to_owned()),
        };
        let i2pcontrol_address = match params.get("I2pControlAddress") {
            None | Some(Value::Null) => self.config_snapshot.i2pcontrol_address.clone(),
            Some(Value::String(value)) => value
                .trim()
                .parse::<std::net::IpAddr>()
                .map_err(|_| "Invalid I2pControlAddress".to_owned())?
                .to_string(),
            _ => return Err("Invalid I2pControlAddress".to_owned()),
        };
        let i2pcontrol_port = match params.get("I2pControlPort") {
            None | Some(Value::Null) => self.config_snapshot.i2pcontrol_port,
            Some(Value::Number(value)) if (0..=65_535).contains(value) => *value as u16,
            _ => return Err("Invalid I2pControlPort".to_owned()),
        };
        let nonempty_path = |value: &str, label: &str| -> Result<String, String> {
            if value.is_empty()
                || value.len() > 1024
                || value.trim() != value
                || value.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(format!("Invalid {label}"));
            }
            Ok(value.to_owned())
        };
        let i2pcontrol_cert = match params.get("I2pControlCert") {
            None | Some(Value::Null) => self.config_snapshot.i2pcontrol_cert.clone(),
            Some(Value::String(value)) => nonempty_path(value, "I2pControlCert")?,
            _ => return Err("Invalid I2pControlCert".to_owned()),
        };
        let i2pcontrol_key = match params.get("I2pControlKey") {
            None | Some(Value::Null) => self.config_snapshot.i2pcontrol_key.clone(),
            Some(Value::String(value)) => nonempty_path(value, "I2pControlKey")?,
            _ => return Err("Invalid I2pControlKey".to_owned()),
        };
        let certs_dir = match params.get("CertsDir") {
            None | Some(Value::Null) => self.config_snapshot.certs_dir.clone(),
            Some(Value::String(value)) if value.is_empty() => String::new(),
            Some(Value::String(value)) => nonempty_path(value, "CertsDir")?,
            _ => return Err("Invalid CertsDir".to_owned()),
        };
        let httpproxy_enabled = match params.get("HttpProxyEnabled") {
            None | Some(Value::Null) => self.config_snapshot.httpproxy_enabled,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid HttpProxyEnabled flag".to_owned()),
        };
        let parse_ip_text = |key: &str, default: &str| -> Result<String, String> {
            match params.get(key) {
                None | Some(Value::Null) => Ok(default.to_owned()),
                Some(Value::String(value)) => value
                    .trim()
                    .parse::<std::net::IpAddr>()
                    .map(|address| address.to_string())
                    .map_err(|_| format!("Invalid {key}")),
                _ => Err(format!("Invalid {key}")),
            }
        };
        let httpproxy_address =
            parse_ip_text("HttpProxyAddress", &self.config_snapshot.httpproxy_address)?;
        let socksproxy_address = parse_ip_text(
            "SocksProxyAddress",
            &self.config_snapshot.socksproxy_address,
        )?;
        let http_address = parse_ip_text("HttpAddress", &self.config_snapshot.http_address)?;
        let parse_port_text = |key: &str, default: u16| -> Result<u16, String> {
            match params.get(key) {
                None | Some(Value::Null) => Ok(default),
                Some(Value::Number(value)) if (0..=65_535).contains(value) => Ok(*value as u16),
                _ => Err(format!("Invalid {key}")),
            }
        };
        let httpproxy_port = parse_port_text("HttpProxyPort", self.config_snapshot.httpproxy_port)?;
        let socksproxy_port =
            parse_port_text("SocksProxyPort", self.config_snapshot.socksproxy_port)?;
        let http_port = parse_port_text("HttpPort", self.config_snapshot.http_port)?;
        let parse_bool_text = |key: &str, default: bool| -> Result<bool, String> {
            match params.get(key) {
                None | Some(Value::Null) => Ok(default),
                Some(Value::Bool(value)) => Ok(*value),
                _ => Err(format!("Invalid {key} flag")),
            }
        };
        let socksproxy_enabled =
            parse_bool_text("SocksProxyEnabled", self.config_snapshot.socksproxy_enabled)?;
        let http_enabled = parse_bool_text("HttpEnabled", self.config_snapshot.http_enabled)?;
        let http_auth = parse_bool_text("HttpAuth", self.config_snapshot.http_auth)?;
        let http_strict_headers = parse_bool_text(
            "HttpStrictHeaders",
            self.config_snapshot.http_strict_headers,
        )?;
        let http_show_total_tcsr = parse_bool_text(
            "HttpShowTotalTcsr",
            self.config_snapshot.http_show_total_tcsr,
        )?;
        let http_user = match params.get("HttpUser") {
            None | Some(Value::Null) => self.config_snapshot.http_user.clone(),
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 128
                    && !value.chars().any(char::is_control) =>
            {
                value.clone()
            }
            _ => return Err("Invalid HttpUser".to_owned()),
        };
        let http_hostname = match params.get("HttpHostname") {
            None | Some(Value::Null) => self.config_snapshot.http_hostname.clone(),
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 253
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && byte != b'/' && byte != b'@') =>
            {
                value.clone()
            }
            _ => return Err("Invalid HttpHostname".to_owned()),
        };
        let http_webroot = match params.get("HttpWebroot") {
            None | Some(Value::Null) => self.config_snapshot.http_webroot.clone(),
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 128
                    && value.starts_with('/')
                    && !value
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte == b' ')
                    && !value.split('/').any(|part| part == "..") =>
            {
                value.clone()
            }
            _ => return Err("Invalid HttpWebroot".to_owned()),
        };
        let http_lang = match params.get("HttpLang") {
            None | Some(Value::Null) => self.config_snapshot.http_lang.clone(),
            Some(Value::String(value))
                if matches!(
                    value.as_str(),
                    "english" | "german" | "spanish" | "french" | "italian" | "russian"
                ) =>
            {
                value.clone()
            }
            _ => return Err("Invalid HttpLang".to_owned()),
        };
        let http_theme = match params.get("HttpTheme") {
            None | Some(Value::Null) => self.config_snapshot.http_theme.clone(),
            Some(Value::String(value)) if matches!(value.as_str(), "light" | "dark") => {
                value.clone()
            }
            _ => return Err("Invalid HttpTheme".to_owned()),
        };
        let http_password = match params.get("HttpPassword") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(value)) if value.is_empty() => String::new(),
            Some(Value::String(value))
                if value.len() <= 256 && !value.chars().any(char::is_control) =>
            {
                value.clone()
            }
            _ => return Err("Invalid HttpPassword".to_owned()),
        };
        let i2pcontrol_password = match params.get("I2pControlPassword") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(value)) if value.is_empty() => String::new(),
            Some(Value::String(value))
                if value.len() <= 256
                    && value.trim() == value
                    && !value.chars().any(char::is_control) =>
            {
                value.clone()
            }
            _ => return Err("Invalid I2pControlPassword".to_owned()),
        };
        if http_auth && !self.config_snapshot.http_password_set && http_password.is_empty() {
            return Err("HTTP console authentication requires configured password".to_owned());
        }
        let port = match params.get("Port") {
            None | Some(Value::Null) => self.config_snapshot.port,
            Some(Value::Number(value)) if (0..=65535).contains(value) => *value as u16,
            _ => return Err("Invalid port".to_owned()),
        };
        let ipv4 = match params.get("Ipv4") {
            None | Some(Value::Null) => self.config_snapshot.ipv4,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid IPv4 flag".to_owned()),
        };
        let ipv6 = match params.get("Ipv6") {
            None | Some(Value::Null) => self.config_snapshot.ipv6,
            Some(Value::Bool(value)) => *value,
            _ => return Err("Invalid IPv6 flag".to_owned()),
        };
        if !ipv4 && !ipv6 {
            return Err("At least one address family is required".to_owned());
        }
        let nat = parse_bool_text("Nat", self.config_snapshot.nat)?;
        let upnp_enabled = parse_bool_text("UpnpEnabled", self.config_snapshot.upnp_enabled)?;
        let upnp_name = match params.get("UpnpName") {
            None | Some(Value::Null) => self.config_snapshot.upnp_name.clone(),
            Some(Value::String(value))
                if !value.is_empty()
                    && value.len() <= 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() || byte == b' ') =>
            {
                value.clone()
            }
            _ => return Err("Invalid UpnpName".to_owned()),
        };
        let host = match params.get("Host") {
            None | Some(Value::Null) => self.config_snapshot.host.clone(),
            Some(Value::String(value)) => {
                match ghosts_i2p_core::config::parse_public_host(value)
                    .map_err(|_| "Invalid Host".to_owned())?
                {
                    Some((address, Some(port))) => {
                        std::net::SocketAddr::new(address, port).to_string()
                    }
                    Some((address, None)) => address.to_string(),
                    None => String::new(),
                }
            }
            _ => return Err("Invalid Host".to_owned()),
        };
        let ntcp2_enabled = parse_bool_text("Ntcp2Enabled", self.config_snapshot.ntcp2_enabled)?;
        let ntcp2_published =
            parse_bool_text("Ntcp2Published", self.config_snapshot.ntcp2_published)?;
        let ntcp2_port = parse_port_text("Ntcp2Port", self.config_snapshot.ntcp2_port)?;
        let ssu2_enabled = parse_bool_text("Ssu2Enabled", self.config_snapshot.ssu2_enabled)?;
        let ssu2_published = parse_bool_text("Ssu2Published", self.config_snapshot.ssu2_published)?;
        let ssu2_port = parse_port_text("Ssu2Port", self.config_snapshot.ssu2_port)?;
        let addressbook_enabled = parse_bool_text(
            "AddressbookEnabled",
            self.config_snapshot.addressbook_enabled,
        )?;
        let sam_enabled = parse_bool_text("SamEnabled", self.config_snapshot.sam_enabled)?;
        let sam_address = parse_ip_text("SamAddress", &self.config_snapshot.sam_address)?;
        let sam_port = parse_port_text("SamPort", self.config_snapshot.sam_port)?;
        let sam_udp_port = parse_port_text("SamPortUdp", self.config_snapshot.sam_udp_port)?;
        let bob_enabled = parse_bool_text("BobEnabled", self.config_snapshot.bob_enabled)?;
        let bob_address = parse_ip_text("BobAddress", &self.config_snapshot.bob_address)?;
        let bob_port = parse_port_text("BobPort", self.config_snapshot.bob_port)?;
        let i2cp_enabled = parse_bool_text("I2cpEnabled", self.config_snapshot.i2cp_enabled)?;
        let i2cp_address = parse_ip_text("I2cpAddress", &self.config_snapshot.i2cp_address)?;
        let i2cp_port = parse_port_text("I2cpPort", self.config_snapshot.i2cp_port)?;
        Ok(ConfigProposal {
            bandwidth_kbps,
            log_level,
            share,
            ntp_enabled,
            ntp_interval_hours,
            ntp_servers,
            persist_profiles,
            persist_addressbook,
            persist_netdb_interval_seconds,
            trust_enabled,
            trust_hidden,
            trust_routers,
            family,
            trust_family,
            notransit,
            max_transit_tunnels,
            port,
            ipv4,
            ipv6,
            nat,
            upnp_enabled,
            upnp_name,
            host,
            ntcp2_enabled,
            ntcp2_published,
            ntcp2_port,
            ssu2_enabled,
            ssu2_published,
            ssu2_port,
            addressbook_enabled,
            sam_enabled,
            sam_address,
            sam_port,
            sam_udp_port,
            bob_enabled,
            bob_address,
            bob_port,
            i2cp_enabled,
            i2cp_address,
            i2cp_port,
            i2pcontrol_enabled,
            i2pcontrol_address,
            i2pcontrol_port,
            i2pcontrol_cert,
            i2pcontrol_key,
            certs_dir,
            httpproxy_enabled,
            httpproxy_address,
            httpproxy_port,
            socksproxy_enabled,
            socksproxy_address,
            socksproxy_port,
            http_enabled,
            http_address,
            http_port,
            http_auth,
            http_user,
            http_strict_headers,
            http_hostname,
            http_webroot,
            http_lang,
            http_show_total_tcsr,
            http_theme,
            http_password,
            i2pcontrol_password,
            exploratory_outbound_length,
            exploratory_outbound_quantity,
            exploratory_inbound_length,
            exploratory_inbound_quantity,
            httpproxy_inbound_length,
            httpproxy_outbound_length,
            httpproxy_inbound_quantity,
            httpproxy_outbound_quantity,
            httpproxy_profile,
            httpproxy_max_window,
            httpproxy_close_idle_ms,
            httpproxy_new_dest_on_resume,
            socksproxy_inbound_length,
            socksproxy_outbound_length,
            socksproxy_inbound_quantity,
            socksproxy_outbound_quantity,
            socksproxy_profile,
            socksproxy_max_window,
            socksproxy_close_idle_ms,
            socksproxy_new_dest_on_resume,
            shareddest_inbound_length,
            shareddest_outbound_length,
            shareddest_inbound_quantity,
            shareddest_outbound_quantity,
            shareddest_profile,
        })
    }
    fn config_changes(&self, proposal: &ConfigProposal) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.config_snapshot.bandwidth_kbps != proposal.bandwidth_kbps {
            changed.push("bandwidth");
        }
        if self.config_snapshot.log_level != proposal.log_level {
            changed.push("log_level");
        }
        if self.config_snapshot.share != proposal.share {
            changed.push("share");
        }
        if self.config_snapshot.ntp_enabled != proposal.ntp_enabled
            || self.config_snapshot.ntp_interval_hours != proposal.ntp_interval_hours
            || self.config_snapshot.ntp_servers != proposal.ntp_servers
        {
            changed.push("ntp");
        }
        if self.config_snapshot.persist_profiles != proposal.persist_profiles {
            changed.push("persist_profiles");
        }
        if self.config_snapshot.persist_addressbook != proposal.persist_addressbook {
            changed.push("persist_addressbook");
        }
        if self.config_snapshot.persist_netdb_interval_seconds
            != proposal.persist_netdb_interval_seconds
        {
            changed.push("persist_netdb_interval");
        }
        if self.config_snapshot.trust_enabled != proposal.trust_enabled {
            changed.push("trust_enabled");
        }
        if self.config_snapshot.trust_hidden != proposal.trust_hidden {
            changed.push("trust_hidden");
        }
        if self.config_snapshot.trust_routers != proposal.trust_routers {
            changed.push("trust_routers");
        }
        if self.config_snapshot.family != proposal.family {
            changed.push("family");
        }
        if self.config_snapshot.trust_family != proposal.trust_family {
            changed.push("trust_family");
        }
        if self.config_snapshot.notransit != proposal.notransit {
            changed.push("notransit");
        }
        if self.config_snapshot.max_transit_tunnels != proposal.max_transit_tunnels {
            changed.push("limits_transittunnels");
        }
        if self.config_snapshot.i2pcontrol_enabled != proposal.i2pcontrol_enabled {
            changed.push("i2pcontrol_enabled");
        }
        if self.config_snapshot.i2pcontrol_address != proposal.i2pcontrol_address {
            changed.push("i2pcontrol_address");
        }
        if self.config_snapshot.i2pcontrol_port != proposal.i2pcontrol_port {
            changed.push("i2pcontrol_port");
        }
        if self.config_snapshot.i2pcontrol_cert != proposal.i2pcontrol_cert {
            changed.push("i2pcontrol_cert");
        }
        if self.config_snapshot.i2pcontrol_key != proposal.i2pcontrol_key {
            changed.push("i2pcontrol_key");
        }
        if self.config_snapshot.certs_dir != proposal.certs_dir {
            changed.push("certs_dir");
        }
        if self.config_snapshot.httpproxy_enabled != proposal.httpproxy_enabled {
            changed.push("httpproxy_enabled");
        }
        if self.config_snapshot.httpproxy_address != proposal.httpproxy_address {
            changed.push("httpproxy_address");
        }
        if self.config_snapshot.httpproxy_port != proposal.httpproxy_port {
            changed.push("httpproxy_port");
        }
        if self.config_snapshot.socksproxy_enabled != proposal.socksproxy_enabled {
            changed.push("socksproxy_enabled");
        }
        if self.config_snapshot.socksproxy_address != proposal.socksproxy_address {
            changed.push("socksproxy_address");
        }
        if self.config_snapshot.socksproxy_port != proposal.socksproxy_port {
            changed.push("socksproxy_port");
        }
        if self.config_snapshot.http_enabled != proposal.http_enabled {
            changed.push("http_enabled");
        }
        if self.config_snapshot.http_address != proposal.http_address {
            changed.push("http_address");
        }
        if self.config_snapshot.http_port != proposal.http_port {
            changed.push("http_port");
        }
        if self.config_snapshot.http_auth != proposal.http_auth {
            changed.push("http_auth");
        }
        if self.config_snapshot.http_user != proposal.http_user {
            changed.push("http_user");
        }
        if self.config_snapshot.http_strict_headers != proposal.http_strict_headers {
            changed.push("http_strict_headers");
        }
        if self.config_snapshot.http_hostname != proposal.http_hostname {
            changed.push("http_hostname");
        }
        if self.config_snapshot.http_webroot != proposal.http_webroot {
            changed.push("http_webroot");
        }
        if self.config_snapshot.http_lang != proposal.http_lang {
            changed.push("http_lang");
        }
        if self.config_snapshot.http_show_total_tcsr != proposal.http_show_total_tcsr {
            changed.push("http_show_total_tcsr");
        }
        if self.config_snapshot.http_theme != proposal.http_theme {
            changed.push("http_theme");
        }
        if self.config_snapshot.exploratory_outbound_length != proposal.exploratory_outbound_length
        {
            changed.push("exploratory_outbound_length");
        }
        if self.config_snapshot.exploratory_outbound_quantity
            != proposal.exploratory_outbound_quantity
        {
            changed.push("exploratory_outbound_quantity");
        }
        if self.config_snapshot.exploratory_inbound_length != proposal.exploratory_inbound_length {
            changed.push("exploratory_inbound_length");
        }
        if self.config_snapshot.exploratory_inbound_quantity
            != proposal.exploratory_inbound_quantity
        {
            changed.push("exploratory_inbound_quantity");
        }
        if self.config_snapshot.httpproxy_inbound_length != proposal.httpproxy_inbound_length {
            changed.push("httpproxy_inbound_length");
        }
        if self.config_snapshot.httpproxy_outbound_length != proposal.httpproxy_outbound_length {
            changed.push("httpproxy_outbound_length");
        }
        if self.config_snapshot.httpproxy_inbound_quantity != proposal.httpproxy_inbound_quantity {
            changed.push("httpproxy_inbound_quantity");
        }
        if self.config_snapshot.httpproxy_outbound_quantity != proposal.httpproxy_outbound_quantity
        {
            changed.push("httpproxy_outbound_quantity");
        }
        if self.config_snapshot.httpproxy_profile != proposal.httpproxy_profile {
            changed.push("httpproxy_profile");
        }
        if self.config_snapshot.httpproxy_max_window != proposal.httpproxy_max_window {
            changed.push("httpproxy_max_window");
        }
        if self.config_snapshot.httpproxy_close_idle_ms != proposal.httpproxy_close_idle_ms {
            changed.push("httpproxy_close_idle_ms");
        }
        if self.config_snapshot.httpproxy_new_dest_on_resume
            != proposal.httpproxy_new_dest_on_resume
        {
            changed.push("httpproxy_new_dest_on_resume");
        }
        if self.config_snapshot.socksproxy_inbound_length != proposal.socksproxy_inbound_length {
            changed.push("socksproxy_inbound_length");
        }
        if self.config_snapshot.socksproxy_outbound_length != proposal.socksproxy_outbound_length {
            changed.push("socksproxy_outbound_length");
        }
        if self.config_snapshot.socksproxy_inbound_quantity != proposal.socksproxy_inbound_quantity
        {
            changed.push("socksproxy_inbound_quantity");
        }
        if self.config_snapshot.socksproxy_outbound_quantity
            != proposal.socksproxy_outbound_quantity
        {
            changed.push("socksproxy_outbound_quantity");
        }
        if self.config_snapshot.socksproxy_profile != proposal.socksproxy_profile {
            changed.push("socksproxy_profile");
        }
        if self.config_snapshot.socksproxy_max_window != proposal.socksproxy_max_window {
            changed.push("socksproxy_max_window");
        }
        if self.config_snapshot.socksproxy_close_idle_ms != proposal.socksproxy_close_idle_ms {
            changed.push("socksproxy_close_idle_ms");
        }
        if self.config_snapshot.socksproxy_new_dest_on_resume
            != proposal.socksproxy_new_dest_on_resume
        {
            changed.push("socksproxy_new_dest_on_resume");
        }
        if self.config_snapshot.shareddest_inbound_length != proposal.shareddest_inbound_length {
            changed.push("shareddest_inbound_length");
        }
        if self.config_snapshot.shareddest_outbound_length != proposal.shareddest_outbound_length {
            changed.push("shareddest_outbound_length");
        }
        if self.config_snapshot.shareddest_inbound_quantity != proposal.shareddest_inbound_quantity
        {
            changed.push("shareddest_inbound_quantity");
        }
        if self.config_snapshot.shareddest_outbound_quantity
            != proposal.shareddest_outbound_quantity
        {
            changed.push("shareddest_outbound_quantity");
        }
        if self.config_snapshot.shareddest_profile != proposal.shareddest_profile {
            changed.push("shareddest_profile");
        }
        if !proposal.http_password.is_empty() {
            changed.push("http_password");
        }
        if !proposal.i2pcontrol_password.is_empty() {
            changed.push("i2pcontrol_password");
        }
        if self.config_snapshot.port != proposal.port {
            changed.push("port");
        }
        if self.config_snapshot.ipv4 != proposal.ipv4 {
            changed.push("ipv4");
        }
        if self.config_snapshot.ipv6 != proposal.ipv6 {
            changed.push("ipv6");
        }
        if self.config_snapshot.nat != proposal.nat {
            changed.push("nat");
        }
        if self.config_snapshot.upnp_enabled != proposal.upnp_enabled {
            changed.push("upnp_enabled");
        }
        if self.config_snapshot.upnp_name != proposal.upnp_name {
            changed.push("upnp_name");
        }
        if self.config_snapshot.host != proposal.host {
            changed.push("host");
        }
        if self.config_snapshot.ntcp2_enabled != proposal.ntcp2_enabled {
            changed.push("ntcp2_enabled");
        }
        if self.config_snapshot.ntcp2_published != proposal.ntcp2_published {
            changed.push("ntcp2_published");
        }
        if self.config_snapshot.ntcp2_port != proposal.ntcp2_port {
            changed.push("ntcp2_port");
        }
        if self.config_snapshot.ssu2_enabled != proposal.ssu2_enabled {
            changed.push("ssu2_enabled");
        }
        if self.config_snapshot.ssu2_published != proposal.ssu2_published {
            changed.push("ssu2_published");
        }
        if self.config_snapshot.ssu2_port != proposal.ssu2_port {
            changed.push("ssu2_port");
        }
        if self.config_snapshot.addressbook_enabled != proposal.addressbook_enabled {
            changed.push("addressbook_enabled");
        }
        if self.config_snapshot.sam_enabled != proposal.sam_enabled {
            changed.push("sam_enabled");
        }
        if self.config_snapshot.sam_address != proposal.sam_address {
            changed.push("sam_address");
        }
        if self.config_snapshot.sam_port != proposal.sam_port {
            changed.push("sam_port");
        }
        if self.config_snapshot.sam_udp_port != proposal.sam_udp_port {
            changed.push("sam_portudp");
        }
        if self.config_snapshot.bob_enabled != proposal.bob_enabled {
            changed.push("bob_enabled");
        }
        if self.config_snapshot.bob_address != proposal.bob_address {
            changed.push("bob_address");
        }
        if self.config_snapshot.bob_port != proposal.bob_port {
            changed.push("bob_port");
        }
        if self.config_snapshot.i2cp_enabled != proposal.i2cp_enabled {
            changed.push("i2cp_enabled");
        }
        if self.config_snapshot.i2cp_address != proposal.i2cp_address {
            changed.push("i2cp_address");
        }
        if self.config_snapshot.i2cp_port != proposal.i2cp_port {
            changed.push("i2cp_port");
        }
        changed
    }
    pub fn take_reload_request(&mut self) -> bool {
        let requested = std::mem::take(&mut self.reload_requested);
        if requested {
            self.touch();
        }
        requested
    }
    pub fn set_reload_result(&mut self, result: Result<(), String>) {
        self.set_reload_result_at(result, 0);
    }
    pub fn set_reload_result_at(&mut self, result: Result<(), String>, now: u64) {
        let (ok, message) = match result {
            Ok(()) => (true, "configuration applied".to_owned()),
            Err(message) => (false, message),
        };
        self.reload_result = Some((ok, message.clone()));
        self.touch();
        self.push_log(
            now,
            if ok { "info" } else { "warn" },
            "config",
            if ok {
                "configuration applied"
            } else {
                message.as_str()
            },
        );
    }
    fn config_json(&self) -> String {
        let servers = self
            .config_snapshot
            .ntp_servers
            .iter()
            .map(|server| string_json(server))
            .collect::<Vec<_>>()
            .join(",");
        let trust_routers = self
            .config_snapshot
            .trust_routers
            .iter()
            .map(|router| string_json(router))
            .collect::<Vec<_>>()
            .join(",");
        let last_reload = match &self.reload_result {
            Some((ok, message)) => {
                format!("{{\"ok\":{},\"message\":{}}}", ok, string_json(message))
            }
            None => "null".to_owned(),
        };
        let (apply_ok, apply_message) = match &self.apply_result {
            Some((ok, message)) => (
                if *ok { "true" } else { "false" }.to_owned(),
                string_json(message),
            ),
            None => ("null".to_owned(), "\"\"".to_owned()),
        };
        format!(
            "{{\"BandwidthKbps\":{},\"LogLevel\":{},\"Share\":{},\"NtpEnabled\":{},\"NtpIntervalHours\":{},\"NtpServers\":[{servers}],\"PersistProfiles\":{},\"PersistAddressbook\":{},\"PersistNetdbIntervalSeconds\":{},\"TrustEnabled\":{},\"TrustHidden\":{},\"TrustRouters\":[{trust_routers}],\"Family\":{},\"TrustFamily\":{},\"Notransit\":{},\"MaxTransitTunnels\":{},\"ExploratoryOutboundLength\":{},\"ExploratoryOutboundQuantity\":{},\"ExploratoryInboundLength\":{},\"ExploratoryInboundQuantity\":{},\"HttpProxyInboundLength\":{},\"HttpProxyOutboundLength\":{},\"HttpProxyInboundQuantity\":{},\"HttpProxyOutboundQuantity\":{},\"HttpProxyProfile\":{},\"HttpProxyMaxWindow\":{},\"HttpProxyCloseIdleMs\":{},\"HttpProxyNewDestOnResume\":{},\"SocksProxyInboundLength\":{},\"SocksProxyOutboundLength\":{},\"SocksProxyInboundQuantity\":{},\"SocksProxyOutboundQuantity\":{},\"SocksProxyProfile\":{},\"SocksProxyMaxWindow\":{},\"SocksProxyCloseIdleMs\":{},\"SocksProxyNewDestOnResume\":{},\"SharedDestInboundLength\":{},\"SharedDestOutboundLength\":{},\"SharedDestInboundQuantity\":{},\"SharedDestOutboundQuantity\":{},\"SharedDestProfile\":{},\"ConfigPathConfigured\":{},\"Port\":{},\"Ipv4\":{},\"Ipv6\":{},\"Nat\":{},\"UpnpEnabled\":{},\"UpnpName\":{},\"Host\":{},\"Ntcp2Enabled\":{},\"Ntcp2Published\":{},\"Ntcp2Port\":{},\"Ssu2Enabled\":{},\"Ssu2Published\":{},\"Ssu2Port\":{},\"NtpFromPeers\":{},\"AddressbookEnabled\":{},\"HttpProxyEnabled\":{},\"HttpProxyAddress\":{},\"HttpProxyPort\":{},\"SocksProxyEnabled\":{},\"SocksProxyAddress\":{},\"SocksProxyPort\":{},\"HttpEnabled\":{},\"HttpAddress\":{},\"HttpPort\":{},\"HttpAuth\":{},\"HttpUser\":{},\"HttpStrictHeaders\":{},\"HttpHostname\":{},\"HttpWebroot\":{},\"HttpLang\":{},\"HttpShowTotalTcsr\":{},\"HttpTheme\":{},\"HttpPasswordSet\":{},\"SamEnabled\":{},\"SamAddress\":{},\"SamPort\":{},\"SamPortUdp\":{},\"BobEnabled\":{},\"BobAddress\":{},\"BobPort\":{},\"I2cpEnabled\":{},\"I2cpAddress\":{},\"I2cpPort\":{},\"I2pControlEnabled\":{},\"I2pControlAddress\":{},\"I2pControlPort\":{},\"I2pControlCert\":{},\"I2pControlKey\":{},\"I2pControlPasswordSet\":{},\"CertsDir\":{},\"PrecomputationElgamal\":{},\"Floodfill\":{},\"ReloadRequested\":{},\"LastReload\":{last_reload},\"LastApplyOk\":{apply_ok},\"LastApplyMessage\":{apply_message}}}",
            self.config_snapshot.bandwidth_kbps,
            string_json(&self.config_snapshot.log_level),
            self.config_snapshot.share,
            self.config_snapshot.ntp_enabled,
            self.config_snapshot.ntp_interval_hours,
            self.config_snapshot.persist_profiles,
            self.config_snapshot.persist_addressbook,
            self.config_snapshot.persist_netdb_interval_seconds,
            self.config_snapshot.trust_enabled,
            self.config_snapshot.trust_hidden,
            string_json(&self.config_snapshot.family),
            string_json(&self.config_snapshot.trust_family),
            self.config_snapshot.notransit,
            self.config_snapshot.max_transit_tunnels,
            self.config_snapshot.exploratory_outbound_length,
            self.config_snapshot.exploratory_outbound_quantity,
            self.config_snapshot.exploratory_inbound_length,
            self.config_snapshot.exploratory_inbound_quantity,
            self.config_snapshot.httpproxy_inbound_length,
            self.config_snapshot.httpproxy_outbound_length,
            self.config_snapshot.httpproxy_inbound_quantity,
            self.config_snapshot.httpproxy_outbound_quantity,
            self.config_snapshot.httpproxy_profile,
            self.config_snapshot.httpproxy_max_window,
            self.config_snapshot.httpproxy_close_idle_ms,
            self.config_snapshot.httpproxy_new_dest_on_resume,
            self.config_snapshot.socksproxy_inbound_length,
            self.config_snapshot.socksproxy_outbound_length,
            self.config_snapshot.socksproxy_inbound_quantity,
            self.config_snapshot.socksproxy_outbound_quantity,
            self.config_snapshot.socksproxy_profile,
            self.config_snapshot.socksproxy_max_window,
            self.config_snapshot.socksproxy_close_idle_ms,
            self.config_snapshot.socksproxy_new_dest_on_resume,
            self.config_snapshot.shareddest_inbound_length,
            self.config_snapshot.shareddest_outbound_length,
            self.config_snapshot.shareddest_inbound_quantity,
            self.config_snapshot.shareddest_outbound_quantity,
            self.config_snapshot.shareddest_profile,
            self.config_snapshot.config_path_configured,
            self.config_snapshot.port,
            self.config_snapshot.ipv4,
            self.config_snapshot.ipv6,
            self.config_snapshot.nat,
            self.config_snapshot.upnp_enabled,
            string_json(&self.config_snapshot.upnp_name),
            string_json(&self.config_snapshot.host),
            self.config_snapshot.ntcp2_enabled,
            self.config_snapshot.ntcp2_published,
            self.config_snapshot.ntcp2_port,
            self.config_snapshot.ssu2_enabled,
            self.config_snapshot.ssu2_published,
            self.config_snapshot.ssu2_port,
            self.config_snapshot.ntp_from_peers,
            self.config_snapshot.addressbook_enabled,
            self.config_snapshot.httpproxy_enabled,
            string_json(&self.config_snapshot.httpproxy_address),
            self.config_snapshot.httpproxy_port,
            self.config_snapshot.socksproxy_enabled,
            string_json(&self.config_snapshot.socksproxy_address),
            self.config_snapshot.socksproxy_port,
            self.config_snapshot.http_enabled,
            string_json(&self.config_snapshot.http_address),
            self.config_snapshot.http_port,
            self.config_snapshot.http_auth,
            string_json(&self.config_snapshot.http_user),
            self.config_snapshot.http_strict_headers,
            string_json(&self.config_snapshot.http_hostname),
            string_json(&self.config_snapshot.http_webroot),
            string_json(&self.config_snapshot.http_lang),
            self.config_snapshot.http_show_total_tcsr,
            string_json(&self.config_snapshot.http_theme),
            self.config_snapshot.http_password_set,
            self.config_snapshot.sam_enabled,
            string_json(&self.config_snapshot.sam_address),
            self.config_snapshot.sam_port,
            self.config_snapshot.sam_udp_port,
            self.config_snapshot.bob_enabled,
            string_json(&self.config_snapshot.bob_address),
            self.config_snapshot.bob_port,
            self.config_snapshot.i2cp_enabled,
            string_json(&self.config_snapshot.i2cp_address),
            self.config_snapshot.i2cp_port,
            self.config_snapshot.i2pcontrol_enabled,
            string_json(&self.config_snapshot.i2pcontrol_address),
            self.config_snapshot.i2pcontrol_port,
            string_json(&self.config_snapshot.i2pcontrol_cert),
            string_json(&self.config_snapshot.i2pcontrol_key),
            self.config_snapshot.i2pcontrol_password_set,
            string_json(&self.config_snapshot.certs_dir),
            self.config_snapshot.precomputation_elgamal,
            self.config_snapshot.floodfill,
            self.reload_requested
        )
    }
    fn destination_json(destination: &LocalDestinationStatus) -> String {
        let mut out = format!(
            "{{\"address\":{},\"aliases\":[",
            string_json(&destination.address)
        );
        for (i, alias) in destination.aliases.iter().take(8).enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&string_json(alias));
        }
        out.push_str(&format!(
            "],\"transient\":{},\"leasesets\":[",
            destination.transient
        ));
        for (i, lease) in destination.leasesets.iter().take(8).enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"address\":{},\"type\":{},\"encType\":{}}}",
                string_json(&lease.address),
                lease.store_type,
                lease.enc_type
            ));
        }
        out.push_str("],\"streams\":[");
        for (i, stream) in destination
            .streams
            .iter()
            .take(MAX_SNAPSHOT_STREAMS)
            .enumerate()
        {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"id\":{},\"destination\":{},\"sent\":{},\"received\":{}}}",
                stream.id,
                string_json(&stream.destination),
                stream.sent,
                stream.received
            ));
        }
        out.push_str(&format!(
            "],\"leaseSetCount\":{},\"streamCount\":{}}}",
            destination.leasesets.len(),
            destination.streams.len()
        ));
        out
    }
    fn torrents_json(&self) -> String {
        let mut out = String::from("[");
        for (index, torrent) in self.torrents.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"tunnel\":{},\"id\":{},\"infoHash\":{},\"name\":{},\"status\":{},\"pending\":{},\"downloaded\":{},\"total\":{},\"uploaded\":{},\"peers\":{},\"trackers\":{},\"dht\":{}}}",
                string_json(&torrent.tunnel),
                torrent.id,
                string_json(&torrent.info_hash),
                string_json(&torrent.name),
                torrent.status,
                torrent.pending,
                torrent.downloaded,
                torrent.total,
                torrent.uploaded,
                torrent.peers,
                torrent.trackers,
                torrent.dht
            ));
        }
        out.push(']');
        out
    }
    fn service_json(service: &ServiceStatus) -> String {
        let allowed_peers = service
            .allowed_peers
            .iter()
            .map(|peer| string_json(peer))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"name\":{},\"kind\":{},\"enabled\":{},\"listen\":{},\"localDestination\":{},\"target\":{},\"acl\":{},\"maxConnections\":{},\"allowedPeers\":[{allowed_peers}]}}",
            string_json(&service.name),
            string_json(&service.kind),
            service.enabled,
            string_json(&service.listen),
            string_json(&service.local_destination),
            string_json(&service.target),
            string_json(&service.acl),
            service.max_connections
        )
    }
    fn destinations_json(&self) -> String {
        let mut out = String::from("[");
        for (index, destination) in self.destinations.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&Self::destination_json(destination));
        }
        out.push(']');
        out
    }
    fn peers_json(&self) -> String {
        let mut out = String::from("[");
        for (index, peer) in self.peers.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"router\":{},\"transport\":{},\"endpoint\":{},\"country\":{},\"countryName\":{},\"caps\":{},\"version\":{},\"addresses\":{}}}",
                string_json(&peer.router),
                string_json(&peer.transport),
                string_json(&peer.endpoint),
                string_json(&peer.country),
                string_json(&peer.country_name),
                string_json(&peer.caps),
                string_json(&peer.version),
                peer.addresses
            ));
        }
        out.push(']');
        out
    }
    fn netdb_router_json(router: &NetDbRouterStatus) -> String {
        format!(
            "{{\"router\":{},\"country\":{},\"countryName\":{},\"caps\":{},\"version\":{},\"endpoint\":{},\"addresses\":{},\"ageSeconds\":{},\"floodfill\":{},\"connected\":{}}}",
            string_json(&router.router),
            string_json(&router.country),
            string_json(&router.country_name),
            string_json(&router.caps),
            string_json(&router.version),
            string_json(&router.endpoint),
            router.addresses,
            router.age_seconds,
            router.floodfill,
            router.connected
        )
    }
    fn netdb_routers_response(
        &self,
        search: &str,
        kind: &str,
        offset: usize,
        limit: usize,
    ) -> String {
        let total = self.netdb_routers.len();
        let floodfills = self.netdb_routers.iter().filter(|r| r.floodfill).count();
        let countries: BTreeSet<&str> = self
            .netdb_routers
            .iter()
            .filter(|r| !r.country.is_empty() && r.country != "Unknown")
            .map(|r| r.country.as_str())
            .collect();
        let needle = search.trim().to_ascii_lowercase();
        let kind = kind.trim().to_ascii_lowercase();
        let matching: Vec<&NetDbRouterStatus> = self
            .netdb_routers
            .iter()
            .filter(|router| {
                let kind_matches = match kind.as_str() {
                    "floodfill" => router.floodfill,
                    "router" => !router.floodfill,
                    "connected" => router.connected,
                    _ => true,
                };
                if !kind_matches {
                    return false;
                }
                needle.is_empty()
                    || [
                        router.router.as_str(),
                        router.country.as_str(),
                        router.country_name.as_str(),
                        router.caps.as_str(),
                        router.version.as_str(),
                        router.endpoint.as_str(),
                    ]
                    .iter()
                    .any(|field| field.to_ascii_lowercase().contains(&needle))
            })
            .collect();
        let matched = matching.len();
        let offset = offset.min(matched);
        let mut routers = String::from("[");
        for (index, router) in matching.iter().skip(offset).take(limit).enumerate() {
            if index > 0 {
                routers.push(',');
            }
            routers.push_str(&Self::netdb_router_json(router));
        }
        routers.push(']');
        format!(
            "{{\"Total\":{total},\"Matched\":{matched},\"Offset\":{offset},\"Limit\":{limit},\"Floodfills\":{},\"Countries\":{},\"Routers\":{routers}}}",
            floodfills,
            countries.len()
        )
    }
    fn services_json(&self) -> String {
        let mut out = String::from("[");
        for (index, service) in self.services.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&Self::service_json(service));
        }
        out.push(']');
        out
    }
    fn logs_json(&self, limit: usize, level: Option<&str>) -> String {
        let matching: Vec<&LogEntry> = self
            .logs
            .iter()
            .filter(|entry| level.is_none_or(|level| entry.level == level))
            .collect();
        let start = matching.len().saturating_sub(limit);
        let mut out = String::from("[");
        for (i, entry) in matching[start..].iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"time\":{},\"level\":{},\"source\":{},\"message\":{}}}",
                entry.time,
                string_json(&entry.level),
                string_json(&entry.source),
                string_json(&entry.message)
            ));
        }
        out.push(']');
        out
    }
    fn snapshot_json(&self) -> String {
        format!(
            "{{\"Revision\":{},\"Router\":{{\"Version\":{},\"Status\":{},\"Uptime\":{},\"Network\":{},\"DescriptorBytes\":{}}},\"Stats\":{{\"Peers\":{},\"NtcpConnections\":{},\"OutboundTunnels\":{},\"OutboundTunnelPending\":{},\"InboundTunnels\":{},\"InboundTunnelPending\":{},\"NetDbRouters\":{},\"Streams\":{},\"ClientConnections\":{},\"ClientListeners\":{},\"Socks\":{},\"HttpProxy\":{},\"Sam\":{},\"I2cp\":{},\"TcpClientForwards\":{},\"TcpServerForwards\":{},\"UdpForwarders\":{},\"AddressBookEntries\":{},\"Ssu2\":{},\"BandwidthKbps\":{},\"TransitTunnels\":{}}},\"Config\":{},\"TunnelConfig\":{},\"DestinationList\":{},\"PeerList\":{},\"ServiceList\":{},\"TunnelList\":{{\"Outbound\":{},\"OutboundPending\":{},\"Inbound\":{},\"InboundPending\":{}}},\"TunnelEntries\":{},\"GeoIP\":{},\"Logs\":{},\"LogsDropped\":{}}}",
            self.revision,
            string_json(&self.version),
            string_json(&self.status),
            self.uptime_seconds,
            self.stats.network,
            self.stats.descriptor_bytes,
            self.stats.peers,
            self.stats.ntcp_connections,
            self.stats.outbound_tunnels,
            self.tunnels.outbound_pending,
            self.stats.inbound_tunnels,
            self.tunnels.inbound_pending,
            self.stats.netdb_routers,
            self.stats.streams,
            self.stats.client_connections,
            self.stats.client_listeners,
            self.stats.socks,
            self.stats.http_proxy,
            self.stats.sam,
            self.stats.i2cp,
            self.stats.tcp_client_forwards,
            self.stats.tcp_server_forwards,
            self.stats.udp_forwarders,
            self.stats.address_book_entries,
            self.stats.ssu2_enabled,
            self.bandwidth_kbps,
            self.stats.transit_tunnels,
            self.config_json(),
            self.tunnel_config_json(),
            self.destinations_json(),
            self.peers_json(),
            self.services_json(),
            self.tunnels.outbound,
            self.tunnels.outbound_pending,
            self.tunnels.inbound,
            self.tunnels.inbound_pending,
            self.tunnels_json(),
            self.geoip_json(),
            self.logs_json(MAX_LOG_ENTRIES.min(32), None),
            self.logs_dropped
        )
    }
    fn valid_token(&mut self, token: &str, now: u64) -> bool {
        self.tokens.retain(|_, expiry| *expiry > now);
        self.tokens.contains_key(token)
    }
    fn equal(a: &str, b: &str) -> bool {
        let (a, b) = (a.as_bytes(), b.as_bytes());
        let mut diff = a.len() ^ b.len();
        for i in 0..a.len().max(b.len()) {
            diff |= usize::from(*a.get(i).unwrap_or(&0) ^ *b.get(i).unwrap_or(&0));
        }
        diff == 0
    }
    /// Handle one JSON-RPC request body (`now` in Unix seconds).
    pub fn handle(&mut self, input: &[u8], now: u64) -> Vec<u8> {
        let response = if input.len() > MAX_REQUEST {
            error_response(Value::Null, -32600, "Request too large")
        } else {
            let parsed = Parser::parse(input);
            match parsed {
                Ok(Value::Object(mut root)) => {
                    let id = root.remove("id").unwrap_or(Value::Null);
                    let Some(Value::String(method)) = root.remove("method") else {
                        return error_response(id, -32600, "Invalid Request").into_bytes();
                    };
                    let params = match root.remove("params") {
                        Some(Value::Object(map)) => map,
                        _ => BTreeMap::new(),
                    };
                    self.dispatch(id, &method, &params, now)
                }
                _ => error_response(Value::Null, -32700, "Parse error"),
            }
        };
        response.into_bytes()
    }
    fn dispatch(
        &mut self,
        id: Value,
        method: &str,
        params: &BTreeMap<String, Value>,
        now: u64,
    ) -> String {
        if method == "Authenticate" {
            let api = matches!(params.get("API"), Some(Value::Number(1)));
            let password = match params.get("Password") {
                Some(Value::String(p)) => p.as_str(),
                _ => "",
            };
            if !api || !Self::equal(password, &self.password) {
                return error_response(id, -32001, "Invalid password");
            }
            self.tokens.retain(|_, expiry| *expiry > now);
            if self.tokens.len() >= MAX_TOKENS
                && let Some(oldest) = self
                    .tokens
                    .iter()
                    .min_by_key(|(_, expiry)| **expiry)
                    .map(|(token, _)| token.clone())
            {
                self.tokens.remove(&oldest);
            }
            let Ok(bytes) = random_array::<24>() else {
                return error_response(id, -32603, "Entropy unavailable");
            };
            let mut token = String::with_capacity(32);
            for b in bytes {
                token.push_str(&format!("{b:02x}"));
            }
            self.tokens
                .insert(token.clone(), now.saturating_add(self.token_lifetime));
            return result_response(id, &format!("{{\"Token\":{}}}", string_json(&token)));
        }
        if self.require_auth {
            let token = match params.get("Token") {
                Some(Value::String(t)) => t.as_str(),
                _ => "",
            };
            if !self.valid_token(token, now) {
                return error_response(id, -32602, "Invalid or missing token");
            }
        }
        match method {
            "Echo" => {
                let echo = match params.get("Echo") {
                    Some(Value::String(s)) => s.as_str(),
                    _ => "",
                };
                result_response(id, &format!("{{\"Result\":{}}}", string_json(echo)))
            }
            "RouterInfo" => result_response(
                id,
                &format!(
                    "{{\"Version\":{},\"Status\":{},\"Uptime\":{},\"i2p.router.version\":{},\"i2p.router.status\":{},\"i2p.router.uptime\":{},\"i2p.router.netdb.knownpeers\":{},\"i2p.router.netdb.activepeers\":{},\"i2p.router.netdb.floodfills\":{},\"i2p.router.netdb.leasesets\":{},\"i2p.router.net.tunnels.participating\":{},\"i2p.router.net.tunnels.inbound\":{},\"i2p.router.net.tunnels.outbound\":{},\"i2p.router.net.tunnels.successrate\":0,\"i2p.router.net.tunnels.totalsuccessrate\":0,\"i2p.router.net.tunnels.queue\":0,\"i2p.router.net.tunnels.tbmqueue\":0,\"i2p.router.net.bw.in\":{},\"i2p.router.net.bw.out\":{}}}",
                    string_json(&self.version),
                    string_json(&self.status),
                    self.uptime_seconds,
                    string_json(&self.version),
                    if self.status == "live" { "1" } else { "0" },
                    self.uptime_seconds.saturating_mul(1000),
                    self.stats.netdb_routers,
                    self.stats.peers,
                    self.stats.netdb_floodfills,
                    self.stats.netdb_leasesets,
                    self.stats.transit_tunnels,
                    self.stats.inbound_tunnels,
                    self.stats.outbound_tunnels,
                    self.bandwidth_kbps,
                    self.bandwidth_kbps
                ),
            ),
            "RuntimeStatus" => result_response(
                id,
                &format!(
                    "{{\"Version\":{},\"Status\":{},\"Uptime\":{},\"Network\":{},\"DescriptorBytes\":{},\"Peers\":{},\"NtcpConnections\":{},\"OutboundTunnels\":{},\"OutboundTunnelPending\":{},\"InboundTunnels\":{},\"InboundTunnelPending\":{},\"NetDbRouters\":{},\"Streams\":{},\"ClientConnections\":{},\"ClientListeners\":{},\"Socks\":{},\"HttpProxy\":{},\"Sam\":{},\"I2cp\":{},\"TcpClientForwards\":{},\"TcpServerForwards\":{},\"UdpForwarders\":{},\"AddressBookEntries\":{},\"Ssu2\":{},\"BandwidthKbps\":{},\"Floodfill\":{},\"NetDbFloodfills\":{},\"NetDbLeaseSets\":{},\"FloodfillRecords\":{},\"FloodfillForwarded\":{},\"FloodfillLookups\":{},\"FloodfillRateLimited\":{},\"TransitTunnels\":{}}}",
                    string_json(&self.version),
                    string_json(&self.status),
                    self.uptime_seconds,
                    self.stats.network,
                    self.stats.descriptor_bytes,
                    self.stats.peers,
                    self.stats.ntcp_connections,
                    self.stats.outbound_tunnels,
                    self.stats.outbound_tunnel_pending,
                    self.stats.inbound_tunnels,
                    self.stats.inbound_tunnel_pending,
                    self.stats.netdb_routers,
                    self.stats.streams,
                    self.stats.client_connections,
                    self.stats.client_listeners,
                    self.stats.socks,
                    self.stats.http_proxy,
                    self.stats.sam,
                    self.stats.i2cp,
                    self.stats.tcp_client_forwards,
                    self.stats.tcp_server_forwards,
                    self.stats.udp_forwarders,
                    self.stats.address_book_entries,
                    self.stats.ssu2_enabled,
                    self.bandwidth_kbps,
                    self.stats.floodfill,
                    self.stats.netdb_floodfills,
                    self.stats.netdb_leasesets,
                    self.stats.floodfill_records,
                    self.stats.floodfill_forwarded,
                    self.stats.floodfill_lookups,
                    self.stats.floodfill_rate_limited,
                    self.stats.transit_tunnels
                ),
            ),
            "I2PControl" => {
                if let Some(Value::String(new)) = params.get("i2pcontrol.password") {
                    if new.is_empty() || new.len() > 128 {
                        return error_response(id, -32602, "Invalid password");
                    }
                    self.password = new.clone();
                    self.tokens.clear();
                    result_response(id, "{}")
                } else {
                    error_response(id, -32601, "Unsupported I2PControl parameter")
                }
            }
            "NetworkSetting" => {
                if let Some(value) = params
                    .get("i2p.router.net.bw.in")
                    .or_else(|| params.get("i2p.router.net.bw.out"))
                {
                    match value {
                        Value::Number(kbps) if (1..=1_000_000).contains(kbps) => {
                            let kbps = *kbps as u64;
                            if self.bandwidth_kbps != kbps {
                                self.bandwidth_kbps = kbps;
                                self.touch();
                            }
                            self.pending_bandwidth = Some(kbps);
                            self.push_log(
                                now,
                                "info",
                                "network",
                                format!("bandwidth limit set to {kbps} KiB/s"),
                            );
                        }
                        Value::Null => {}
                        _ => return error_response(id, -32602, "Invalid bandwidth limit"),
                    }
                }
                result_response(
                    id,
                    &format!(
                        "{{\"i2p.router.net.bw.in\":{},\"i2p.router.net.bw.out\":{}}}",
                        self.bandwidth_kbps, self.bandwidth_kbps
                    ),
                )
            }
            "ClientServicesInfo" => {
                let bools = [
                    ("SOCKS", self.stats.socks),
                    ("HTTPProxy", self.stats.http_proxy),
                    ("SAM", self.stats.sam),
                    ("I2CP", self.stats.i2cp),
                ];
                let sam_udp = self
                    .services
                    .iter()
                    .any(|service| service.kind == "sam-udp" && service.enabled);
                let mut body = String::from("{");
                for (index, (name, enabled)) in bools.iter().enumerate() {
                    if index > 0 {
                        body.push(',');
                    }
                    body.push_str(&format!("\"{name}\":{{\"enabled\":{enabled}}}"));
                }
                body.push_str(&format!(
                    ",\"I2PTunnel\":{{\"client\":{},\"server\":{}}},\"SAMUDP\":{{\"enabled\":{sam_udp}}},\"ServiceCount\":{},\"ServiceList\":{}}}",
                    self.stats.tcp_client_forwards,
                    self.stats.tcp_server_forwards,
                    self.services.len(),
                    self.services_json()
                ));
                result_response(id, &body)
            }
            "LocalDestinationInfo" => {
                let requested = match params.get("destination") {
                    Some(Value::String(value)) => value.as_str(),
                    _ => "",
                };
                let Some(destination) = self.destinations.iter().find(|d| {
                    d.address == requested || d.aliases.iter().any(|alias| alias == requested)
                }) else {
                    return result_response(id, "{\"error\":\"destination not found\"}");
                };
                let mut body = format!(
                    "{{\"destination\":{},\"aliases\":[",
                    string_json(&destination.address)
                );
                for (index, alias) in destination.aliases.iter().take(8).enumerate() {
                    if index > 0 {
                        body.push(',');
                    }
                    body.push_str(&string_json(alias));
                }
                body.push_str(&format!(
                    "],\"transient\":{},\"leasesets\":[",
                    destination.transient
                ));
                for (index, lease) in destination.leasesets.iter().take(8).enumerate() {
                    if index > 0 {
                        body.push(',');
                    }
                    body.push_str(&format!(
                        "{{\"address\":{},\"type\":{},\"encType\":{}}}",
                        string_json(&lease.address),
                        lease.store_type,
                        lease.enc_type
                    ));
                }
                body.push_str("],\"streams\":[");
                for (index, stream) in destination
                    .streams
                    .iter()
                    .take(MAX_SNAPSHOT_STREAMS)
                    .enumerate()
                {
                    if index > 0 {
                        body.push(',');
                    }
                    body.push_str(&format!(
                        "{{\"id\":{},\"destination\":{},\"sent\":{},\"received\":{}}}",
                        stream.id,
                        string_json(&stream.destination),
                        stream.sent,
                        stream.received
                    ));
                }
                body.push_str(&format!(
                    "],\"leaseSetCount\":{},\"streamCount\":{}}}",
                    destination.leasesets.len(),
                    destination.streams.len()
                ));
                result_response(id, &body)
            }
            "Peers" => {
                let action = match params.get("Action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid peer action"),
                };
                match action {
                    "list" => result_response(
                        id,
                        &format!(
                            "{{\"Peers\":{},\"Revision\":{}}}",
                            self.peers_json(),
                            self.revision
                        ),
                    ),
                    "disconnect" | "connect" | "reconnect" => {
                        let router = match params.get("Router") {
                            Some(Value::String(value))
                                if value.len() == 64
                                    && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
                            {
                                value.to_ascii_lowercase()
                            }
                            _ => return error_response(id, -32602, "Invalid Router"),
                        };
                        if self.peer_actions.len() >= 16 {
                            return error_response(id, -32000, "Peer action queue is full");
                        }
                        self.peer_actions.push_back(match action {
                            "disconnect" => PeerAction::Disconnect { router },
                            "connect" => PeerAction::Connect { router },
                            _ => PeerAction::Reconnect { router },
                        });
                        result_response(
                            id,
                            &format!("{{\"Accepted\":true,\"Action\":{}}}", string_json(action)),
                        )
                    }
                    _ => error_response(id, -32601, "Unsupported peer action"),
                }
            }
            "Lookup" => {
                let kind = match params.get("Kind") {
                    Some(Value::String(value)) => value.as_str(),
                    _ => return error_response(id, -32602, "Invalid lookup kind"),
                };
                if !matches!(kind, "router" | "leaseset") {
                    return error_response(id, -32601, "Unsupported lookup kind");
                }
                let key = match params.get("Key") {
                    Some(Value::String(value))
                        if value.len() == 64
                            && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
                    {
                        value.to_ascii_lowercase()
                    }
                    _ => return error_response(id, -32602, "Invalid Key"),
                };
                if self.lookup_actions.len() >= 16 {
                    return error_response(id, -32000, "Lookup action queue is full");
                }
                self.lookup_actions.push_back(if kind == "router" {
                    LookupAction::Router { key }
                } else {
                    LookupAction::LeaseSet { key }
                });
                result_response(
                    id,
                    &format!("{{\"Accepted\":true,\"Kind\":{}}}", string_json(kind)),
                )
            }
            "Reseed" => {
                let path = match params.get("Path") {
                    Some(Value::String(value))
                        if value.starts_with('/')
                            && value.len() <= 1024
                            && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                    {
                        value.clone()
                    }
                    _ => return error_response(id, -32602, "Invalid Path"),
                };
                if self.reseed_actions.len() >= 4 {
                    return error_response(id, -32000, "Reseed action queue is full");
                }
                self.reseed_actions.push_back(ReseedAction::Import { path });
                result_response(id, "{\"Accepted\":true}")
            }
            "Tunnels" => {
                let action = match params.get("Action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid tunnel action"),
                };
                match action {
                    "list" => result_response(
                        id,
                        &format!(
                            "{{\"Tunnels\":{},\"Outbound\":{},\"OutboundPending\":{},\"Inbound\":{},\"InboundPending\":{},\"Revision\":{}}}",
                            self.tunnels_json(),
                            self.tunnels.outbound,
                            self.tunnels.outbound_pending,
                            self.tunnels.inbound,
                            self.tunnels.inbound_pending,
                            self.revision
                        ),
                    ),
                    "rebuild" => {
                        if self.tunnel_actions.len() >= 4 {
                            return error_response(id, -32000, "Tunnel action queue is full");
                        }
                        self.tunnel_actions.push_back(TunnelAction::Rebuild);
                        result_response(id, "{\"Accepted\":true,\"Action\":\"rebuild\"}")
                    }
                    _ => error_response(id, -32601, "Unsupported tunnel action"),
                }
            }
            "Destinations" => {
                let action = match params.get("Action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid destination action"),
                };
                match action {
                    "list" => result_response(
                        id,
                        &format!(
                            "{{\"Destinations\":{},\"Count\":{},\"Revision\":{}}}",
                            self.destinations_json(),
                            self.destinations.len(),
                            self.revision
                        ),
                    ),
                    "info" => {
                        let requested =
                            match params.get("Destination").or_else(|| params.get("Address")) {
                                Some(Value::String(value))
                                    if !value.is_empty()
                                        && value.len() <= 1024
                                        && value.is_ascii()
                                        && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                                {
                                    value.as_str()
                                }
                                _ => return error_response(id, -32602, "Invalid destination"),
                            };
                        let Some(destination) = self.destinations.iter().find(|d| {
                            d.address == requested
                                || d.aliases.iter().any(|alias| alias == requested)
                        }) else {
                            return error_response(id, -32602, "Destination not found");
                        };
                        result_response(
                            id,
                            &format!(
                                "{{\"Destination\":{},\"Revision\":{}}}",
                                Self::destination_json(destination),
                                self.revision
                            ),
                        )
                    }
                    "create" => {
                        if self.destination_actions.len() >= 16 {
                            return error_response(id, -32000, "Destination action queue is full");
                        }
                        self.destination_actions
                            .push_back(DestinationAction::Create);
                        result_response(id, "{\"Accepted\":true,\"Action\":\"create\"}")
                    }
                    "import" => {
                        let path = match params.get("Path") {
                            Some(Value::String(value))
                                if !value.is_empty()
                                    && value.len() <= 1024
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Path"),
                        };
                        if self.destination_actions.len() >= 16 {
                            return error_response(id, -32000, "Destination action queue is full");
                        }
                        self.destination_actions
                            .push_back(DestinationAction::Import { path });
                        result_response(id, "{\"Accepted\":true,\"Action\":\"import\"}")
                    }
                    "publish" | "withdraw" | "remove" => {
                        let destination = match params.get("Destination") {
                            Some(Value::String(value))
                                if !value.is_empty()
                                    && value.len() <= 1024
                                    && value.is_ascii()
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid destination"),
                        };
                        if self.destination_actions.len() >= 16 {
                            return error_response(id, -32000, "Destination action queue is full");
                        }
                        self.destination_actions.push_back(match action {
                            "publish" => DestinationAction::Publish { destination },
                            "withdraw" => DestinationAction::Withdraw { destination },
                            _ => DestinationAction::Remove { destination },
                        });
                        result_response(
                            id,
                            &format!("{{\"Accepted\":true,\"Action\":{}}}", string_json(action)),
                        )
                    }
                    _ => error_response(id, -32601, "Unsupported destination action"),
                }
            }
            "ClientServices" => {
                let action = match params.get("Action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid service action"),
                };
                match action {
                    "list" => result_response(
                        id,
                        &format!(
                            "{{\"Services\":{},\"Count\":{},\"Revision\":{}}}",
                            self.services_json(),
                            self.services.len(),
                            self.revision
                        ),
                    ),
                    "info" => {
                        let kind = match Self::parse_service_kind(params) {
                            Ok(kind) => kind,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let name = match Self::parse_service_name(params) {
                            Ok(name) => name,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let Some(service) = self.services.iter().find(|service| {
                            service.kind == kind && (name.is_empty() || service.name == name)
                        }) else {
                            return error_response(id, -32602, "Service not found");
                        };
                        result_response(
                            id,
                            &format!(
                                "{{\"Service\":{},\"Revision\":{}}}",
                                Self::service_json(service),
                                self.revision
                            ),
                        )
                    }
                    "add" => {
                        let kind = match params.get("Kind") {
                            Some(Value::String(value)) => value.to_ascii_lowercase(),
                            _ => return error_response(id, -32602, "Kind is required"),
                        };
                        if !matches!(
                            kind.as_str(),
                            "socks"
                                | "http"
                                | "sam"
                                | "i2cp"
                                | "sam-udp"
                                | "tcp-client"
                                | "tcp-server"
                                | "udp"
                        ) {
                            return error_response(id, -32602, "Unsupported service kind");
                        }
                        if kind == "sam-udp" {
                            return error_response(
                                id,
                                -32602,
                                "Use the daemon --sam-udp option for SAM UDP",
                            );
                        }
                        let listen = match params.get("Listen") {
                            Some(Value::String(value))
                                if !value.is_empty()
                                    && value.len() <= 64
                                    && value.parse::<std::net::SocketAddr>().is_ok() =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Listen address"),
                        };
                        let name = match params.get("Name") {
                            None | Some(Value::Null) => String::new(),
                            Some(Value::String(value))
                                if value.len() <= 64
                                    && value.is_ascii()
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Name"),
                        };
                        let target = match params.get("Target") {
                            None | Some(Value::Null) => String::new(),
                            Some(Value::String(value))
                                if value.len() <= 1024
                                    && !value.is_empty()
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Target"),
                        };
                        let target_port = match params.get("TargetPort") {
                            None | Some(Value::Null) => 0,
                            Some(Value::Number(value)) if (0..=65535).contains(value) => {
                                *value as u16
                            }
                            _ => return error_response(id, -32602, "Invalid TargetPort"),
                        };
                        let max_connections = match Self::parse_service_max_connections(params) {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let allowed_peers = match Self::parse_service_allowed_peers(params) {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let local_destination = match Self::parse_service_local_destination(params)
                        {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if max_connections != 0
                            && !matches!(kind.as_str(), "tcp-client" | "tcp-server")
                        {
                            return error_response(
                                id,
                                -32602,
                                "MaxConnections requires tcp-client or tcp-server",
                            );
                        }
                        if allowed_peers
                            .as_ref()
                            .is_some_and(|peers| !peers.is_empty())
                            && kind != "tcp-server"
                        {
                            return error_response(id, -32602, "AllowedPeers requires tcp-server");
                        }
                        match kind.as_str() {
                            "tcp-client" | "udp" | "tcp-server" if target.is_empty() => {
                                return error_response(id, -32602, "Target is required");
                            }
                            "tcp-client" | "udp" | "tcp-server" if target_port == 0 => {
                                return error_response(id, -32602, "TargetPort is required");
                            }
                            _ => {}
                        }
                        if self.service_actions.len() >= 16 {
                            return error_response(id, -32000, "Service action queue is full");
                        }
                        self.service_actions.push_back(ServiceAction::Add {
                            kind: kind.clone(),
                            name,
                            listen,
                            target,
                            target_port,
                            max_connections,
                            allowed_peers,
                            local_destination,
                        });
                        result_response(
                            id,
                            &format!(
                                "{{\"Accepted\":true,\"Action\":\"add\",\"Kind\":{}}}",
                                string_json(&kind)
                            ),
                        )
                    }
                    "remove" => {
                        let kind = match params.get("Kind") {
                            Some(Value::String(value)) => value.to_ascii_lowercase(),
                            _ => return error_response(id, -32602, "Kind is required"),
                        };
                        if !matches!(
                            kind.as_str(),
                            "socks"
                                | "http"
                                | "sam"
                                | "i2cp"
                                | "sam-udp"
                                | "tcp-client"
                                | "tcp-server"
                                | "udp"
                        ) {
                            return error_response(id, -32602, "Unsupported service kind");
                        }
                        let name = match params.get("Name") {
                            None | Some(Value::Null) => String::new(),
                            Some(Value::String(value))
                                if value.len() <= 64
                                    && value.is_ascii()
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Name"),
                        };
                        if self.service_actions.len() >= 16 {
                            return error_response(id, -32000, "Service action queue is full");
                        }
                        self.service_actions.push_back(ServiceAction::Remove {
                            kind: kind.clone(),
                            name,
                        });
                        result_response(
                            id,
                            &format!(
                                "{{\"Accepted\":true,\"Action\":\"remove\",\"Kind\":{}}}",
                                string_json(&kind)
                            ),
                        )
                    }
                    "start" | "stop" => {
                        let kind = match Self::parse_service_kind(params) {
                            Ok(kind) => kind,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let name = match Self::parse_service_name(params) {
                            Ok(name) => name,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if self.service_actions.len() >= 16 {
                            return error_response(id, -32000, "Service action queue is full");
                        }
                        self.service_actions.push_back(if action == "start" {
                            ServiceAction::Start {
                                kind: kind.clone(),
                                name,
                            }
                        } else {
                            ServiceAction::Stop {
                                kind: kind.clone(),
                                name,
                            }
                        });
                        result_response(
                            id,
                            &format!(
                                "{{\"Accepted\":true,\"Action\":\"{action}\",\"Kind\":{}}}",
                                string_json(&kind)
                            ),
                        )
                    }
                    "update" => {
                        let kind = match Self::parse_service_kind(params) {
                            Ok(kind) => kind,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if kind == "sam-udp" {
                            return error_response(id, -32602, "SAM UDP cannot be updated");
                        }
                        let name = match Self::parse_service_name(params) {
                            Ok(name) if !name.is_empty() => name,
                            _ => return error_response(id, -32602, "Name is required"),
                        };
                        let listen = match Self::parse_service_listen(params) {
                            Ok(listen) => listen,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let (target, target_port) = match Self::parse_service_target(params) {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let max_connections = match Self::parse_service_max_connections(params) {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let allowed_peers = match Self::parse_service_allowed_peers(params) {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let local_destination = match Self::parse_service_local_destination(params)
                        {
                            Ok(value) => value,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if max_connections != 0
                            && !matches!(kind.as_str(), "tcp-client" | "tcp-server")
                        {
                            return error_response(
                                id,
                                -32602,
                                "MaxConnections requires tcp-client or tcp-server",
                            );
                        }
                        if allowed_peers
                            .as_ref()
                            .is_some_and(|peers| !peers.is_empty())
                            && kind != "tcp-server"
                        {
                            return error_response(id, -32602, "AllowedPeers requires tcp-server");
                        }
                        match kind.as_str() {
                            "tcp-client" | "udp" | "tcp-server" if target.is_empty() => {
                                return error_response(id, -32602, "Target is required");
                            }
                            "tcp-client" | "udp" | "tcp-server" if target_port == 0 => {
                                return error_response(id, -32602, "TargetPort is required");
                            }
                            _ => {}
                        }
                        if self.service_actions.len() >= 16 {
                            return error_response(id, -32000, "Service action queue is full");
                        }
                        self.service_actions.push_back(ServiceAction::Update {
                            kind: kind.clone(),
                            name,
                            listen,
                            target,
                            target_port,
                            max_connections,
                            allowed_peers,
                            local_destination,
                        });
                        result_response(
                            id,
                            &format!(
                                "{{\"Accepted\":true,\"Action\":\"update\",\"Kind\":{}}}",
                                string_json(&kind)
                            ),
                        )
                    }
                    _ => error_response(id, -32601, "Unsupported service action"),
                }
            }
            "Torrents" => {
                let action = match params.get("Action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid torrent action"),
                };
                let parse_tunnel = || -> Result<String, String> {
                    match params.get("Tunnel") {
                        Some(Value::String(value))
                            if !value.is_empty()
                                && value.len() <= 128
                                && value.is_ascii()
                                && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                        {
                            Ok(value.clone())
                        }
                        _ => Err("Invalid Tunnel".to_owned()),
                    }
                };
                let parse_id = || -> Result<u32, String> {
                    match params.get("Id") {
                        Some(Value::Number(value)) if (1..=i64::from(u32::MAX)).contains(value) => {
                            Ok(*value as u32)
                        }
                        _ => Err("Invalid Id".to_owned()),
                    }
                };
                match action {
                    "list" => result_response(
                        id,
                        &format!(
                            "{{\"Torrents\":{},\"Count\":{},\"Revision\":{}}}",
                            self.torrents_json(),
                            self.torrents.len(),
                            self.revision
                        ),
                    ),
                    "start" | "stop" | "verify" | "reannounce" | "remove" => {
                        let tunnel = match parse_tunnel() {
                            Ok(tunnel) => tunnel,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let torrent_id = match parse_id() {
                            Ok(torrent_id) => torrent_id,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if self.torrent_actions.len() >= 16 {
                            return error_response(id, -32000, "Torrent action queue is full");
                        }
                        self.torrent_actions.push_back(match action {
                            "start" => TorrentAction::Start {
                                tunnel,
                                id: torrent_id,
                            },
                            "stop" => TorrentAction::Stop {
                                tunnel,
                                id: torrent_id,
                            },
                            "verify" => TorrentAction::Verify {
                                tunnel,
                                id: torrent_id,
                            },
                            "reannounce" => TorrentAction::Reannounce {
                                tunnel,
                                id: torrent_id,
                            },
                            _ => TorrentAction::Remove {
                                tunnel,
                                id: torrent_id,
                            },
                        });
                        result_response(
                            id,
                            &format!("{{\"Accepted\":true,\"Action\":{}}}", string_json(action)),
                        )
                    }
                    "add-magnet" => {
                        let tunnel = match parse_tunnel() {
                            Ok(tunnel) => tunnel,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let magnet = match params.get("Magnet") {
                            Some(Value::String(value))
                                if value.starts_with("magnet:?")
                                    && value.len() <= 4096
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Magnet"),
                        };
                        if self.torrent_actions.len() >= 16 {
                            return error_response(id, -32000, "Torrent action queue is full");
                        }
                        self.torrent_actions
                            .push_back(TorrentAction::AddMagnet { tunnel, magnet });
                        result_response(id, "{\"Accepted\":true,\"Action\":\"add-magnet\"}")
                    }
                    "add-tracker" => {
                        let tunnel = match parse_tunnel() {
                            Ok(tunnel) => tunnel,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let tracker = match params.get("Tracker") {
                            Some(Value::String(value))
                                if !value.is_empty()
                                    && value.len() <= 2048
                                    && value.is_ascii()
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Tracker"),
                        };
                        if self.torrent_actions.len() >= 16 {
                            return error_response(id, -32000, "Torrent action queue is full");
                        }
                        self.torrent_actions
                            .push_back(TorrentAction::AddTracker { tunnel, tracker });
                        result_response(id, "{\"Accepted\":true,\"Action\":\"add-tracker\"}")
                    }
                    "set-dht" => {
                        let tunnel = match parse_tunnel() {
                            Ok(tunnel) => tunnel,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        let enabled = match params.get("Enabled") {
                            Some(Value::Bool(enabled)) => *enabled,
                            _ => return error_response(id, -32602, "Invalid Enabled"),
                        };
                        if self.torrent_actions.len() >= 16 {
                            return error_response(id, -32000, "Torrent action queue is full");
                        }
                        self.torrent_actions
                            .push_back(TorrentAction::SetDht { tunnel, enabled });
                        result_response(id, "{\"Accepted\":true,\"Action\":\"set-dht\"}")
                    }
                    _ => error_response(id, -32601, "Unsupported torrent action"),
                }
            }
            "ConfigGet" => result_response(id, &self.config_json()),
            "ConfigValidate" => match self.validate_config_proposal(params) {
                Ok(proposal) => {
                    let changed = self.config_changes(&proposal);
                    let restart_required = changed.iter().any(|name| {
                        matches!(
                            *name,
                            "port"
                                | "ipv4"
                                | "ipv6"
                                | "nat"
                                | "upnp_enabled"
                                | "upnp_name"
                                | "host"
                                | "ntcp2_enabled"
                                | "ntcp2_published"
                                | "ntcp2_port"
                                | "ssu2_enabled"
                                | "ssu2_published"
                                | "ssu2_port"
                                | "addressbook_enabled"
                                | "sam_enabled"
                                | "sam_address"
                                | "sam_port"
                                | "sam_portudp"
                                | "bob_enabled"
                                | "bob_address"
                                | "bob_port"
                                | "i2cp_enabled"
                                | "i2cp_address"
                                | "i2cp_port"
                                | "trust_enabled"
                                | "trust_routers"
                                | "trust_hidden"
                                | "family"
                                | "trust_family"
                                | "i2pcontrol_enabled"
                                | "i2pcontrol_address"
                                | "i2pcontrol_port"
                                | "i2pcontrol_cert"
                                | "i2pcontrol_key"
                                | "i2pcontrol_password"
                                | "certs_dir"
                                | "http_password"
                                | "httpproxy_enabled"
                                | "httpproxy_address"
                                | "httpproxy_port"
                                | "socksproxy_enabled"
                                | "socksproxy_address"
                                | "socksproxy_port"
                                | "http_enabled"
                                | "http_address"
                                | "http_port"
                                | "http_auth"
                                | "http_user"
                                | "http_strict_headers"
                                | "http_hostname"
                                | "http_webroot"
                                | "http_lang"
                                | "http_show_total_tcsr"
                                | "http_theme"
                                | "exploratory_outbound_length"
                                | "exploratory_outbound_quantity"
                                | "exploratory_inbound_length"
                                | "exploratory_inbound_quantity"
                                | "httpproxy_inbound_length"
                                | "httpproxy_outbound_length"
                                | "httpproxy_inbound_quantity"
                                | "httpproxy_outbound_quantity"
                                | "httpproxy_profile"
                                | "httpproxy_max_window"
                                | "httpproxy_close_idle_ms"
                                | "httpproxy_new_dest_on_resume"
                                | "socksproxy_inbound_length"
                                | "socksproxy_outbound_length"
                                | "socksproxy_inbound_quantity"
                                | "socksproxy_outbound_quantity"
                                | "socksproxy_profile"
                                | "socksproxy_max_window"
                                | "socksproxy_close_idle_ms"
                                | "socksproxy_new_dest_on_resume"
                                | "shareddest_inbound_length"
                                | "shareddest_outbound_length"
                                | "shareddest_inbound_quantity"
                                | "shareddest_outbound_quantity"
                                | "shareddest_profile"
                        )
                    });
                    let changed_json = changed
                        .iter()
                        .map(|name| string_json(name))
                        .collect::<Vec<_>>()
                        .join(",");
                    result_response(
                        id,
                        &format!(
                            "{{\"Valid\":true,\"RestartRequired\":{restart_required},\"Changed\":[{changed_json}],\"Message\":{}}}",
                            if restart_required {
                                "\"valid configuration; restart required\""
                            } else {
                                "\"valid configuration\""
                            }
                        ),
                    )
                }
                Err(message) => result_response(
                    id,
                    &format!(
                        "{{\"Valid\":false,\"RestartRequired\":false,\"Changed\":[],\"Message\":{}}}",
                        string_json(&message)
                    ),
                ),
            },
            "ConfigApply" => match self.validate_config_proposal(params) {
                Ok(proposal) => {
                    if self.config_proposal.is_some() {
                        return error_response(id, -32000, "Another config apply is pending");
                    }
                    self.config_proposal = Some(proposal);
                    result_response(id, "{\"Accepted\":true}")
                }
                Err(message) => error_response(id, -32602, &message),
            },
            "TunnelConfig" => {
                let action = match params.get("Action") {
                    None | Some(Value::Null) => "list",
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid tunnel config action"),
                };
                match action {
                    "list" => result_response(
                        id,
                        &format!(
                            "{{\"TunnelConfig\":{},\"Revision\":{}}}",
                            self.tunnel_config_json(),
                            self.revision
                        ),
                    ),
                    "add" | "update" => {
                        let input = match Self::parse_tunnel_section_input(params, action == "add")
                        {
                            Ok(input) => input,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if self.tunnel_config_actions.len() >= 4 {
                            return error_response(
                                id,
                                -32000,
                                "Tunnel config action queue is full",
                            );
                        }
                        if action == "add" {
                            self.tunnel_config_actions
                                .push_back(TunnelConfigAction::Add(input));
                        } else {
                            self.tunnel_config_actions
                                .push_back(TunnelConfigAction::Update(input));
                        }
                        result_response(
                            id,
                            &format!("{{\"Accepted\":true,\"Action\":{}}}", string_json(action)),
                        )
                    }
                    "remove" => {
                        let name = match Self::parse_tunnel_section_name(params) {
                            Ok(name) => name,
                            Err(message) => return error_response(id, -32602, &message),
                        };
                        if self.tunnel_config_actions.len() >= 4 {
                            return error_response(
                                id,
                                -32000,
                                "Tunnel config action queue is full",
                            );
                        }
                        self.tunnel_config_actions
                            .push_back(TunnelConfigAction::Remove { name });
                        result_response(id, "{\"Accepted\":true,\"Action\":\"remove\"}")
                    }
                    _ => error_response(id, -32601, "Unsupported tunnel config action"),
                }
            }
            "GeoIp" => {
                let action = match params.get("Action") {
                    Some(Value::String(action)) => action.as_str(),
                    _ => return error_response(id, -32602, "Invalid GeoIp action"),
                };
                let queued = match action {
                    "load" => {
                        let path = match params.get("Path") {
                            Some(Value::String(value))
                                if value.starts_with('/')
                                    && value.len() <= 1024
                                    && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                            {
                                value.clone()
                            }
                            _ => return error_response(id, -32602, "Invalid Path"),
                        };
                        GeoIpAction::Load { path }
                    }
                    "clear" => GeoIpAction::Clear,
                    _ => return error_response(id, -32601, "Unsupported GeoIp action"),
                };
                if self.geoip_actions.len() >= 4 {
                    return error_response(id, -32000, "GeoIp action queue is full");
                }
                self.geoip_actions.push_back(queued);
                result_response(
                    id,
                    &format!("{{\"Accepted\":true,\"Action\":{}}}", string_json(action)),
                )
            }
            "GeoIPStatus" => result_response(id, &self.geoip_json()),
            "NetDbRouters" => {
                let search = match params.get("Search") {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::String(value))
                        if value.len() <= 128
                            && !value.bytes().any(|byte| byte.is_ascii_control()) =>
                    {
                        value.clone()
                    }
                    _ => return error_response(id, -32602, "Invalid NetDb search"),
                };
                let kind = match params.get("Kind") {
                    None | Some(Value::Null) => "all",
                    Some(Value::String(value))
                        if matches!(
                            value.as_str(),
                            "all" | "floodfill" | "router" | "connected"
                        ) =>
                    {
                        value.as_str()
                    }
                    _ => return error_response(id, -32602, "Invalid NetDb kind filter"),
                };
                let offset = match params.get("Offset") {
                    None | Some(Value::Null) => 0usize,
                    Some(Value::Number(value)) if (0..=1_000_000).contains(value) => {
                        *value as usize
                    }
                    _ => return error_response(id, -32602, "Invalid NetDb offset"),
                };
                let limit = match params.get("Limit") {
                    None | Some(Value::Null) => 100usize,
                    Some(Value::Number(value))
                        if (1..=MAX_SNAPSHOT_NETDB_PAGE as i64).contains(value) =>
                    {
                        *value as usize
                    }
                    _ => return error_response(id, -32602, "Invalid NetDb limit"),
                };
                result_response(
                    id,
                    &self.netdb_routers_response(&search, kind, offset, limit),
                )
            }
            "StateSnapshot" => {
                let since = match params.get("Since") {
                    None | Some(Value::Null) => None,
                    Some(Value::Number(value)) if *value >= 0 => Some(*value as u64),
                    _ => return error_response(id, -32602, "Invalid revision"),
                };
                if let Some(since) = since {
                    if since > self.revision {
                        return error_response(id, -32602, "Revision is in the future");
                    }
                    if since == self.revision {
                        return result_response(
                            id,
                            &format!("{{\"Revision\":{},\"Unchanged\":true}}", self.revision),
                        );
                    }
                }
                result_response(id, &self.snapshot_json())
            }
            "LogsTail" => {
                let limit = match params.get("Limit") {
                    None | Some(Value::Null) => 100,
                    Some(Value::Number(value)) if (1..=MAX_LOG_ENTRIES as i64).contains(value) => {
                        *value as usize
                    }
                    _ => return error_response(id, -32602, "Invalid log limit"),
                };
                let level = match params.get("Level") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(level)) if level.is_empty() => None,
                    Some(Value::String(level))
                        if matches!(level.as_str(), "debug" | "info" | "warn" | "error") =>
                    {
                        Some(level.as_str())
                    }
                    _ => return error_response(id, -32602, "Invalid log level"),
                };
                result_response(
                    id,
                    &format!(
                        "{{\"Logs\":{},\"Dropped\":{},\"Revision\":{}}}",
                        self.logs_json(limit, level),
                        self.logs_dropped,
                        self.revision
                    ),
                )
            }
            "RouterManager" => {
                if params.contains_key("Reload") {
                    if !matches!(params.get("Reload"), Some(Value::Null) | None) {
                        return error_response(id, -32602, "Reload takes no value");
                    }
                    self.reload_requested = true;
                    self.touch();
                    self.push_log(now, "info", "config", "configuration reload requested");
                    return result_response(id, "{\"ReloadRequested\":true}");
                }
                if params.contains_key("Restart") || params.contains_key("RestartGraceful") {
                    if params
                        .get("Restart")
                        .or_else(|| params.get("RestartGraceful"))
                        .is_some_and(|value| !matches!(value, Value::Null))
                    {
                        return error_response(id, -32602, "Restart takes no value");
                    }
                    self.restart_requested = true;
                    self.push_log(now, "info", "router", "restart requested");
                    return result_response(id, "{}");
                }
                if params.contains_key("Shutdown") || params.contains_key("ShutdownGraceful") {
                    if params
                        .get("Shutdown")
                        .or_else(|| params.get("ShutdownGraceful"))
                        .is_some_and(|value| !matches!(value, Value::Null))
                    {
                        return error_response(id, -32602, "Shutdown takes no value");
                    }
                    self.shutdown_requested = true;
                    self.push_log(now, "info", "router", "graceful shutdown requested");
                    result_response(id, "{}")
                } else {
                    error_response(id, -32601, "Unsupported RouterManager parameter")
                }
            }
            _ => error_response(id, -32601, "Method not found"),
        }
    }
}
