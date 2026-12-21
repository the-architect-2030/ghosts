//! Bounded local Unix-socket client for the Ghosts-I2P daemon control API.
//! Linux-only; no TCP or DNS.
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};

pub const MAX_RESPONSE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Io(std::io::ErrorKind),
    TooLarge,
    Malformed,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "daemon client: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterInfo {
    pub version: String,
    pub status: String,
    pub uptime_seconds: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStatus {
    pub version: String,
    pub status: String,
    pub uptime_seconds: u64,
    pub network: u64,
    pub descriptor_bytes: u64,
    pub peers: u64,
    pub ntcp_connections: u64,
    pub outbound_tunnels: u64,
    pub outbound_tunnel_pending: u64,
    pub inbound_tunnels: u64,
    pub inbound_tunnel_pending: u64,
    pub netdb_routers: u64,
    pub streams: u64,
    pub client_connections: u64,
    pub client_listeners: u64,
    pub socks: bool,
    pub http_proxy: bool,
    pub sam: bool,
    pub i2cp: bool,
    pub tcp_client_forwards: u64,
    pub tcp_server_forwards: u64,
    pub udp_forwarders: u64,
    pub address_book_entries: u64,
    pub ssu2_enabled: bool,
    pub bandwidth_kbps: u64,
    pub transit_tunnels: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkSetting {
    pub inbound_kbps: u64,
    pub outbound_kbps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSetSnapshot {
    pub address: String,
    pub store_type: u64,
    pub enc_type: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSnapshot {
    pub id: u64,
    pub destination: String,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationSnapshot {
    pub address: String,
    pub aliases: Vec<String>,
    pub transient: bool,
    pub leasesets: Vec<LeaseSetSnapshot>,
    pub streams: Vec<StreamSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSnapshot {
    pub direction: String,
    pub state: String,
    pub first_hop: String,
    pub hops: u64,
    pub age_seconds: u64,
    pub tunnel_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSnapshot {
    pub router: String,
    pub transport: String,
    pub endpoint: String,
    pub country: String,
    pub country_name: String,
    pub caps: String,
    pub version: String,
    pub addresses: u64,
}

/// Public metadata for one router in the local NetDb list page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetDbRouterSnapshot {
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

/// One bounded, filtered page of known NetDb routers plus global counters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetDbRouterPage {
    pub total: u64,
    pub matched: u64,
    pub offset: u64,
    pub limit: u64,
    pub floodfills: u64,
    pub countries: u64,
    pub routers: Vec<NetDbRouterSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub listen: String,
    pub local_destination: String,
    pub target: String,
    pub acl: String,
    pub max_connections: u64,
    pub allowed_peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub time: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeoIpSnapshot {
    pub configured: bool,
    pub loaded: bool,
    pub prefixes: u64,
    pub countries: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfigSectionSnapshot {
    pub name: String,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelConfigSnapshot {
    pub configured: bool,
    pub sections: Vec<TunnelConfigSectionSnapshot>,
    pub last_ok: Option<bool>,
    pub last_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfigUpdate {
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
pub struct StateSnapshot {
    pub revision: u64,
    pub runtime: RuntimeStatus,
    pub config: ConfigSnapshot,
    pub tunnel_config: TunnelConfigSnapshot,
    pub services: Vec<ServiceSnapshot>,
    pub peers: Vec<PeerSnapshot>,
    pub destinations: Vec<DestinationSnapshot>,
    pub tunnels: Vec<TunnelSnapshot>,
    pub geoip: GeoIpSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSnapshot {
    pub bandwidth_kbps: u64,
    pub log_level: String,
    pub share: u64,
    pub ntp_enabled: bool,
    pub ntp_interval_hours: u64,
    pub ntp_servers: Vec<String>,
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
    pub last_reload_ok: Option<bool>,
    pub last_reload_message: String,
    pub last_apply_ok: Option<bool>,
    pub last_apply_message: String,
}

/// Proposed main-configuration update sent to `ConfigValidate`/`ConfigApply`.
///
/// Mirrors the daemon's supported proposal schema; the daemon performs
/// authoritative range, trust/family and restart-required validation. The
/// daemon client only enforces JSON encoding and bounded string lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigUpdate {
    pub bandwidth_kbps: u64,
    pub log_level: String,
    pub share: u64,
    pub ntp_enabled: bool,
    pub ntp_interval_hours: u64,
    pub ntp_servers: Vec<String>,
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

impl std::fmt::Debug for ConfigUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfigUpdate { values: <redacted> }")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigValidation {
    pub valid: bool,
    pub restart_required: bool,
    pub changed: Vec<String>,
    pub message: String,
}
pub struct DaemonClient {
    path: PathBuf,
}
impl DaemonClient {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
        }
    }
    pub fn default_socket() -> Result<Self, Error> {
        crate::paths::default_socket_path()
            .map(Self::new)
            .map_err(|_| Error::Io(std::io::ErrorKind::NotFound))
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    fn call(&self, request: &str) -> Result<String, Error> {
        let mut stream = UnixStream::connect(&self.path).map_err(|e| Error::Io(e.kind()))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        stream
            .write_all(request.as_bytes())
            .map_err(|e| Error::Io(e.kind()))?;
        stream.write_all(b"\n").map_err(|e| Error::Io(e.kind()))?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|e| Error::Io(e.kind()))?;
        let mut response = Vec::new();
        stream
            .take((MAX_RESPONSE + 1) as u64)
            .read_to_end(&mut response)
            .map_err(|e| Error::Io(e.kind()))?;
        if response.len() > MAX_RESPONSE {
            return Err(Error::TooLarge);
        }
        String::from_utf8(response).map_err(|_| Error::Malformed)
    }
    pub fn router_info(&self) -> Result<RouterInfo, Error> {
        let response = self.call(r#"{"id":1,"method":"RouterInfo","params":{}}"#)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        let version = extract_string(&response, "\"Version\":").ok_or(Error::Malformed)?;
        let status = extract_string(&response, "\"Status\":").ok_or(Error::Malformed)?;
        let uptime_seconds = extract_number(&response, "\"Uptime\":").ok_or(Error::Malformed)?;
        Ok(RouterInfo {
            version,
            status,
            uptime_seconds,
        })
    }
    pub fn runtime_status(&self) -> Result<RuntimeStatus, Error> {
        let response = self.call(r#"{"id":3,"method":"RuntimeStatus","params":{}}"#)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        parse_runtime_status(&response)
    }
    pub fn state_snapshot(&self, since: Option<u64>) -> Result<Option<StateSnapshot>, Error> {
        let params = match since {
            Some(revision) => format!("{{\"Since\":{revision}}}"),
            None => "{}".to_owned(),
        };
        let request = format!("{{\"id\":8,\"method\":\"StateSnapshot\",\"params\":{params}}}");
        let response = self.call(&request)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        if response.contains("\"Unchanged\":true") {
            return Ok(None);
        }
        Ok(Some(StateSnapshot {
            revision: extract_number(&response, "\"Revision\":").ok_or(Error::Malformed)?,
            runtime: parse_runtime_status(&response)?,
            config: parse_config_snapshot(&response)?,
            tunnel_config: parse_tunnel_config(&response),
            services: parse_services(&response)?,
            peers: parse_peers(&response)?,
            destinations: parse_destinations(&response)?,
            tunnels: parse_tunnels(&response)?,
            geoip: parse_geoip(&response),
        }))
    }
    pub fn config_get(&self) -> Result<ConfigSnapshot, Error> {
        let response = self.call(r#"{"id":5,"method":"ConfigGet","params":{}}"#)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        parse_config_snapshot(&response)
    }
    /// Fetch one bounded page of known NetDb routers with optional search and
    /// kind filter. The daemon returns at most 200 rows per call.
    pub fn netdb_routers(
        &self,
        search: &str,
        kind: &str,
        offset: u64,
        limit: u64,
    ) -> Result<NetDbRouterPage, Error> {
        if search.len() > 128
            || !matches!(kind, "all" | "floodfill" | "router" | "connected")
            || offset > 1_000_000
            || !(1..=200).contains(&limit)
        {
            return Err(Error::Malformed);
        }
        let request = format!(
            "{{\"id\":31,\"method\":\"NetDbRouters\",\"params\":{{\"Search\":{},\"Kind\":{},\"Offset\":{offset},\"Limit\":{limit}}}}}",
            json_string(search)?,
            json_string(kind)?,
        );
        let response = self.call(&request)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        Ok(NetDbRouterPage {
            total: extract_number(&response, "\"Total\":").ok_or(Error::Malformed)?,
            matched: extract_number(&response, "\"Matched\":").ok_or(Error::Malformed)?,
            offset: extract_number(&response, "\"Offset\":").ok_or(Error::Malformed)?,
            limit: extract_number(&response, "\"Limit\":").ok_or(Error::Malformed)?,
            floodfills: extract_number(&response, "\"Floodfills\":").unwrap_or(0),
            countries: extract_number(&response, "\"Countries\":").unwrap_or(0),
            routers: parse_netdb_routers(&response)?,
        })
    }
    pub fn start_service(&self, kind: &str, name: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":18,\"method\":\"ClientServices\",\"params\":{{\"Action\":\"start\",\"Kind\":{},\"Name\":{}}}}}",
            json_string(kind)?,
            json_string(name)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn stop_service(&self, kind: &str, name: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":19,\"method\":\"ClientServices\",\"params\":{{\"Action\":\"stop\",\"Kind\":{},\"Name\":{}}}}}",
            json_string(kind)?,
            json_string(name)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn update_service(
        &self,
        kind: &str,
        name: &str,
        listen: &str,
        target: &str,
        target_port: u16,
        max_connections: u16,
        allowed_peers: &[String],
        local_destination: &str,
    ) -> Result<(), Error> {
        let peers = allowed_peers
            .iter()
            .map(|peer| json_string(peer))
            .collect::<Result<Vec<_>, _>>()?
            .join(",");
        let request = format!(
            "{{\"id\":20,\"method\":\"ClientServices\",\"params\":{{\"Action\":\"update\",\"Kind\":{},\"Name\":{},\"Listen\":{},\"Target\":{},\"TargetPort\":{target_port},\"MaxConnections\":{max_connections},\"AllowedPeers\":[{peers}],\"LocalDestination\":{}}}}}",
            json_string(kind)?,
            json_string(name)?,
            json_string(listen)?,
            json_string(target)?,
            json_string(local_destination)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn rebuild_tunnels(&self) -> Result<(), Error> {
        let response =
            self.call(r#"{"id":21,"method":"Tunnels","params":{"Action":"rebuild"}}"#)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn list_peers(&self) -> Result<Vec<PeerSnapshot>, Error> {
        let response = self.call(r#"{"id":27,"method":"Peers","params":{"Action":"list"}}"#)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        parse_peers_with_key(&response, "\"Peers\":")
    }
    fn peer_action(&self, id: u64, action: &str, router: &str) -> Result<(), Error> {
        if router.len() != 64 || !router.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::Malformed);
        }
        let request = format!(
            "{{\"id\":{id},\"method\":\"Peers\",\"params\":{{\"Action\":{},\"Router\":{}}}}}",
            json_string(action)?,
            json_string(router)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn disconnect_peer(&self, router: &str) -> Result<(), Error> {
        self.peer_action(24, "disconnect", router)
    }
    pub fn connect_peer(&self, router: &str) -> Result<(), Error> {
        self.peer_action(25, "connect", router)
    }
    pub fn reconnect_peer(&self, router: &str) -> Result<(), Error> {
        self.peer_action(26, "reconnect", router)
    }
    fn lookup_action(&self, id: u64, kind: &str, key: &str) -> Result<(), Error> {
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::Malformed);
        }
        let request = format!(
            "{{\"id\":{id},\"method\":\"Lookup\",\"params\":{{\"Kind\":{},\"Key\":{}}}}}",
            json_string(kind)?,
            json_string(key)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn lookup_router(&self, key: &str) -> Result<(), Error> {
        self.lookup_action(28, "router", key)
    }
    pub fn lookup_leaseset(&self, key: &str) -> Result<(), Error> {
        self.lookup_action(29, "leaseset", key)
    }
    pub fn reseed_import(&self, path: &str) -> Result<(), Error> {
        if !path.starts_with('/')
            || path.len() > 1024
            || path.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(Error::Malformed);
        }
        let request = format!(
            "{{\"id\":30,\"method\":\"Reseed\",\"params\":{{\"Path\":{}}}}}",
            json_string(path)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn create_destination(&self) -> Result<(), Error> {
        let response =
            self.call(r#"{"id":15,"method":"Destinations","params":{"Action":"create"}}"#)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn publish_destination(&self, destination: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":16,\"method\":\"Destinations\",\"params\":{{\"Action\":\"publish\",\"Destination\":{}}}}}",
            json_string(destination)?
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn withdraw_destination(&self, destination: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":22,\"method\":\"Destinations\",\"params\":{{\"Action\":\"withdraw\",\"Destination\":{}}}}}",
            json_string(destination)?
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn import_destination(&self, path: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":23,\"method\":\"Destinations\",\"params\":{{\"Action\":\"import\",\"Path\":{}}}}}",
            json_string(path)?
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn remove_destination(&self, destination: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":17,\"method\":\"Destinations\",\"params\":{{\"Action\":\"remove\",\"Destination\":{}}}}}",
            json_string(destination)?
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn add_service(
        &self,
        kind: &str,
        name: &str,
        listen: &str,
        target: &str,
        target_port: u16,
        max_connections: u16,
        allowed_peers: &[String],
        local_destination: &str,
    ) -> Result<(), Error> {
        let peers = allowed_peers
            .iter()
            .map(|peer| json_string(peer))
            .collect::<Result<Vec<_>, _>>()?
            .join(",");
        let request = format!(
            "{{\"id\":11,\"method\":\"ClientServices\",\"params\":{{\"Action\":\"add\",\"Kind\":{},\"Name\":{},\"Listen\":{},\"Target\":{},\"TargetPort\":{target_port},\"MaxConnections\":{max_connections},\"AllowedPeers\":[{peers}],\"LocalDestination\":{}}}}}",
            json_string(kind)?,
            json_string(name)?,
            json_string(listen)?,
            json_string(target)?,
            json_string(local_destination)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn remove_service(&self, kind: &str, name: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":12,\"method\":\"ClientServices\",\"params\":{{\"Action\":\"remove\",\"Kind\":{},\"Name\":{}}}}}",
            json_string(kind)?,
            json_string(name)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn tunnel_config_add(&self, update: &TunnelConfigUpdate) -> Result<(), Error> {
        self.tunnel_config_section_request("add", 21, update)
    }
    pub fn tunnel_config_update(&self, update: &TunnelConfigUpdate) -> Result<(), Error> {
        self.tunnel_config_section_request("update", 22, update)
    }
    fn tunnel_config_section_request(
        &self,
        action: &str,
        id: u64,
        update: &TunnelConfigUpdate,
    ) -> Result<(), Error> {
        let accesslist = update
            .accesslist
            .iter()
            .map(|peer| json_string(peer))
            .collect::<Result<Vec<_>, _>>()?
            .join(",");
        let request = format!(
            "{{\"id\":{id},\"method\":\"TunnelConfig\",\"params\":{{\"Action\":\"{action}\",\"Name\":{},\"Kind\":{},\"Address\":{},\"ListenPort\":{},\"Endpoint\":{},\"EndpointPort\":{},\"Keys\":{},\"AccessList\":[{accesslist}],\"InboundLength\":{},\"OutboundLength\":{},\"InboundQuantity\":{},\"OutboundQuantity\":{},\"Profile\":{},\"MaxWindow\":{},\"CloseIdleMs\":{},\"NewDestOnResume\":{},\"Extra\":{}}}}}",
            json_string(&update.name)?,
            json_string(&update.kind)?,
            json_string(&update.address)?,
            update.listen_port,
            json_string(&update.endpoint)?,
            update.endpoint_port,
            json_string(&update.keys)?,
            update.inbound_length,
            update.outbound_length,
            update.inbound_quantity,
            update.outbound_quantity,
            update.profile,
            update.max_window,
            update.close_idle_ms,
            update.new_dest_on_resume,
            json_string_extra(&update.extra)?,
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn tunnel_config_remove(&self, name: &str) -> Result<(), Error> {
        let request = format!(
            "{{\"id\":23,\"method\":\"TunnelConfig\",\"params\":{{\"Action\":\"remove\",\"Name\":{}}}}}",
            json_string(name)?
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn geoip_load(&self, path: &str) -> Result<(), Error> {
        if !path.starts_with('/')
            || path.len() > 1024
            || !path.is_ascii()
            || path.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(Error::Malformed);
        }
        let request = format!(
            "{{\"id\":24,\"method\":\"GeoIp\",\"params\":{{\"Action\":\"load\",\"Path\":{}}}}}",
            json_string(path)?
        );
        let response = self.call(&request)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn geoip_clear(&self) -> Result<(), Error> {
        let response = self.call(r#"{"id":25,"method":"GeoIp","params":{"Action":"clear"}}"#)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn logs_tail(&self, limit: u64, level: Option<&str>) -> Result<Vec<LogEntry>, Error> {
        if !(1..=256).contains(&limit) {
            return Err(Error::Malformed);
        }
        let level = match level {
            None => String::new(),
            Some(level) if matches!(level, "debug" | "info" | "warn" | "error") => {
                format!(",\"Level\":\"{level}\"")
            }
            Some(_) => return Err(Error::Malformed),
        };
        let request = format!(
            "{{\"id\":10,\"method\":\"LogsTail\",\"params\":{{\"Limit\":{limit}{level}}}}}"
        );
        let response = self.call(&request)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        parse_logs(&response)
    }
    fn config_request(
        &self,
        method: &str,
        id: u64,
        update: &ConfigUpdate,
    ) -> Result<String, Error> {
        let servers = update
            .ntp_servers
            .iter()
            .map(|server| json_string(server))
            .collect::<Result<Vec<_>, _>>()?
            .join(",");
        let routers = update
            .trust_routers
            .iter()
            .map(|router| json_string(router))
            .collect::<Result<Vec<_>, _>>()?
            .join(",");
        let log_level = json_string(&update.log_level)?;
        let family = json_string(&update.family)?;
        let trust_family = json_string(&update.trust_family)?;
        let bandwidth_kbps = update.bandwidth_kbps;
        let share = update.share;
        let ntp_enabled = update.ntp_enabled;
        let ntp_interval_hours = update.ntp_interval_hours;
        let port = update.port;
        let ipv4 = update.ipv4;
        let ipv6 = update.ipv6;
        let nat = update.nat;
        let upnp_enabled = update.upnp_enabled;
        let upnp_name = json_string(&update.upnp_name)?;
        let host = json_string(&update.host)?;
        let ntcp2_enabled = update.ntcp2_enabled;
        let ntcp2_published = update.ntcp2_published;
        let ntcp2_port = update.ntcp2_port;
        let ssu2_enabled = update.ssu2_enabled;
        let ssu2_published = update.ssu2_published;
        let ssu2_port = update.ssu2_port;
        let addressbook_enabled = update.addressbook_enabled;
        let sam_enabled = update.sam_enabled;
        let sam_address = json_string(&update.sam_address)?;
        let sam_port = update.sam_port;
        let sam_udp_port = update.sam_udp_port;
        let bob_enabled = update.bob_enabled;
        let bob_address = json_string(&update.bob_address)?;
        let bob_port = update.bob_port;
        let i2cp_enabled = update.i2cp_enabled;
        let i2cp_address = json_string(&update.i2cp_address)?;
        let i2cp_port = update.i2cp_port;
        let persist_profiles = update.persist_profiles;
        let persist_addressbook = update.persist_addressbook;
        let persist_netdb_interval_seconds = update.persist_netdb_interval_seconds;
        let trust_enabled = update.trust_enabled;
        let trust_hidden = update.trust_hidden;
        let notransit = update.notransit;
        let max_transit_tunnels = update.max_transit_tunnels;
        let i2pcontrol_enabled = update.i2pcontrol_enabled;
        let i2pcontrol_address = json_string(&update.i2pcontrol_address)?;
        let i2pcontrol_port = update.i2pcontrol_port;
        let i2pcontrol_cert = json_string(&update.i2pcontrol_cert)?;
        let i2pcontrol_key = json_string(&update.i2pcontrol_key)?;
        let certs_dir = json_string(&update.certs_dir)?;
        let httpproxy_enabled = update.httpproxy_enabled;
        let httpproxy_address = json_string(&update.httpproxy_address)?;
        let httpproxy_port = update.httpproxy_port;
        let socksproxy_enabled = update.socksproxy_enabled;
        let socksproxy_address = json_string(&update.socksproxy_address)?;
        let socksproxy_port = update.socksproxy_port;
        let http_enabled = update.http_enabled;
        let http_address = json_string(&update.http_address)?;
        let http_port = update.http_port;
        let http_auth = update.http_auth;
        let http_user = json_string(&update.http_user)?;
        let http_strict_headers = update.http_strict_headers;
        let http_hostname = json_string(&update.http_hostname)?;
        let http_webroot = json_string(&update.http_webroot)?;
        let http_lang = json_string(&update.http_lang)?;
        let http_show_total_tcsr = update.http_show_total_tcsr;
        let http_theme = json_string(&update.http_theme)?;
        let http_password = json_string(&update.http_password)?;
        let i2pcontrol_password = json_string(&update.i2pcontrol_password)?;
        let exploratory_outbound_length = update.exploratory_outbound_length;
        let exploratory_outbound_quantity = update.exploratory_outbound_quantity;
        let exploratory_inbound_length = update.exploratory_inbound_length;
        let exploratory_inbound_quantity = update.exploratory_inbound_quantity;
        let httpproxy_inbound_length = update.httpproxy_inbound_length;
        let httpproxy_outbound_length = update.httpproxy_outbound_length;
        let httpproxy_inbound_quantity = update.httpproxy_inbound_quantity;
        let httpproxy_outbound_quantity = update.httpproxy_outbound_quantity;
        let httpproxy_profile = update.httpproxy_profile;
        let httpproxy_max_window = update.httpproxy_max_window;
        let httpproxy_close_idle_ms = update.httpproxy_close_idle_ms;
        let httpproxy_new_dest_on_resume = update.httpproxy_new_dest_on_resume;
        let socksproxy_inbound_length = update.socksproxy_inbound_length;
        let socksproxy_outbound_length = update.socksproxy_outbound_length;
        let socksproxy_inbound_quantity = update.socksproxy_inbound_quantity;
        let socksproxy_outbound_quantity = update.socksproxy_outbound_quantity;
        let socksproxy_profile = update.socksproxy_profile;
        let socksproxy_max_window = update.socksproxy_max_window;
        let socksproxy_close_idle_ms = update.socksproxy_close_idle_ms;
        let socksproxy_new_dest_on_resume = update.socksproxy_new_dest_on_resume;
        let shareddest_inbound_length = update.shareddest_inbound_length;
        let shareddest_outbound_length = update.shareddest_outbound_length;
        let shareddest_inbound_quantity = update.shareddest_inbound_quantity;
        let shareddest_outbound_quantity = update.shareddest_outbound_quantity;
        let shareddest_profile = update.shareddest_profile;
        let request = format!(
            "{{\"id\":{id},\"method\":\"{method}\",\"params\":{{\"BandwidthKbps\":{bandwidth_kbps},\"LogLevel\":{log_level},\"Share\":{share},\"NtpEnabled\":{ntp_enabled},\"NtpIntervalHours\":{ntp_interval_hours},\"NtpServers\":[{servers}],\"Port\":{port},\"Ipv4\":{ipv4},\"Ipv6\":{ipv6},\"Nat\":{nat},\"UpnpEnabled\":{upnp_enabled},\"UpnpName\":{upnp_name},\"Host\":{host},\"Ntcp2Enabled\":{ntcp2_enabled},\"Ntcp2Published\":{ntcp2_published},\"Ntcp2Port\":{ntcp2_port},\"Ssu2Enabled\":{ssu2_enabled},\"Ssu2Published\":{ssu2_published},\"Ssu2Port\":{ssu2_port},\"AddressbookEnabled\":{addressbook_enabled},\"SamEnabled\":{sam_enabled},\"SamAddress\":{sam_address},\"SamPort\":{sam_port},\"SamPortUdp\":{sam_udp_port},\"BobEnabled\":{bob_enabled},\"BobAddress\":{bob_address},\"BobPort\":{bob_port},\"I2cpEnabled\":{i2cp_enabled},\"I2cpAddress\":{i2cp_address},\"I2cpPort\":{i2cp_port},\"PersistProfiles\":{persist_profiles},\"PersistAddressbook\":{persist_addressbook},\"PersistNetdbIntervalSeconds\":{persist_netdb_interval_seconds},\"TrustEnabled\":{trust_enabled},\"TrustHidden\":{trust_hidden},\"TrustRouters\":[{routers}],\"Family\":{family},\"TrustFamily\":{trust_family},\"Notransit\":{notransit},\"MaxTransitTunnels\":{max_transit_tunnels},\"I2pControlEnabled\":{i2pcontrol_enabled},\"I2pControlAddress\":{i2pcontrol_address},\"I2pControlPort\":{i2pcontrol_port},\"I2pControlCert\":{i2pcontrol_cert},\"I2pControlKey\":{i2pcontrol_key},\"CertsDir\":{certs_dir},\"HttpProxyEnabled\":{httpproxy_enabled},\"HttpProxyAddress\":{httpproxy_address},\"HttpProxyPort\":{httpproxy_port},\"SocksProxyEnabled\":{socksproxy_enabled},\"SocksProxyAddress\":{socksproxy_address},\"SocksProxyPort\":{socksproxy_port},\"HttpEnabled\":{http_enabled},\"HttpAddress\":{http_address},\"HttpPort\":{http_port},\"HttpAuth\":{http_auth},\"HttpUser\":{http_user},\"HttpStrictHeaders\":{http_strict_headers},\"HttpHostname\":{http_hostname},\"HttpWebroot\":{http_webroot},\"HttpLang\":{http_lang},\"HttpShowTotalTcsr\":{http_show_total_tcsr},\"HttpTheme\":{http_theme},\"HttpPassword\":{http_password},\"I2pControlPassword\":{i2pcontrol_password},\"ExploratoryOutboundLength\":{exploratory_outbound_length},\"ExploratoryOutboundQuantity\":{exploratory_outbound_quantity},\"ExploratoryInboundLength\":{exploratory_inbound_length},\"ExploratoryInboundQuantity\":{exploratory_inbound_quantity},\"HttpProxyInboundLength\":{httpproxy_inbound_length},\"HttpProxyOutboundLength\":{httpproxy_outbound_length},\"HttpProxyInboundQuantity\":{httpproxy_inbound_quantity},\"HttpProxyOutboundQuantity\":{httpproxy_outbound_quantity},\"HttpProxyProfile\":{httpproxy_profile},\"HttpProxyMaxWindow\":{httpproxy_max_window},\"HttpProxyCloseIdleMs\":{httpproxy_close_idle_ms},\"HttpProxyNewDestOnResume\":{httpproxy_new_dest_on_resume},\"SocksProxyInboundLength\":{socksproxy_inbound_length},\"SocksProxyOutboundLength\":{socksproxy_outbound_length},\"SocksProxyInboundQuantity\":{socksproxy_inbound_quantity},\"SocksProxyOutboundQuantity\":{socksproxy_outbound_quantity},\"SocksProxyProfile\":{socksproxy_profile},\"SocksProxyMaxWindow\":{socksproxy_max_window},\"SocksProxyCloseIdleMs\":{socksproxy_close_idle_ms},\"SocksProxyNewDestOnResume\":{socksproxy_new_dest_on_resume},\"SharedDestInboundLength\":{shareddest_inbound_length},\"SharedDestOutboundLength\":{shareddest_outbound_length},\"SharedDestInboundQuantity\":{shareddest_inbound_quantity},\"SharedDestOutboundQuantity\":{shareddest_outbound_quantity},\"SharedDestProfile\":{shareddest_profile}}}}}",
        );
        self.call(&request)
    }
    /// Validate a proposed main-configuration update without mutating state.
    pub fn config_validate(&self, update: &ConfigUpdate) -> Result<ConfigValidation, Error> {
        let response = self.config_request("ConfigValidate", 13, update)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        Ok(ConfigValidation {
            valid: extract_bool(&response, "\"Valid\":"),
            restart_required: extract_bool(&response, "\"RestartRequired\":"),
            changed: parse_string_array(&response, "\"Changed\":")?,
            message: extract_string(&response, "\"Message\":").unwrap_or_default(),
        })
    }
    /// Queue a proposed main-configuration update for daemon-side apply/save.
    pub fn config_apply(&self, update: &ConfigUpdate) -> Result<(), Error> {
        let response = self.config_request("ConfigApply", 14, update)?;
        if response.contains("\"error\":null") && response.contains("\"Accepted\":true") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn reload_config(&self) -> Result<(), Error> {
        let response =
            self.call(r#"{"id":6,"method":"RouterManager","params":{"Reload":null}}"#)?;
        if response.contains("\"error\":null") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn network_setting(&self, kbps: u64) -> Result<NetworkSetting, Error> {
        let request = format!(
            r#"{{"id":4,"method":"NetworkSetting","params":{{"i2p.router.net.bw.in":{kbps}}}}}"#
        );
        let response = self.call(&request)?;
        if !response.contains("\"error\":null") {
            return Err(Error::Malformed);
        }
        Ok(NetworkSetting {
            inbound_kbps: extract_number(&response, "\"i2p.router.net.bw.in\":")
                .ok_or(Error::Malformed)?,
            outbound_kbps: extract_number(&response, "\"i2p.router.net.bw.out\":")
                .ok_or(Error::Malformed)?,
        })
    }
    pub fn shutdown(&self) -> Result<(), Error> {
        let response =
            self.call(r#"{"id":2,"method":"RouterManager","params":{"Shutdown":null}}"#)?;
        if response.contains("\"error\":null") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    pub fn restart(&self) -> Result<(), Error> {
        let response =
            self.call(r#"{"id":9,"method":"RouterManager","params":{"Restart":null}}"#)?;
        if response.contains("\"error\":null") {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

fn json_string_extra(text: &str) -> Result<String, Error> {
    if text.len() > 4096
        || text
            .bytes()
            .any(|byte| byte != b'\n' && !(0x20..0x7f).contains(&byte))
    {
        return Err(Error::Malformed);
    }
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn json_string(text: &str) -> Result<String, Error> {
    if text.len() > 1024 || text.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(Error::Malformed);
    }
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn parse_string_array(text: &str, key: &str) -> Result<Vec<String>, Error> {
    let Some((_, rest)) = text.split_once(key) else {
        return Ok(Vec::new());
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('[') else {
        return Err(Error::Malformed);
    };
    let Some(end) = rest.find(']') else {
        return Err(Error::Malformed);
    };
    let mut values = Vec::new();
    let mut chars = rest[..end].chars().peekable();
    while let Some(character) = chars.next() {
        if character != '"' {
            continue;
        }
        let mut value = String::new();
        let mut closed = false;
        while let Some(next) = chars.next() {
            match next {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some('"') => value.push('"'),
                    Some('\\') => value.push('\\'),
                    Some('n') => value.push('\n'),
                    Some('r') => value.push('\r'),
                    Some('t') => value.push('\t'),
                    _ => return Err(Error::Malformed),
                },
                c => value.push(c),
            }
        }
        if !closed {
            return Err(Error::Malformed);
        }
        values.push(value);
    }
    Ok(values)
}

fn parse_geoip(response: &str) -> GeoIpSnapshot {
    let Some((_, rest)) = response.split_once("\"GeoIP\":") else {
        return GeoIpSnapshot::default();
    };
    let rest = rest.trim_start();
    if !rest.starts_with('{') {
        return GeoIpSnapshot::default();
    }
    let end = rest.find('}').map(|index| index + 1).unwrap_or(rest.len());
    let object = &rest[..end];
    GeoIpSnapshot {
        configured: extract_bool(object, "\"Configured\":"),
        loaded: extract_bool(object, "\"Loaded\":"),
        prefixes: extract_number(object, "\"Prefixes\":").unwrap_or(0),
        countries: extract_number(object, "\"Countries\":").unwrap_or(0),
        message: extract_string(object, "\"Message\":").unwrap_or_default(),
    }
}

fn parse_tunnel_config(response: &str) -> TunnelConfigSnapshot {
    let Some((_, rest)) = response.split_once("\"TunnelConfig\":") else {
        return TunnelConfigSnapshot::default();
    };
    let rest = rest.trim_start();
    if !rest.starts_with('{') {
        return TunnelConfigSnapshot::default();
    }
    let last_ok = if !rest.contains("\"LastOk\":") || rest.contains("\"LastOk\":null") {
        None
    } else {
        Some(extract_bool(rest, "\"LastOk\":"))
    };
    let mut sections = Vec::new();
    for object in array_objects(rest, "\"Sections\":") {
        sections.push(TunnelConfigSectionSnapshot {
            name: extract_string(&object, "\"name\":").unwrap_or_default(),
            kind: extract_string(&object, "\"kind\":").unwrap_or_default(),
            summary: extract_string(&object, "\"summary\":").unwrap_or_default(),
        });
    }
    TunnelConfigSnapshot {
        configured: extract_bool(rest, "\"Configured\":"),
        sections,
        last_ok,
        last_message: extract_string(rest, "\"LastMessage\":").unwrap_or_default(),
    }
}

fn parse_tunnels(response: &str) -> Result<Vec<TunnelSnapshot>, Error> {
    let mut tunnels = Vec::new();
    for object in array_objects(response, "\"TunnelEntries\":") {
        tunnels.push(TunnelSnapshot {
            direction: extract_string(&object, "\"direction\":").ok_or(Error::Malformed)?,
            state: extract_string(&object, "\"state\":").ok_or(Error::Malformed)?,
            first_hop: extract_string(&object, "\"firstHop\":").ok_or(Error::Malformed)?,
            hops: extract_number(&object, "\"hops\":").ok_or(Error::Malformed)?,
            age_seconds: extract_number(&object, "\"ageSeconds\":").ok_or(Error::Malformed)?,
            tunnel_id: extract_number(&object, "\"tunnelId\":").ok_or(Error::Malformed)?,
        });
    }
    Ok(tunnels)
}

fn parse_destinations(response: &str) -> Result<Vec<DestinationSnapshot>, Error> {
    let mut destinations = Vec::new();
    for object in array_objects(response, "\"DestinationList\":") {
        let address = extract_string(&object, "\"address\":").ok_or(Error::Malformed)?;
        let aliases = parse_string_array(&object, "\"aliases\":")?;
        let mut leasesets = Vec::new();
        for lease in array_objects(&object, "\"leasesets\":") {
            leasesets.push(LeaseSetSnapshot {
                address: extract_string(&lease, "\"address\":").ok_or(Error::Malformed)?,
                store_type: extract_number(&lease, "\"type\":").ok_or(Error::Malformed)?,
                enc_type: extract_number(&lease, "\"encType\":").ok_or(Error::Malformed)?,
            });
        }
        let mut streams = Vec::new();
        for stream in array_objects(&object, "\"streams\":") {
            streams.push(StreamSnapshot {
                id: extract_number(&stream, "\"id\":").ok_or(Error::Malformed)?,
                destination: extract_string(&stream, "\"destination\":").ok_or(Error::Malformed)?,
                sent: extract_number(&stream, "\"sent\":").ok_or(Error::Malformed)?,
                received: extract_number(&stream, "\"received\":").ok_or(Error::Malformed)?,
            });
        }
        destinations.push(DestinationSnapshot {
            address,
            aliases,
            transient: extract_bool(&object, "\"transient\":"),
            leasesets,
            streams,
        });
    }
    Ok(destinations)
}

fn parse_peers(response: &str) -> Result<Vec<PeerSnapshot>, Error> {
    parse_peers_with_key(response, "\"PeerList\":")
}

fn parse_peers_with_key(response: &str, key: &str) -> Result<Vec<PeerSnapshot>, Error> {
    let mut peers = Vec::new();
    for object in array_objects(response, key) {
        peers.push(PeerSnapshot {
            router: extract_string(&object, "\"router\":").ok_or(Error::Malformed)?,
            transport: extract_string(&object, "\"transport\":").ok_or(Error::Malformed)?,
            endpoint: extract_string(&object, "\"endpoint\":").unwrap_or_default(),
            country: extract_string(&object, "\"country\":").unwrap_or_else(|| "Unknown".into()),
            country_name: extract_string(&object, "\"countryName\":")
                .unwrap_or_else(|| "Unknown".into()),
            caps: extract_string(&object, "\"caps\":").unwrap_or_default(),
            version: extract_string(&object, "\"version\":").unwrap_or_default(),
            addresses: extract_number(&object, "\"addresses\":").unwrap_or(0),
        });
    }
    Ok(peers)
}

fn parse_netdb_routers(response: &str) -> Result<Vec<NetDbRouterSnapshot>, Error> {
    let mut routers = Vec::new();
    for object in array_objects(response, "\"Routers\":") {
        routers.push(NetDbRouterSnapshot {
            router: extract_string(&object, "\"router\":").ok_or(Error::Malformed)?,
            country: extract_string(&object, "\"country\":").unwrap_or_else(|| "Unknown".into()),
            country_name: extract_string(&object, "\"countryName\":")
                .unwrap_or_else(|| "Unknown".into()),
            caps: extract_string(&object, "\"caps\":").unwrap_or_default(),
            version: extract_string(&object, "\"version\":").unwrap_or_default(),
            endpoint: extract_string(&object, "\"endpoint\":").unwrap_or_default(),
            addresses: extract_number(&object, "\"addresses\":").unwrap_or(0),
            age_seconds: extract_number(&object, "\"ageSeconds\":").unwrap_or(0),
            floodfill: extract_bool(&object, "\"floodfill\":"),
            connected: extract_bool(&object, "\"connected\":"),
        });
    }
    Ok(routers)
}

fn parse_services(response: &str) -> Result<Vec<ServiceSnapshot>, Error> {
    let mut services = Vec::new();
    for object in array_objects(response, "\"ServiceList\":") {
        services.push(ServiceSnapshot {
            name: extract_string(&object, "\"name\":").ok_or(Error::Malformed)?,
            kind: extract_string(&object, "\"kind\":").ok_or(Error::Malformed)?,
            enabled: extract_bool(&object, "\"enabled\":"),
            listen: extract_string(&object, "\"listen\":").unwrap_or_default(),
            local_destination: extract_string(&object, "\"localDestination\":").unwrap_or_default(),
            target: extract_string(&object, "\"target\":").unwrap_or_default(),
            acl: extract_string(&object, "\"acl\":").unwrap_or_default(),
            max_connections: extract_number(&object, "\"maxConnections\":").unwrap_or(0),
            allowed_peers: if object.contains("\"allowedPeers\":") {
                parse_string_array(&object, "\"allowedPeers\":")?
            } else {
                Vec::new()
            },
        });
    }
    Ok(services)
}
fn parse_logs(response: &str) -> Result<Vec<LogEntry>, Error> {
    let mut logs = Vec::new();
    for object in array_objects(response, "\"Logs\":") {
        logs.push(LogEntry {
            time: extract_number(&object, "\"time\":").ok_or(Error::Malformed)?,
            level: extract_string(&object, "\"level\":").ok_or(Error::Malformed)?,
            source: extract_string(&object, "\"source\":").ok_or(Error::Malformed)?,
            message: extract_string(&object, "\"message\":").ok_or(Error::Malformed)?,
        });
    }
    Ok(logs)
}
fn array_objects(text: &str, key: &str) -> Vec<String> {
    let Some((_, rest)) = text.split_once(key) else {
        return Vec::new();
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('[') else {
        return Vec::new();
    };
    let bytes = rest.as_bytes();
    let mut objects = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() && objects.len() < 256 {
        while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b',') {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'{' {
            break;
        }
        let start = index;
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        while index < bytes.len() {
            let byte = bytes[index];
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
            } else if byte == b'"' {
                in_string = true;
            } else if byte == b'{' {
                depth += 1;
            } else if byte == b'}' {
                depth -= 1;
                if depth == 0 {
                    index += 1;
                    if let Ok(value) = std::str::from_utf8(&bytes[start..index]) {
                        objects.push(value.to_owned());
                    }
                    break;
                }
            }
            index += 1;
        }
        if depth != 0 {
            break;
        }
    }
    objects
}

fn parse_runtime_status(response: &str) -> Result<RuntimeStatus, Error> {
    Ok(RuntimeStatus {
        version: extract_string(response, "\"Version\":").ok_or(Error::Malformed)?,
        status: extract_string(response, "\"Status\":").ok_or(Error::Malformed)?,
        uptime_seconds: extract_number(response, "\"Uptime\":").ok_or(Error::Malformed)?,
        network: extract_number(response, "\"Network\":").ok_or(Error::Malformed)?,
        descriptor_bytes: extract_number(response, "\"DescriptorBytes\":")
            .ok_or(Error::Malformed)?,
        peers: extract_number(response, "\"Peers\":").ok_or(Error::Malformed)?,
        ntcp_connections: extract_number(response, "\"NtcpConnections\":")
            .ok_or(Error::Malformed)?,
        outbound_tunnels: extract_number(response, "\"OutboundTunnels\":")
            .ok_or(Error::Malformed)?,
        outbound_tunnel_pending: extract_number(response, "\"OutboundTunnelPending\":")
            .unwrap_or(0),
        inbound_tunnels: extract_number(response, "\"InboundTunnels\":").ok_or(Error::Malformed)?,
        inbound_tunnel_pending: extract_number(response, "\"InboundTunnelPending\":").unwrap_or(0),
        netdb_routers: extract_number(response, "\"NetDbRouters\":").ok_or(Error::Malformed)?,
        streams: extract_number(response, "\"Streams\":").ok_or(Error::Malformed)?,
        client_connections: extract_number(response, "\"ClientConnections\":")
            .ok_or(Error::Malformed)?,
        client_listeners: extract_number(response, "\"ClientListeners\":")
            .ok_or(Error::Malformed)?,
        socks: extract_bool(response, "\"Socks\":"),
        http_proxy: extract_bool(response, "\"HttpProxy\":"),
        sam: extract_bool(response, "\"Sam\":"),
        i2cp: extract_bool(response, "\"I2cp\":"),
        tcp_client_forwards: extract_number(response, "\"TcpClientForwards\":").unwrap_or(0),
        tcp_server_forwards: extract_number(response, "\"TcpServerForwards\":").unwrap_or(0),
        udp_forwarders: extract_number(response, "\"UdpForwarders\":").unwrap_or(0),
        address_book_entries: extract_number(response, "\"AddressBookEntries\":").unwrap_or(0),
        ssu2_enabled: extract_bool(response, "\"Ssu2\":"),
        bandwidth_kbps: extract_number(response, "\"BandwidthKbps\":").unwrap_or(0),
        transit_tunnels: extract_number(response, "\"TransitTunnels\":").unwrap_or(0),
    })
}
fn parse_config_snapshot(response: &str) -> Result<ConfigSnapshot, Error> {
    let last_reload_ok =
        if response.contains("\"LastReload\":null") || !response.contains("\"LastReload\"") {
            None
        } else {
            Some(extract_bool(response, "\"ok\":"))
        };
    let last_apply_ok =
        if !response.contains("\"LastApplyOk\"") || response.contains("\"LastApplyOk\":null") {
            None
        } else {
            Some(extract_bool(response, "\"LastApplyOk\":"))
        };
    Ok(ConfigSnapshot {
        bandwidth_kbps: extract_number(response, "\"BandwidthKbps\":").ok_or(Error::Malformed)?,
        log_level: extract_string(response, "\"LogLevel\":").ok_or(Error::Malformed)?,
        share: extract_number(response, "\"Share\":").ok_or(Error::Malformed)?,
        ntp_enabled: extract_bool(response, "\"NtpEnabled\":"),
        ntp_interval_hours: extract_number(response, "\"NtpIntervalHours\":")
            .ok_or(Error::Malformed)?,
        ntp_servers: if response.contains("\"NtpServers\"") {
            parse_string_array(response, "\"NtpServers\":")?
        } else {
            Vec::new()
        },
        config_path_configured: extract_bool(response, "\"ConfigPathConfigured\":"),
        port: extract_number(response, "\"Port\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(0),
        ipv4: if response.contains("\"Ipv4\":") {
            extract_bool(response, "\"Ipv4\":")
        } else {
            true
        },
        ipv6: extract_bool(response, "\"Ipv6\":"),
        nat: if response.contains("\"Nat\":") {
            extract_bool(response, "\"Nat\":")
        } else {
            true
        },
        upnp_enabled: extract_bool(response, "\"UpnpEnabled\":"),
        upnp_name: extract_string(response, "\"UpnpName\":")
            .unwrap_or_else(|| "Ghosts-I2P".to_owned()),
        host: extract_string(response, "\"Host\":").unwrap_or_default(),
        ntcp2_enabled: if response.contains("\"Ntcp2Enabled\":") {
            extract_bool(response, "\"Ntcp2Enabled\":")
        } else {
            true
        },
        ntcp2_published: if response.contains("\"Ntcp2Published\":") {
            extract_bool(response, "\"Ntcp2Published\":")
        } else {
            true
        },
        ntcp2_port: extract_number(response, "\"Ntcp2Port\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(0),
        ssu2_enabled: if response.contains("\"Ssu2Enabled\":") {
            extract_bool(response, "\"Ssu2Enabled\":")
        } else {
            true
        },
        ssu2_published: if response.contains("\"Ssu2Published\":") {
            extract_bool(response, "\"Ssu2Published\":")
        } else {
            true
        },
        ssu2_port: extract_number(response, "\"Ssu2Port\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(0),
        persist_profiles: if response.contains("\"PersistProfiles\":") {
            extract_bool(response, "\"PersistProfiles\":")
        } else {
            true
        },
        persist_addressbook: if response.contains("\"PersistAddressbook\":") {
            extract_bool(response, "\"PersistAddressbook\":")
        } else {
            true
        },
        persist_netdb_interval_seconds: extract_number(response, "\"PersistNetdbIntervalSeconds\":")
            .unwrap_or(60)
            .min(1800) as u32,
        trust_enabled: extract_bool(response, "\"TrustEnabled\":"),
        trust_hidden: extract_bool(response, "\"TrustHidden\":"),
        trust_routers: if response.contains("\"TrustRouters\":") {
            parse_string_array(response, "\"TrustRouters\":")?
        } else {
            Vec::new()
        },
        family: if response.contains("\"Family\":") {
            extract_string(response, "\"Family\":").unwrap_or_default()
        } else {
            String::new()
        },
        trust_family: if response.contains("\"TrustFamily\":") {
            extract_string(response, "\"TrustFamily\":").unwrap_or_default()
        } else {
            String::new()
        },
        notransit: extract_bool(response, "\"Notransit\":"),
        max_transit_tunnels: extract_number(response, "\"MaxTransitTunnels\":")
            .map(|value| value.min(u64::from(u32::MAX)) as u32)
            .unwrap_or(25_000),
        ntp_from_peers: extract_bool(response, "\"NtpFromPeers\":"),
        addressbook_enabled: extract_bool(response, "\"AddressbookEnabled\":"),
        httpproxy_enabled: extract_bool(response, "\"HttpProxyEnabled\":"),
        httpproxy_address: extract_string(response, "\"HttpProxyAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        httpproxy_port: extract_number(response, "\"HttpProxyPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(4444),
        socksproxy_enabled: extract_bool(response, "\"SocksProxyEnabled\":"),
        socksproxy_address: extract_string(response, "\"SocksProxyAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        socksproxy_port: extract_number(response, "\"SocksProxyPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(4447),
        http_enabled: extract_bool(response, "\"HttpEnabled\":"),
        http_address: extract_string(response, "\"HttpAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        http_port: extract_number(response, "\"HttpPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(7070),
        http_auth: extract_bool(response, "\"HttpAuth\":"),
        http_user: extract_string(response, "\"HttpUser\":").unwrap_or_else(|| "i2pd".to_owned()),
        http_strict_headers: if response.contains("\"HttpStrictHeaders\":") {
            extract_bool(response, "\"HttpStrictHeaders\":")
        } else {
            true
        },
        http_hostname: extract_string(response, "\"HttpHostname\":")
            .unwrap_or_else(|| "localhost".to_owned()),
        http_webroot: extract_string(response, "\"HttpWebroot\":")
            .unwrap_or_else(|| "/".to_owned()),
        http_lang: extract_string(response, "\"HttpLang\":")
            .unwrap_or_else(|| "english".to_owned()),
        http_show_total_tcsr: extract_bool(response, "\"HttpShowTotalTcsr\":"),
        http_theme: extract_string(response, "\"HttpTheme\":")
            .unwrap_or_else(|| "light".to_owned()),
        http_password_set: extract_bool(response, "\"HttpPasswordSet\":"),
        i2pcontrol_password_set: extract_bool(response, "\"I2pControlPasswordSet\":"),
        sam_enabled: extract_bool(response, "\"SamEnabled\":"),
        sam_address: extract_string(response, "\"SamAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        sam_port: extract_number(response, "\"SamPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(7656),
        sam_udp_port: extract_number(response, "\"SamPortUdp\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(0),
        bob_enabled: extract_bool(response, "\"BobEnabled\":"),
        bob_address: extract_string(response, "\"BobAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        bob_port: extract_number(response, "\"BobPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(2827),
        i2cp_enabled: extract_bool(response, "\"I2cpEnabled\":"),
        i2cp_address: extract_string(response, "\"I2cpAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        i2cp_port: extract_number(response, "\"I2cpPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(7654),
        i2pcontrol_enabled: extract_bool(response, "\"I2pControlEnabled\":"),
        i2pcontrol_address: extract_string(response, "\"I2pControlAddress\":")
            .unwrap_or_else(|| "127.0.0.1".to_owned()),
        i2pcontrol_port: extract_number(response, "\"I2pControlPort\":")
            .map(|value| value.min(65_535) as u16)
            .unwrap_or(7650),
        i2pcontrol_cert: extract_string(response, "\"I2pControlCert\":")
            .unwrap_or_else(|| "i2pcontrol.crt.pem".to_owned()),
        i2pcontrol_key: extract_string(response, "\"I2pControlKey\":")
            .unwrap_or_else(|| "i2pcontrol.key.pem".to_owned()),
        certs_dir: extract_string(response, "\"CertsDir\":").unwrap_or_default(),
        precomputation_elgamal: extract_bool(response, "\"PrecomputationElgamal\":"),
        floodfill: extract_bool(response, "\"Floodfill\":"),
        exploratory_outbound_length: extract_number(response, "\"ExploratoryOutboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(2),
        exploratory_outbound_quantity: extract_number(response, "\"ExploratoryOutboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        exploratory_inbound_length: extract_number(response, "\"ExploratoryInboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(2),
        exploratory_inbound_quantity: extract_number(response, "\"ExploratoryInboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        httpproxy_inbound_length: extract_number(response, "\"HttpProxyInboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        httpproxy_outbound_length: extract_number(response, "\"HttpProxyOutboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        httpproxy_inbound_quantity: extract_number(response, "\"HttpProxyInboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(5),
        httpproxy_outbound_quantity: extract_number(response, "\"HttpProxyOutboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(5),
        httpproxy_profile: extract_number(response, "\"HttpProxyProfile\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(1),
        httpproxy_max_window: extract_number(response, "\"HttpProxyMaxWindow\":")
            .map(|value| value.min(65535) as u16)
            .unwrap_or(512),
        httpproxy_close_idle_ms: extract_number(response, "\"HttpProxyCloseIdleMs\":").unwrap_or(0),
        httpproxy_new_dest_on_resume: extract_bool(response, "\"HttpProxyNewDestOnResume\":"),
        socksproxy_inbound_length: extract_number(response, "\"SocksProxyInboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        socksproxy_outbound_length: extract_number(response, "\"SocksProxyOutboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        socksproxy_inbound_quantity: extract_number(response, "\"SocksProxyInboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(5),
        socksproxy_outbound_quantity: extract_number(response, "\"SocksProxyOutboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(5),
        socksproxy_profile: extract_number(response, "\"SocksProxyProfile\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(1),
        socksproxy_max_window: extract_number(response, "\"SocksProxyMaxWindow\":")
            .map(|value| value.min(65535) as u16)
            .unwrap_or(512),
        socksproxy_close_idle_ms: extract_number(response, "\"SocksProxyCloseIdleMs\":")
            .unwrap_or(0),
        socksproxy_new_dest_on_resume: extract_bool(response, "\"SocksProxyNewDestOnResume\":"),
        shareddest_inbound_length: extract_number(response, "\"SharedDestInboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        shareddest_outbound_length: extract_number(response, "\"SharedDestOutboundLength\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        shareddest_inbound_quantity: extract_number(response, "\"SharedDestInboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        shareddest_outbound_quantity: extract_number(response, "\"SharedDestOutboundQuantity\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(3),
        shareddest_profile: extract_number(response, "\"SharedDestProfile\":")
            .map(|value| value.min(255) as u8)
            .unwrap_or(2),
        last_reload_ok,
        last_reload_message: extract_string(response, "\"message\":").unwrap_or_default(),
        last_apply_ok,
        last_apply_message: extract_string(response, "\"LastApplyMessage\":").unwrap_or_default(),
    })
}
fn extract_string(text: &str, key: &str) -> Option<String> {
    let rest = text.split_once(key)?.1.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            },
            c => out.push(c),
        }
    }
}
fn extract_bool(text: &str, key: &str) -> bool {
    text.split_once(key)
        .is_some_and(|(_, rest)| rest.trim_start().starts_with("true"))
}
fn extract_number(text: &str, key: &str) -> Option<u64> {
    let rest = text.split_once(key)?.1.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}
